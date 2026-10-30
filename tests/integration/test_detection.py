import copy
import uuid
from sqlalchemy import select,func
from backend.app.db import Session
from backend.app.domain.models import EventRow,Alert,Edge,DetectionTask,ProcessorState,ProcessImage
from backend.app.ingest import ingest
from backend.app.workers.detector import drain
from backend.app.replay import replay_dataset
from tests.factory import Stream,batch


def inject(events,space):
    with Session.begin() as s:ingest(s,batch(events,space=space),space,replay=True)
    drain()


def test_replay_endpoint_is_controlled_and_truth_free(client,actors):
    import json
    from pathlib import Path
    catalog=json.loads((Path(__file__).resolve().parents[2]/"tests/fixtures/catalog.json").read_text())
    key=next(iter(catalog))
    r=client.post("/api/v1/replay-runs",json={"dataset_id":key},headers=actors["analyst"])
    assert r.status_code==202,r.text
    drain();space=r.json()["space"]
    alerts=client.get("/api/v1/alerts",params={"space":space},headers=actors["viewer"]).json()["items"]
    assert alerts[0]["access_state"]=="read_confirmed"
    live=client.get("/api/v1/alerts",headers=actors["viewer"]).json()["items"]
    assert all(row["space"]=="live" for row in live)
    assert not {row["id"] for row in live}&{row["id"] for row in alerts}
    assert client.post("/api/v1/replay-runs",json={"dataset_id":"../../truth/fixture.v1.json"},headers=actors["analyst"]).status_code==422
    assert client.post("/api/v1/replay-runs",json={"dataset_id":key},headers=actors["viewer"]).status_code==403


def test_out_of_order_late_rebuild_dedupe_and_image_history():
    s=Stream();s.exec(exe="/usr/bin/python3",task=True,when=1);s.net(when=2);s.io("write",path="/tmp/lab/item",when=3);s.exec(exe="/tmp/lab/item",file={**s.events[-1]["object"]},seq=2,when=4)
    # Executable objects omit I/O-only fields.
    for key in ["bytes_count","synchronous"]:s.events[-1]["object"]["exe_file"].pop(key)
    space="replay-"+uuid.uuid4().hex
    inject([s.events[0],s.events[1],s.events[-1]],space)
    with Session() as db:assert not db.scalar(select(Alert).where(Alert.space==space,Alert.category=="download_execute"))
    inject([s.events[2]],space)
    with Session() as db:
        alerts=list(db.scalars(select(Alert).where(Alert.space==space,Alert.category=="download_execute")))
        assert len(alerts)==1
        count=db.scalar(select(func.count()).select_from(ProcessImage))
        state=db.scalar(select(ProcessorState).where(ProcessorState.id.like(space+":%")))
        assert state.max_mono_ns==4*10**9
    inject(s.events,space)
    with Session() as db:
        assert len(list(db.scalars(select(Alert).where(Alert.space==space,Alert.category=="download_execute"))))==1
        assert db.scalar(select(func.count()).select_from(ProcessImage))==count


def test_too_late_retained_not_evaluated():
    s=Stream();s.exec(when=1000)
    space="replay-"+uuid.uuid4().hex;inject(s.events,space)
    s.io(when=1);inject([s.events[-1]],space)
    with Session() as db:
        row=db.scalar(select(EventRow).where(EventRow.space==space,EventRow.event_type=="file.read"))
        assert row.late and not row.evaluated
        state=db.scalar(select(ProcessorState).where(ProcessorState.id.like(space+":%")))
        assert state.late_not_evaluated==1
        assert not db.scalar(select(Alert).where(Alert.space==space))
