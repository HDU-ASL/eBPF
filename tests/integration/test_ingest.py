import copy
import json
import os
from pathlib import Path
import uuid
from unittest.mock import patch
import pytest
from sqlalchemy import select,func,text
from sqlalchemy.exc import OperationalError

from backend.app.db import Session,engine
from backend.app.domain.models import EventRow,DetectionTask,IngestBatch,HostCredential
from tests.factory import Stream,batch


def send(client,actors,events,batch_id=None):
    b=batch(events,space="live",origin="live",batch_id=batch_id)
    return client.post("/api/v1/agent/events/batch",json=b,headers=actors["host"]),b


def evidence(name,data):
    if os.getenv("EVIDENCE_DIR"):
        (Path(os.environ["EVIDENCE_DIR"])/(name+".json")).write_text(json.dumps(data,indent=2),encoding="utf-8")


def test_empty_migration_and_ready(client):
    assert client.get("/api/v1/readyz").json()=={"status":"ready","migration":"0002"}
    with engine.connect() as c:
        assert c.execute(text("SELECT version()" )).scalar().startswith("PostgreSQL 16")


def test_ack_atomic_dedupe_and_conflicts(client,actors):
    s=Stream(host=actors["host_id"]);s.exec();s.io()
    response,b=send(client,actors,s.events)
    assert response.status_code==200,response.text
    first=response.json();assert first["accepted"]==2
    assert client.post("/api/v1/agent/events/batch",json=b,headers=actors["host"]).json()==first
    response,b2=send(client,actors,s.events)
    assert response.json()["duplicates"]==2
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(EventRow).where(EventRow.host_id==actors["host_id"]))==2
        task=db.scalar(select(DetectionTask).join(IngestBatch,DetectionTask.batch_key==IngestBatch.id).where(IngestBatch.batch_id==b["batch_id"]))
        assert set(task.event_ids)==set(first["persisted_event_ids"])
    conflict=copy.deepcopy(b);conflict["events"][0]["capture_quality"]["flags"]=["changed"]
    assert client.post("/api/v1/agent/events/batch",json=conflict,headers=actors["host"]).status_code==409
    conflict["batch_id"]=str(uuid.uuid4())
    assert client.post("/api/v1/agent/events/batch",json=conflict,headers=actors["host"]).status_code==409
    evidence("ack-and-duplicates",{"first":first,"cross_batch":response.json(),"batch_id":b["batch_id"]})


def test_bad_batch_rolls_back_all(client,actors):
    s=Stream(host=actors["host_id"]);s.exec();s.io()
    s.events[-1]["event_type"]="file.unknown"
    r,_=send(client,actors,s.events)
    assert r.status_code==422
    with Session() as db:
        assert not db.scalar(select(EventRow).where(EventRow.host_id==actors["host_id"]))


def test_auth_host_space_and_source(client,actors):
    s=Stream();s.exec()
    b=batch(s.events,space="live",origin="live")
    assert client.post("/api/v1/agent/events/batch",json=b).status_code==401
    assert client.post("/api/v1/agent/events/batch",json=b,headers=actors["admin"]).status_code==401
    assert client.post("/api/v1/agent/events/batch",json=b,headers=actors["host"]).status_code==403
    s=Stream(host=actors["host_id"]);s.exec();b=batch(s.events,space="live",origin="live")
    b["events"][0]["source_origin"]="synthetic"
    assert client.post("/api/v1/agent/events/batch",json=b,headers=actors["host"]).status_code==403
    b["events"][0]["source_origin"]="live";b["events"][0]["data_space_id"]="replay-x"
    assert client.post("/api/v1/agent/events/batch",json=b,headers=actors["host"]).status_code==403


def test_commit_failure_has_no_success_ack(client,actors):
    s=Stream(host=actors["host_id"]);s.exec()
    from sqlalchemy.orm import Session as SASession
    with patch.object(SASession,"commit",side_effect=OperationalError("COMMIT",None,Exception("injected database failure"))):
        # Session.begin uses SessionTransaction.commit, test actual transaction commit hook below.
        pass
    with patch("sqlalchemy.engine.base.Connection._commit_impl",side_effect=OperationalError("COMMIT",None,Exception("injected commit error"))):
        response,b=send(client,actors,s.events)
    assert response.status_code==503,response.text
    with Session() as db:
        assert not db.scalar(select(IngestBatch).where(IngestBatch.batch_id==b["batch_id"]))
        assert not db.scalar(select(EventRow).where(EventRow.host_id==actors["host_id"]))
    evidence("commit-failure",response.json())


def test_bounds_and_queries(client,actors):
    r=client.post("/api/v1/agent/events/batch",content=b"x"*524289,headers=actors["host"])
    assert r.status_code==413
    s=Stream(host=actors["host_id"]);s.exec();assert send(client,actors,s.events)[0].status_code==200
    assert client.get("/api/v1/events",params={"event_type":"';DROP TABLE events;--"},headers=actors["viewer"]).json()["items"]==[]
    assert client.get("/api/v1/events",params={"limit":1000},headers=actors["viewer"]).status_code==422
    assert client.get("/api/v1/events",params={"cursor":"SQL"},headers=actors["viewer"]).status_code==422


def test_roles_and_revocation(client,actors):
    assert client.post("/api/v1/admin/hosts",json={"name":"h2"},headers=actors["viewer"]).status_code==403
    assert client.post("/api/v1/admin/hosts",json={"name":"h2"},headers=actors["analyst"]).status_code==403
    r=client.post(f'/api/v1/admin/hosts/{actors["host_id"]}/revoke',headers=actors["admin"])
    assert r.status_code==200
    assert client.post("/api/v1/agent/heartbeat",json={"mode":"live"},headers=actors["host"]).status_code==401


def test_malformed_json_and_nonobject_are_bounded_errors(client,actors):
    for body in [b"{invalid",b"[1,2]",b"null",b"\xff"]:
        response=client.post("/api/v1/agent/events/batch",content=body,headers={**actors["host"],"Content-Type":"application/json"})
        assert response.status_code==422
        assert response.json()["error"]["request_id"]
