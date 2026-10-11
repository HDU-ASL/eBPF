import hashlib
import json
import re
import uuid
from pathlib import Path
from fastapi import HTTPException
from backend.app.ingest import ingest
from backend.app.security import lock

ROOT=Path(__file__).resolve().parents[2]


def dataset(dataset_id):
    catalog=json.loads((ROOT/"tests/fixtures/catalog.json").read_text())
    if dataset_id not in catalog:
        raise HTTPException(422,"dataset_not_registered")
    meta=catalog[dataset_id]
    path=(ROOT/meta["path"]).resolve()
    if not path.is_relative_to((ROOT/"tests/fixtures").resolve()):
        raise HTTPException(422,"dataset_path_invalid")
    data=path.read_bytes()
    if hashlib.sha256(data).hexdigest()!=meta["sha256"]:
        raise HTTPException(409,"dataset_digest_changed")
    return [json.loads(l) for l in data.decode().splitlines()]


def replay_dataset(session,dataset_id,run_id=None):
    if not isinstance(dataset_id,str):raise HTTPException(422,"dataset_required")
    run_id=run_id or uuid.uuid4().hex
    if not isinstance(run_id,str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,50}",run_id):raise HTTPException(422,"run_id_invalid")
    space="replay-"+run_id
    events=dataset(dataset_id)
    for e in events:
        e["data_space_id"]=space;e["data_origin"]="replay"
    lock(session,"replay:"+space)
    for index in range(0,len(events),100):
        part=events[index:index+100]
        b={"batch_id":str(uuid.uuid5(uuid.NAMESPACE_URL,space+dataset_id+str(index))),"schema_version":1,"agent_epoch":part[0]["agent_epoch"],"events":part}
        ingest(session,b,space,replay=True)
    return {"space":space,"run_id":run_id,"dataset_id":dataset_id,"mode":"replay","source_origin":events[0]["source_origin"],"event_count":len(events)}
