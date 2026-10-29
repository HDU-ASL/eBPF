import hashlib
import time
from sqlalchemy import select,or_
from sqlalchemy.dialects.postgresql import insert
from backend.app.db import Session
from backend.app.domain.models import *
from backend.app.domain.projector import stable
from backend.app.domain.contracts import canonical
from backend.app.detection.engine import RuleEngine
from backend.app.detection.config import DEFAULT
from backend.app.security import try_lock


def upsert(s,model,key,**values):
    row=s.get(model,key)
    if row is None:
        row=model(id=key,**values);s.add(row)
    else:
        for name,value in values.items():setattr(row,name,value)
    return row


def put_many(s,model,rows):
    # All raw events are immutable, IDs are stable, and the partition is locked.
    # Bound parameter counts and avoid a SELECT/autoflush pair per graph record.
    for offset in range(0,len(rows),500):
        values=rows[offset:offset+500]
        stmt=insert(model.__table__).values(values)
        s.execute(stmt.on_conflict_do_update(index_elements=[model.id],set_={"payload":stmt.excluded.payload},where=model.payload.is_distinct_from(stmt.excluded.payload)))


MAX_ATTEMPTS=5
MAX_PARTITION_EVENTS=10000


class PartitionCapacityExceeded(RuntimeError):
    pass


def ready_query(now):
    return select(DetectionTask).where(or_(DetectionTask.status=="queued",(DetectionTask.status=="retry_wait")&(DetectionTask.retry_after<=now)))


def record_failure(task_id,exc):
    # The failed projection transaction has rolled back before this independent
    # update. Never persist exception messages containing untrusted event data.
    with Session.begin() as s:
        task=s.scalar(select(DetectionTask).where(DetectionTask.id==task_id).with_for_update())
        if not task or task.status not in ["queued","retry_wait"]:return
        task.attempts+=1
        task.error_code="partition_rebuild_capacity_exceeded" if isinstance(exc,PartitionCapacityExceeded) else "detector_processing_failed"
        blocked=isinstance(exc,PartitionCapacityExceeded) or task.attempts>=MAX_ATTEMPTS
        task.status="blocked" if blocked else "retry_wait"
        task.retry_after=0 if blocked else time.time_ns()+min(60,2**task.attempts)*10**9


def process_one():
    now=time.time_ns()
    with Session() as s:
        upper=s.scalar(ready_query(now).with_only_columns(DetectionTask.id).order_by(DetectionTask.id.desc()).limit(1))
    after=None
    busy=set()
    while upper is not None:
        # Keyset pages bound memory without treating the first busy page as an
        # empty queue. Fix the identifier range for this poll; UUID ordering is
        # deliberately not treated as an enqueue-time watermark.
        with Session() as s:
            query=ready_query(now).with_only_columns(DetectionTask.id).where(DetectionTask.id<=upper)
            if after is not None:query=query.where(DetectionTask.id>after)
            candidates=list(s.scalars(query.order_by(DetectionTask.id).limit(100)))
        if not candidates:break
        for task_id in candidates:
            selected=False
            try:
                # Each unsuccessful lock probe releases its row. Remember busy
                # partitions during this call to avoid probing every batch.
                with Session.begin() as s:
                    task=s.scalar(ready_query(now).where(DetectionTask.id==task_id).with_for_update(skip_locked=True))
                    if not task:continue
                    selected=True
                    scope=task.partition
                    key=(scope["space"],scope["host"],scope["boot"])
                    if key in busy:continue
                    if not try_lock(s,"detector:"+":".join(key)):
                        busy.add(key)
                        continue
                    return process_task(s,task)
            except Exception as exc:
                if not selected:raise
                record_failure(task_id,exc)
                return True
        after=candidates[-1]
    return False


def process_task(s,task):
    p=task.partition;scope=(p["space"],p["host"],p["boot"])
    partition_key=":".join(scope)
    state=s.get(ProcessorState,partition_key)
    if not state:
        state=ProcessorState(id=partition_key,max_mono_ns=0,late_not_evaluated=0);s.add(state);s.flush()
    versions=list(s.scalars(select(RuleVersion).where(RuleVersion.active.is_(True))))
    config=versions[0].config if versions else DEFAULT
    q=select(EventRow).where(EventRow.space==p["space"],EventRow.host_id==p["host"],EventRow.boot_id==p["boot"])
    rows=list(s.scalars(q.order_by(EventRow.mono_ns,EventRow.sequence,EventRow.event_id).limit(MAX_PARTITION_EVENTS+1)))
    if len(rows)>MAX_PARTITION_EVENTS:
        # Explicit backpressure; no silent truncation of accepted evidence.
        raise PartitionCapacityExceeded()
    previous=int(state.max_mono_ns)
    for row in rows:
        if row.event_id in task.event_ids:
            row.late=int(row.mono_ns)<previous-config["normal_lateness_seconds"]*10**9
            if int(row.mono_ns)<previous-config["correction_seconds"]*10**9:
                row.evaluated=False;state.late_not_evaluated+=1
    state.max_mono_ns=max([previous]+[int(r.mono_ns) for r in rows])
    events=[r.payload for r in rows if r.evaluated]
    result=RuleEngine(DEFAULT).rebuild(events=events)
    if versions:
        rule_categories={"DET-RS-01":"reverse_shell","DET-SF-01":"sensitive_file","DET-DX-01":"download_execute","DET-WX-01":"web_command"}
        active={v.rule_id:v for v in versions}
        result["alerts"]=[]
        for rule_id,category in rule_categories.items():
            v=active.get(rule_id)
            cfg=v.config if v else DEFAULT
            result["alerts"].extend(a for a in RuleEngine(cfg).rebuild(events=events)["alerts"] if a["category"]==category)
    for e in result["entities"]:
        upsert(s,Entity,e["id"],space=p["space"],entity_uid=e["entity_uid"],kind=e["kind"],payload=e)
    s.flush()
    for e in result["entities"]:
        if e["kind"]=="process":upsert(s,ProcessInstance,e["id"],parent_uid=None,payload=e)
        elif e["kind"]=="file":upsert(s,FileObject,e["id"],payload=e)
        elif e["kind"]=="connection":upsert(s,Connection,e["id"],payload=e)
    for event in events:
        if event["event_type"]=="process.exec" and event["result"]["status"]=="executed":
            key=stable("image",[scope,event["proc_uid"],event["exec_seq"],event["event_id"]])
            upsert(s,ProcessImage,key,process_id=stable("entity",[scope,event["proc_uid"]]),exec_seq=event["exec_seq"],event_id=event["event_id"],payload=event)
        if event["event_type"]=="process.fork" and event["object"]["creation_type"]=="process":
            key=stable("entity",[scope,event["object"]["child_proc_uid"]])
            upsert(s,ProcessInstance,key,parent_uid=event["proc_uid"],payload=event)
    put_many(s,Fact,[{"id":f["fact_id"],"space":p["space"],"payload":f} for f in result["facts"]])
    put_many(s,Edge,[{"id":e["edge_id"],"space":p["space"],"source":e["source"],"target":e["target"],"payload":e} for e in result["edges"]])
    s.flush()
    for a in result["alerts"]:
        incident_id=stable("incident",[scope,a["context_id"]])
        if not s.get(Incident,incident_id):
            s.add(Incident(id=incident_id,space=p["space"],payload={"context_id":a["context_id"],"scope":list(scope)}));s.flush()
        prior=s.get(Alert,a["id"])
        hit=hashlib.sha256(canonical(a)).hexdigest()
        if not prior:
            s.add(Alert(id=a["id"],space=p["space"],host_id=p["host"],boot_id=p["boot"],incident_id=incident_id,category=a["category"],payload=a,hits=[hit]))
        elif hit not in prior.hits:
            prior.payload=a;prior.hits=prior.hits+[hit];prior.evidence_version+=1
    task.status="succeeded";task.attempts+=1;task.error_code=None;task.retry_after=0
    s.flush()
    return True


def drain():
    count=0
    while process_one():count+=1
    return count


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument("--once",action="store_true");args=parser.parse_args()
    if args.once:print({"processed_tasks":drain()})
    else:
        while True:
            try:
                if not process_one():time.sleep(0.2)
            except Exception as e:
                print({"event":"detection_failed","error_type":type(e).__name__},flush=True);time.sleep(1)
