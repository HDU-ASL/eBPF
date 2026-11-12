import hashlib
import time
from dataclasses import dataclass
from sqlalchemy import select,or_,func,cast,Text,update,bindparam
from sqlalchemy.dialects.postgresql import insert
from backend.app.db import Session
from backend.app.domain.models import *
from backend.app.domain.projector import stable, ProjectionCapacityExceeded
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


def put_many(s,model,rows,extra_updates=()):
    # All raw events are immutable, IDs are stable, and the partition is locked.
    # Bound parameter counts and avoid a SELECT/autoflush pair per graph record.
    for offset in range(0,len(rows),500):
        values=rows[offset:offset+500]
        # Compile one row once and let the driver execute bounded parameter
        # sets. Embedding hundreds of dictionaries in .values(...) builds a
        # large per-row bind AST; avoid that compiler/native-allocation path.
        stmt=insert(model.__table__)
        updates={"payload":stmt.excluded.payload}
        changed=model.payload.is_distinct_from(stmt.excluded.payload)
        for name in extra_updates:
            updates[name]=getattr(stmt.excluded,name)
            changed=or_(changed,getattr(model,name).is_distinct_from(getattr(stmt.excluded,name)))
        if model is Edge:
            updates.update(source=stmt.excluded.source,target=stmt.excluded.target)
            changed=or_(changed,model.source.is_distinct_from(stmt.excluded.source),model.target.is_distinct_from(stmt.excluded.target))
        s.execute(stmt.on_conflict_do_update(index_elements=[model.id],set_=updates,where=changed),values)


MAX_ATTEMPTS=5
MAX_ADMISSION_BYTES=16*1024*1024
MAX_REBUILD_PAYLOAD_BYTES=64*1024*1024
EVENT_READ_PAGE=250


class PartitionCapacityExceeded(RuntimeError):
    pass


@dataclass(slots=True)
class RebuildRow:
    id: str
    event_id: str
    mono_ns: int
    sequence: int
    payload: dict
    late: bool=False
    evaluated: bool=True


def partition_rows(s,p,admitted_ids):
    """Preflight payload bytes before decoding, then fetch bounded ID pages.

    Retain the entire captured membership, including old ancestors and late
    contradictions. The payload budget bounds the full in-memory rebuild; it
    does not make this a durable incremental or unlimited-monitoring engine.
    """
    identifiers=sorted(admitted_ids)
    count,total=0,0
    for offset in range(0,len(identifiers),EVENT_READ_PAGE):
        q=select(EventRow).where(EventRow.space==p["space"],EventRow.host_id==p["host"],EventRow.boot_id==p["boot"],EventRow.event_id.in_(identifiers[offset:offset+EVENT_READ_PAGE]))
        n,size=s.execute(q.with_only_columns(func.count(),func.coalesce(func.sum(func.octet_length(cast(EventRow.payload,Text))),0))).one()
        count+=n;total+=int(size)
        if total>MAX_REBUILD_PAYLOAD_BYTES:raise PartitionCapacityExceeded()
    if count!=len(admitted_ids):raise RuntimeError("admitted_event_members_missing")
    rows=[]
    for offset in range(0,len(identifiers),EVENT_READ_PAGE):
        q=select(EventRow.id,EventRow.event_id,EventRow.mono_ns,EventRow.sequence,EventRow.payload).where(EventRow.space==p["space"],EventRow.host_id==p["host"],EventRow.boot_id==p["boot"],EventRow.event_id.in_(identifiers[offset:offset+EVENT_READ_PAGE]))
        rows.extend(RebuildRow(id,event_id,int(mono_ns),int(sequence),payload) for id,event_id,mono_ns,sequence,payload in s.execute(q))
    rows.sort(key=lambda r:(r.mono_ns,r.sequence,r.event_id))
    return rows


def ready_query(now):
    return select(DetectionTask).where(or_(DetectionTask.status=="queued",(DetectionTask.status=="retry_wait")&(DetectionTask.retry_after<=now)))


def record_failure(task_id,exc):
    # The failed projection transaction has rolled back before this independent
    # update. Never persist exception messages containing untrusted event data.
    with Session.begin() as s:
        task=s.scalar(select(DetectionTask).where(DetectionTask.id==task_id).with_for_update())
        if not task or task.status not in ["queued","retry_wait"]:return
        task.attempts+=1
        capacity=isinstance(exc,(PartitionCapacityExceeded,ProjectionCapacityExceeded))
        task.error_code="partition_rebuild_capacity_exceeded" if capacity else "detector_processing_failed"
        blocked=capacity or task.attempts>=MAX_ATTEMPTS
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
    if not task.event_ids:
        # A retransmission in a new batch has no fresh evidence to project.
        # Completing it cannot certify any event from an unfinished task.
        task.status="succeeded";task.attempts+=1;task.error_code=None;task.retry_after=0
        s.flush()
        return True
    p=task.partition;scope=(p["space"],p["host"],p["boot"])
    # Freeze retry eligibility when this rebuild begins. A task whose retry
    # deadline passes during a long rebuild remains for a subsequent poll.
    coalescing_at=time.time_ns()
    partition_key=":".join(scope)
    state=s.get(ProcessorState,partition_key)
    if not state:
        state=ProcessorState(id=partition_key,max_mono_ns=0,late_not_evaluated=0);s.add(state);s.flush()
    versions=list(s.scalars(select(RuleVersion).where(RuleVersion.active.is_(True))))
    rule_categories={"DET-RS-01":"reverse_shell","DET-SF-01":"sensitive_file","DET-DX-01":"download_execute","DET-WX-01":"web_command"}
    active={v.rule_id:v for v in versions}
    configs={rule_id:active[rule_id].config if rule_id in active else DEFAULT for rule_id in rule_categories}
    normal_lateness=min(cfg["normal_lateness_seconds"] for cfg in configs.values())
    correction=max(cfg["correction_seconds"] for cfg in configs.values())
    # Capture batch membership and its receive order in one statement. A batch
    # committed afterwards is left for the next rebuild, including its rows.
    # Empty duplicate-only batches have no watermark effect or raw members.
    batches, admitted_ids, captured_tasks = [], set(), []
    admission_bytes=0
    query = select(DetectionTask.event_ids, IngestBatch.created_at, DetectionTask.id).join(IngestBatch, IngestBatch.id == DetectionTask.batch_key).where(DetectionTask.partition == p, DetectionTask.event_ids != []).order_by(IngestBatch.created_at, DetectionTask.id)
    with s.execute(query.execution_options(yield_per=100)) as captured:
        for event_ids, received_at, task_id in captured:
            for event_id in event_ids:
                if event_id not in admitted_ids:
                    admission_bytes+=len(event_id.encode())+64
                    admitted_ids.add(event_id)
            admission_bytes+=len(event_ids)*8+64
            if admission_bytes > MAX_ADMISSION_BYTES:
                # Explicit backpressure; no silent truncation of evidence.
                raise PartitionCapacityExceeded()
            batches.append(event_ids)
            captured_tasks.append(task_id)
    rows=partition_rows(s,p,admitted_ids)
    by_id = {row.event_id: row for row in rows}
    if set(by_id) != admitted_ids:
        raise RuntimeError("admitted_event_members_missing")
    watermark = 0
    admission_watermarks = {}
    for event_ids in batches:
        # Every member of an atomically accepted batch uses its entry water-
        # mark. Repeated UUID scheduling cannot later revoke that acceptance.
        previous = watermark
        for event_id in event_ids:
            row = by_id[event_id]
            admission_watermarks[event_id] = previous
            # Row-level flags cover the union of the four supported rule
            # policies. Each rule still receives only its own accepted rows.
            row.late = int(row.mono_ns) < previous - normal_lateness * 10**9
            row.evaluated = int(row.mono_ns) >= previous - correction * 10**9
        watermark = max([watermark] + [int(by_id[event_id].mono_ns) for event_id in event_ids])
    state.max_mono_ns = watermark
    state.late_not_evaluated = sum(not row.evaluated for row in rows)
    flags=update(EventRow.__table__).where(EventRow.id==bindparam("row_id")).values(late=bindparam("is_late"),evaluated=bindparam("is_evaluated"))
    for offset in range(0,len(rows),EVENT_READ_PAGE):
        s.execute(flags,[{"row_id":r.id,"is_late":r.late,"is_evaluated":r.evaluated} for r in rows[offset:offset+EVENT_READ_PAGE]])
    events=[r.payload for r in rows if r.evaluated]
    result=RuleEngine(DEFAULT).rebuild(events=events)
    if versions:
        baseline=result
        result={**baseline,"alerts":[]}
        # Equal active configurations and accepted memberships share one exact
        # result; keep at most one extra graph in memory between rule policies.
        last_key,last_result=None,None
        for rule_id,category in rule_categories.items():
            cfg=configs[rule_id]
            accepted=[r.payload for r in rows if int(r.mono_ns)>=admission_watermarks[r.event_id]-cfg["correction_seconds"]*10**9]
            key=(canonical(cfg),len(accepted))
            if cfg==DEFAULT and len(accepted)==len(events):matched=baseline
            elif key==last_key:matched=last_result
            else:matched=RuleEngine(cfg).rebuild(events=accepted)
            result["alerts"].extend(a for a in matched["alerts"] if a["category"]==category)
            last_key,last_result=key,matched
    put_many(s,Entity,[{"id":e["id"],"space":p["space"],"entity_uid":e["entity_uid"],"kind":e["kind"],"payload":e} for e in result["entities"]])
    processes={e["id"]:{"id":e["id"],"parent_uid":None,"payload":e} for e in result["entities"] if e["kind"]=="process"}
    images=[]
    for event in events:
        if event["event_type"]=="process.exec" and event["result"]["status"]=="executed":
            key=stable("image",[scope,event["proc_uid"],event["exec_seq"],event["event_id"]])
            images.append({"id":key,"process_id":stable("entity",[scope,event["proc_uid"]]),"exec_seq":event["exec_seq"],"event_id":event["event_id"],"payload":event})
        if event["event_type"]=="process.fork" and event["object"]["creation_type"]=="process":
            key=stable("entity",[scope,event["object"]["child_proc_uid"]])
            processes[key]={"id":key,"parent_uid":event["proc_uid"],"payload":event}
    put_many(s,ProcessInstance,list(processes.values()),extra_updates=("parent_uid",))
    put_many(s,ProcessImage,images)
    for kind,model in [("file",FileObject),("connection",Connection)]:
        put_many(s,model,[{"id":e["id"],"payload":e} for e in result["entities"] if e["kind"]==kind])
    put_many(s,Fact,[{"id":f["fact_id"],"space":p["space"],"payload":f} for f in result["facts"]])
    put_many(s,Edge,[{"id":e["edge_id"],"space":p["space"],"source":e["source"],"target":e["target"],"payload":e} for e in result["edges"]])
    s.flush()
    current_ids = set()
    for a in result["alerts"]:
        current_ids.add(a["id"])
        incident_id=stable("incident",[scope,a["context_id"]])
        if not s.get(Incident,incident_id):
            s.add(Incident(id=incident_id,space=p["space"],payload={"context_id":a["context_id"],"scope":list(scope)}));s.flush()
        prior=s.get(Alert,a["id"])
        hit=hashlib.sha256(canonical(a)).hexdigest()
        payload = {**a, "match_status": "matched"}
        if not prior:
            s.add(Alert(id=a["id"],space=p["space"],host_id=p["host"],boot_id=p["boot"],incident_id=incident_id,category=a["category"],payload=payload,hits=[hit]))
        else:
            old_match = {k: v for k, v in prior.payload.items() if k not in ["match_status", "correction_reason"]}
            if old_match != a or prior.payload.get("match_status", "matched") != "matched":
                # Reappearance of a previously seen hash is still a correction
                # to the current evidence. Frozen snapshots remain immutable.
                prior.evidence_version += 1
            prior.payload = payload
            if hit not in prior.hits:
                prior.hits = prior.hits + [hit]
    for prior in s.scalars(select(Alert).where(Alert.space == p["space"], Alert.host_id == p["host"], Alert.boot_id == p["boot"])):
        if prior.id not in current_ids and prior.payload.get("match_status", "matched") == "matched":
            # Retain the old supporting evidence and human review as history;
            # do not continue presenting a disproved candidate as a live hit.
            prior.payload = {**prior.payload, "match_status": "invalidated", "correction_reason": "rebuild_no_longer_matches"}
            prior.evidence_version += 1
    task.status="succeeded";task.attempts+=1;task.error_code=None;task.retry_after=0
    s.flush()
    # This one atomic rebuild already evaluated every captured batch. Complete
    # only captured ready work; a later ingest or administratively blocked task
    # is not silently certified. No raw fact, task, or snapshot is deleted.
    for offset in range(0,len(captured_tasks),500):
        s.execute(update(DetectionTask).where(DetectionTask.id.in_(captured_tasks[offset:offset+500]),DetectionTask.id!=task.id,or_(DetectionTask.status=="queued",(DetectionTask.status=="retry_wait")&(DetectionTask.retry_after<=coalescing_at))).values(status="succeeded",attempts=DetectionTask.attempts+1,error_code=None,retry_after=0))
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
