import hashlib
from sqlalchemy import select
from fastapi import HTTPException
from backend.app.domain.models import Alert,EventRow,DetectionTask,Fact,Edge,Entity,Snapshot,SnapshotMember
from backend.app.domain.projector import stable,order
from backend.app.domain.contracts import canonical
from backend.app.security import lock

POLICY={"version":2,"max_events":5000,"graph_hops":2,"observation_delay_seconds":0,"projection_completed_required":True}
POLICY_HASH=hashlib.sha256(canonical(POLICY)).hexdigest()


def freeze(s,alert):
    lock(s,"detector:"+":".join([alert.space,alert.host_id,alert.boot_id]))
    s.refresh(alert)
    old=s.scalar(select(Snapshot).where(Snapshot.alert_id==alert.id,Snapshot.evidence_version==alert.evidence_version,Snapshot.policy_hash==POLICY_HASH))
    if old:return old
    rows=list(s.scalars(select(EventRow).where(EventRow.space==alert.space,EventRow.host_id==alert.host_id,EventRow.boot_id==alert.boot_id).order_by(EventRow.mono_ns,EventRow.sequence,EventRow.event_id)))
    projected={eid for task in s.scalars(select(DetectionTask).where(DetectionTask.status=="succeeded",DetectionTask.partition=={"space":alert.space,"host":alert.host_id,"boot":alert.boot_id})) for eid in task.event_ids}
    if not set(alert.payload["seed_event_ids"])<=projected:
        raise HTTPException(409,"projection_not_ready")
    all_edges=[r.payload for r in s.scalars(select(Edge).where(Edge.space==alert.space)) if set(r.payload["event_ids"])<=projected]
    seed_edges={e["edge_id"] for e in all_edges if set(e["event_ids"])&set(alert.payload["seed_event_ids"])}
    nodes={n for e in all_edges if e["edge_id"] in seed_edges for n in [e["source"],e["target"]]}
    chosen=[]
    for _ in range(POLICY["graph_hops"]+1):
        chosen=[e for e in all_edges if e["source"] in nodes or e["target"] in nodes]
        nodes.update(n for e in chosen for n in [e["source"],e["target"]])
    event_ids=set(alert.payload["seed_event_ids"])|{eid for e in chosen for eid in e["event_ids"]}
    related=[r for r in rows if r.event_id in projected and (r.event_id in event_ids or r.proc_uid in alert.payload["subject_ids"])]
    trimmed=len(related)>POLICY["max_events"]
    # Always retain seeds; remaining selection is stable and recorded.
    seeds=[r for r in related if r.event_id in alert.payload["seed_event_ids"]]
    if len(seeds)>POLICY["max_events"]:raise HTTPException(409,"snapshot_seed_capacity_exceeded")
    others=[r for r in related if r not in seeds]
    selected=seeds+others[:POLICY["max_events"]-len(seeds)]
    selected.sort(key=lambda r:(int(r.mono_ns),int(r.sequence),r.event_id))
    ids={r.event_id for r in selected}
    facts=[f.payload for f in s.scalars(select(Fact).where(Fact.space==alert.space)) if set(f.payload["event_ids"])<=ids]
    edges=[e for e in chosen if set(e["event_ids"])<=ids]
    nodes={n for e in edges for n in [e["source"],e["target"]]}|{n for f in facts for n in [f["subject_id"],f["object_id"]]}
    entities=[n.payload for n in s.scalars(select(Entity).where(Entity.id.in_(nodes)))]
    if nodes!={n["id"] for n in entities}:raise HTTPException(409,"snapshot_reference_not_closed")
    origins=sorted({r.payload["source_origin"] for r in selected})
    live_scope=alert.space=="live" or any(r.payload["data_origin"]=="live" for r in selected)
    live_source=live_scope or "live" in origins
    gaps=(["snapshot_max_events"] if trimmed else [])+(["sensor_coverage_unqualified"] if live_source else [])
    # Projection completion proves which persisted events entered this graph.
    # The current heartbeat cannot establish sensor health at the alert time.
    coverage={"truncated":trimmed,"projection_only":True,"event_count":len(selected),"source_origins":origins,"sensor_coverage":"unknown_not_historically_frozen","evidence_scope":"live_scope" if live_scope else "synthetic_scope" if origins==["synthetic"] else "replay_scope","live_qualification":"not_live_qualification","gaps":gaps}
    content={"scope":{"space":alert.space,"host":alert.host_id,"boot":alert.boot_id},"alert":alert.payload|{"alert_id":alert.id,"evidence_version":alert.evidence_version},"events":[r.payload for r in selected],"facts":sorted(facts,key=lambda f:f["fact_id"]),"edges":sorted(edges,key=lambda e:e["edge_id"]),"entities":sorted(entities,key=lambda n:n["id"]),"policy":POLICY,"coverage":coverage}
    digest=hashlib.sha256(canonical(content)).hexdigest()
    key=stable("snapshot",[alert.id,alert.evidence_version,POLICY_HASH])
    row=Snapshot(id=key,alert_id=alert.id,evidence_version=alert.evidence_version,policy_hash=POLICY_HASH,status="ready",digest=digest,content=content)
    s.add(row);s.flush()
    for event in selected:s.add(SnapshotMember(id=key+":"+event.id,snapshot_id=key,event_row_id=event.id,event_id=event.event_id))
    return row
