import hashlib
import json
import time
import uuid
from pathlib import Path
from fastapi import HTTPException
from jsonschema import Draft202012Validator, ValidationError
from backend.app.domain.contracts import canonical
from backend.app.domain.models import AnalysisAttempt,Snapshot,ToolAudit
from backend.app.analysis.jobs import check,reserve

ROOT=Path(__file__).resolve().parents[3]
SCHEMAS=json.loads((ROOT/"contracts/tools.v1.schema.json").read_text())
KNOWLEDGE={"T1059.004":{"id":"T1059.004","name":"Unix Shell","version":"local-2026-10-08"},"T1105":{"id":"T1105","name":"Ingress Tool Transfer","version":"local-2026-10-08"},"T1552.001":{"id":"T1552.001","name":"Credentials In Files","version":"local-2026-10-08"}}


def execute(s,job_id,token,name,args):
    job=check(s,job_id,token);reserve(s,job_id,token,"tools")
    attempt=s.get(AnalysisAttempt,f"{job_id}:{token}");snapshot=s.get(Snapshot,job.snapshot_id)
    if snapshot.status!="ready":raise HTTPException(409,"snapshot_not_ready")
    content=snapshot.content
    started=time.monotonic();denied=None
    envelope={"request_id":str(uuid.uuid4()),"status":"ok","items":[],"facts":[],"edges":[],"returned_event_ids":[],"returned_fact_ids":[],"returned_edge_ids":[],"applied_scope":content["scope"]|{"snapshot_id":snapshot.id},"next_cursor":None,"truncated":False,"coverage":content["coverage"],"error_code":None}
    try:
        if name not in SCHEMAS:raise ValueError("tool_not_allowed")
        Draft202012Validator(SCHEMAS[name]).validate(args)
        if "start_ns" in args and "end_ns" in args and int(args["start_ns"])>int(args["end_ns"]):raise ValueError("time_bounds_invalid")
        events=content["events"];entities={n["entity_uid"] for n in content["entities"]}|{e["proc_uid"] for e in events}
        target=args.get("proc_uid",args.get("file_uid",args.get("connection_id",args.get("entity_id"))))
        if target and target not in entities:raise ValueError("entity_outside_snapshot")
        if name=="get_alert":
            envelope["items"]=[content["alert"]];selected=[e for e in events if e["event_id"] in content["alert"]["seed_event_ids"]]
        elif name=="lookup_attack_technique":
            envelope["items"]=[KNOWLEDGE[t] for t in args["technique_ids"]];selected=[]
        elif name=="get_process_context":
            procs={target}
            spawn=[e for e in events if e["event_type"]=="process.fork" and e["object"]["creation_type"]=="process"]
            for _ in range(args["depth"]):
                procs|={p for e in spawn if e["proc_uid"] in procs or e["object"]["child_proc_uid"] in procs for p in [e["proc_uid"],e["object"]["child_proc_uid"]]}
            selected=[e for e in events if e["proc_uid"] in procs]
        elif name=="get_evidence_subgraph":
            if not set(args["seed_ids"])<={e["event_id"] for e in events}:raise ValueError("seed_outside_snapshot")
            selected_ids=set(args["seed_ids"]);nodes=set()
            for _ in range(args["hops"]+1):
                matching=[e for e in content["edges"] if set(e["event_ids"])&selected_ids or e["source"] in nodes or e["target"] in nodes]
                selected_ids|={eid for e in matching for eid in e["event_ids"]};nodes|={n for e in matching for n in [e["source"],e["target"]]}
            selected=[e for e in events if e["event_id"] in selected_ids]
        else:
            selected=[e for e in events if e["proc_uid"]==target or target in [e["object"].get("file_uid"),e["object"].get("connection_id"),(e["object"].get("exe_file") or {}).get("file_uid")]]
        if args.get("event_types"):selected=[e for e in selected if e["event_type"] in args["event_types"]]
        if "start_ns" in args:selected=[e for e in selected if int(e["event_time_mono_ns"])>=int(args["start_ns"])]
        if "end_ns" in args:selected=[e for e in selected if int(e["event_time_mono_ns"])<=int(args["end_ns"])]
        signature=hashlib.sha256(canonical({"name":name,"args":{k:v for k,v in args.items() if k!="cursor"}})).hexdigest()[:16]
        offset=0
        if args.get("cursor"):
            prefix,raw=args["cursor"].split(":")
            if prefix!=signature or not raw.isdecimal():raise ValueError("cursor_invalid")
            offset=int(raw)
            if offset>len(selected):raise ValueError("cursor_invalid")
        limit=args.get("limit",args.get("max_events",100))
        candidates=selected[offset:offset+limit];envelope["truncated"]=offset+limit<len(selected)
        envelope["next_cursor"]=signature+":"+str(offset+limit) if envelope["truncated"] else None
        b=dict(job.budget);served=set(b["events"]);selected=[]
        for e in candidates:
            if e["event_id"] not in served and len(served)>=job.config["limits"]["events"]:
                envelope["truncated"]=True;break
            served.add(e["event_id"]);selected.append(e)
        # Drop facts/edges together with sources if byte truncation is required.
        while True:
            ids={e["event_id"] for e in selected}
            if envelope["truncated"]:envelope["next_cursor"]=signature+":"+str(offset+len(selected))
            envelope["facts"]=[f for f in content["facts"] if set(f["event_ids"])<=ids]
            envelope["edges"]=[e for e in content["edges"] if set(e["event_ids"])<=ids]
            if name!="get_alert" and name!="lookup_attack_technique":envelope["items"]=selected
            envelope["returned_event_ids"]=sorted(ids);envelope["returned_fact_ids"]=[f["fact_id"] for f in envelope["facts"]];envelope["returned_edge_ids"]=[e["edge_id"] for e in envelope["edges"]]
            size=len(canonical(envelope))
            if size<=job.config["limits"]["single_tool_bytes"] and b["tool_bytes"]+size<=job.config["limits"]["tool_bytes"]:break
            if not selected:raise ValueError("tool_byte_budget_exhausted")
            selected.pop();envelope["truncated"]=True
        b["events"]=sorted(set(b["events"])|ids);b["tool_bytes"]+=size;job.budget=b
        ledger=dict(attempt.served)
        for key,field in [("events","returned_event_ids"),("facts","returned_fact_ids"),("edges","returned_edge_ids")]:ledger[key]=sorted(set(ledger[key])|set(envelope[field]))
        attempt.served=ledger
        if envelope["truncated"]:envelope["status"]="partial"
    except Exception as exc:
        if isinstance(exc,HTTPException):raise
        denied="tool_parameters_invalid" if isinstance(exc,ValidationError) else str(exc).splitlines()[0][:100]
        envelope.update(status="denied",error_code=denied,items=[],facts=[],edges=[],returned_event_ids=[],returned_fact_ids=[],returned_edge_ids=[])
    s.add(ToolAudit(attempt_id=attempt.id,payload={"tool":name,"arguments":{k:v for k,v in args.items() if k in SCHEMAS.get(name,{}).get("properties",{})},"status":envelope["status"],"error_code":envelope["error_code"],"returned_event_ids":envelope["returned_event_ids"],"returned_fact_ids":envelope["returned_fact_ids"],"returned_edge_ids":envelope["returned_edge_ids"],"truncated":envelope["truncated"],"duration_ms":round((time.monotonic()-started)*1000,3),"tool_version":"1","provider_mode":job.config["provider_mode"]}))
    check(s,job_id,token)
    return envelope
