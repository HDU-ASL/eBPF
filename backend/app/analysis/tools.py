import copy
import hashlib
import json
import time
import uuid
from pathlib import Path
from fastapi import HTTPException
from jsonschema import Draft202012Validator, ValidationError
from backend.app.domain.contracts import canonical
from backend.app.domain.projector import order
from backend.app.domain.models import AnalysisAttempt,Snapshot,ToolAudit
from backend.app.analysis.jobs import check,reserve

ROOT=Path(__file__).resolve().parents[3]
SCHEMAS=json.loads((ROOT/"contracts/tools.v1.schema.json").read_text())
KNOWLEDGE={"T1059.004":{"id":"T1059.004","name":"Unix Shell","version":"local-2026-10-08"},"T1105":{"id":"T1105","name":"Ingress Tool Transfer","version":"local-2026-10-08"},"T1552.001":{"id":"T1552.001","name":"Credentials In Files","version":"local-2026-10-08"}}


def require_snapshot(snapshot):
    if not snapshot or snapshot.status!="ready":raise HTTPException(409,"snapshot_not_ready")
    if hashlib.sha256(canonical(snapshot.content)).hexdigest()!=snapshot.digest:raise HTTPException(409,"snapshot_digest_mismatch")


def ordered_facts(content,facts):
    """The validator's display order, using complete frozen event identities."""
    events={event["event_id"]:event for event in content["events"]}
    return sorted(facts,key=lambda fact:(min(order(events[eid]) for eid in fact["event_ids"]),fact["fact_id"]))


SHARED_FACT_FIELDS=["subject_id","action","object_id","result","version"]


def template_text(fact):
    text=f"{fact['subject_id']} {fact['action']} {fact['object_id']}"
    if fact["action"] in ["read","write"]:text+=f" ({int(fact['result']['return_value'])} bytes)"
    return text


def expand_response(envelope):
    """Expand the documented wire references; never query or invent evidence."""
    result=copy.deepcopy(envelope);view=result.get("evidence_view")
    if view not in ["shared-references-v1","indexed-fields-v4"]:return result
    result.pop("evidence_view")
    pools=result.pop("fact_field_values",None);result.pop("fact_record_fields",None)
    facts=[]
    for source in result["facts"]:
        fact=copy.deepcopy(source)
        if view=="indexed-fields-v4" and "record" in fact and not any(field in fact for field in SHARED_FACT_FIELDS):
            sources,when,indices=fact.pop("record")
            fact.update({field:copy.deepcopy(pools[field][index]) for field,index in zip(SHARED_FACT_FIELDS,indices)})
            fact["event_ids"]=[result["returned_event_ids"][index] for index in sources];fact["event_time_mono_ns"]=when
        elif "same_action_as_fact_id" in fact and not any(field in fact for field in SHARED_FACT_FIELDS):
            reference=fact.pop("same_action_as_fact_id")
            base=next(value for value in facts if value["fact_id"]==reference)
            fact.update({field:copy.deepcopy(base[field]) for field in SHARED_FACT_FIELDS})
        if view and "text" not in fact:fact["text"]=template_text(fact)
        facts.append(fact)
    result["facts"]=facts
    for edge in result["edges"]:
        reference=edge.pop("same_relation_as_fact_index") if set(edge)=={"edge_id","same_relation_as_fact_index"} else None
        fact_id=edge.pop("same_relation_as_fact_id") if set(edge)=={"edge_id","same_relation_as_fact_id"} else None
        fact=facts[reference] if reference is not None else next((value for value in facts if value["fact_id"]==fact_id),None)
        if fact is not None:
            edge.update({"source":fact["subject_id"],"target":fact["object_id"],"edge_type":fact["action"],**{field:copy.deepcopy(fact[field]) for field in ["event_ids","result","event_time_mono_ns","version"]}})
    for item in result["items"]:
        if not isinstance(item,dict):continue
        for field in ["seed_event_ids","supporting_fact_ids","supporting_edge_ids"]:
            if field+"_ref" in item:item[field]=copy.deepcopy(result[item.pop(field+"_ref")])
        if "capture_quality_summary_shared" in item:
            shared=item.pop("capture_quality_summary_shared");item["capture_quality_summary"]=[copy.deepcopy(shared["values"][index]) for index in shared["indices"]]
    return result


def compact_response(envelope,context_version=1):
    """A lossless shared-reference view of duplicated backend template fields.

    Facts keep their typed action/result/endpoints/time/sources. An edge may
    refer to an identically typed fact instead of repeating those exact fields.
    No shortened ID or model-generated relationship is introduced here.
    """
    result=copy.deepcopy(envelope)
    if result["status"] not in ["ok","partial"]:return result
    result["evidence_view"]="shared-references-v1"
    by_relation={};by_action={}
    def relation(value,edge=False):
        return canonical([value.get("source" if edge else "subject_id"),value.get("target" if edge else "object_id"),value.get("edge_type" if edge else "action"),value.get("result"),value.get("event_ids"),value.get("event_time_mono_ns"),value.get("version")])
    for fact in result["facts"]:
        by_relation.setdefault(relation(fact),fact["fact_id"])
        expected=f"{fact['subject_id']} {fact['action']} {fact['object_id']}"
        if fact["action"] in ["read","write"]:
            expected+=f" ({int(fact['result']['return_value'])} bytes)"
        if fact.get("text")==expected:fact.pop("text")
        shared_fields=["subject_id","action","object_id","result","version"]
        action_key=canonical([fact.get(key) for key in shared_fields])
        if action_key in by_action:
            fact["same_action_as_fact_id"]=by_action[action_key]
            for key in shared_fields:fact.pop(key,None)
        else:by_action[action_key]=fact["fact_id"]
    edge_fields={"edge_id","source","target","edge_type","event_ids","result","event_time_mono_ns","version"}
    result["edges"]=[{"edge_id":edge["edge_id"],"same_relation_as_fact_id":by_relation[relation(edge,True)]} if set(edge)==edge_fields and relation(edge,True) in by_relation else edge for edge in result["edges"]]
    for alert in result["items"]:
        if not isinstance(alert,dict) or "alert_id" not in alert:continue
        for field,ledger in [("seed_event_ids","returned_event_ids"),("supporting_fact_ids","returned_fact_ids"),("supporting_edge_ids","returned_edge_ids")]:
            if field in alert and alert[field]==result[ledger]:
                alert.pop(field);alert[field+"_ref"]=ledger
        if context_version in [2,3,4] and isinstance(alert.get("capture_quality_summary"),list):
            qualities=alert["capture_quality_summary"];values=[];indices=[];known={}
            for quality in qualities:
                key=canonical(quality)
                if key not in known:known[key]=len(values);values.append(quality)
                indices.append(known[key])
            shared={"values":values,"indices":indices}
            if len(canonical(shared))+7<len(canonical(qualities)):
                alert.pop("capture_quality_summary");alert["capture_quality_summary_shared"]=shared
    if context_version==4:
        pools={field:[] for field in SHARED_FACT_FIELDS};pool_indices={field:{} for field in SHARED_FACT_FIELDS};rows=[]
        event_indices={eid:index for index,eid in enumerate(result["returned_event_ids"])}
        for full in envelope["facts"]:
            if "record" in full:
                # Reserved wire-name collisions remain fully explicit.
                rows.append(copy.deepcopy(full));continue
            fact=copy.deepcopy(full);indices=[]
            for field in SHARED_FACT_FIELDS:
                value=fact.pop(field)
                key=canonical(value)
                if key not in pool_indices[field]:pool_indices[field][key]=len(pools[field]);pools[field].append(value)
                indices.append(pool_indices[field][key])
            fact["record"]=[[event_indices[eid] for eid in fact.pop("event_ids")],fact.pop("event_time_mono_ns"),indices]
            if fact.get("text")==template_text(full):fact.pop("text")
            rows.append(fact)
        result["facts"]=rows;result["fact_field_values"]=pools
        result["fact_record_fields"]=["source_event_indices","event_time_mono_ns","shared_fields"]
        fact_indices={fact["fact_id"]:index for index,fact in enumerate(rows)}
        for edge in result["edges"]:
            if "same_relation_as_fact_id" in edge:edge["same_relation_as_fact_index"]=fact_indices[edge.pop("same_relation_as_fact_id")]
        result["evidence_view"]="indexed-fields-v4"
    return result


def response_envelope(content,snapshot_id):
    return {"request_id":str(uuid.uuid4()),"status":"ok","items":[],"facts":[],"edges":[],"returned_event_ids":[],"returned_fact_ids":[],"returned_edge_ids":[],"applied_scope":content["scope"]|{"snapshot_id":snapshot_id},"next_cursor":None,"truncated":False,"coverage":content["coverage"],"error_code":None}


def deferred_response(content,snapshot_id):
    # Plan the largest fixed denial before reserving space for the core reply.
    return {**response_envelope(content,snapshot_id),"status":"denied","error_code":"tool_parameters_invalid","applied_scope":{"snapshot_id":snapshot_id},"coverage":{"evidence_provided":False}}


def execute(s,job_id,token,name,args,response_fits=None,response_view=None,defer=False):
    job=check(s,job_id,token);reserve(s,job_id,token,"tools")
    attempt=s.get(AnalysisAttempt,f"{job_id}:{token}");snapshot=s.get(Snapshot,job.snapshot_id)
    require_snapshot(snapshot)
    content=snapshot.content
    started=time.monotonic();denied=None
    envelope=response_envelope(content,snapshot.id)
    try:
        if name not in SCHEMAS:raise ValueError("tool_not_allowed")
        Draft202012Validator(SCHEMAS[name]).validate(args)
        if defer:raise ValueError("tool_context_deferred")
        if "start_ns" in args and "end_ns" in args and int(args["start_ns"])>int(args["end_ns"]):raise ValueError("time_bounds_invalid")
        events=content["events"]
        known={"process":{e["proc_uid"] for e in events},"file":set(),"connection":set()}
        for event in events:
            obj=event["object"];known["file"].update([obj.get("file_uid"),(obj.get("exe_file") or {}).get("file_uid")]);known["connection"].add(obj.get("connection_id"))
            if event["event_type"]=="process.fork" and obj["creation_type"]=="process":known["process"].add(obj["child_proc_uid"])
        entities={v for n in content["entities"] for v in [n["id"],n["entity_uid"]]}|set().union(*known.values())
        target=args.get("proc_uid",args.get("file_uid",args.get("connection_id",args.get("entity_id"))))
        if target and target not in entities:raise ValueError("entity_outside_snapshot")
        target_nodes=[n for n in content["entities"] if target in [n["id"],n["entity_uid"]]]
        expected_kind={"get_process_context":"process","get_file_history":"file","get_connection_context":"connection"}.get(name)
        if target and expected_kind and target not in known[expected_kind] and not any(n["kind"]==expected_kind for n in target_nodes):raise ValueError("entity_kind_invalid")
        if name=="get_alert":
            envelope["items"]=[content["alert"]];selected=[e for e in events if e["event_id"] in content["alert"]["seed_event_ids"]]
        elif name=="lookup_attack_technique":
            envelope["items"]=[KNOWLEDGE[t] for t in args["technique_ids"]];selected=[]
        elif name=="get_process_context":
            procs={n["entity_uid"] for n in target_nodes if n["kind"]=="process"}|({target} if target in known["process"] else set())
            spawn=[e for e in events if e["event_type"]=="process.fork" and e["object"]["creation_type"]=="process"]
            for _ in range(args["depth"]):
                procs|={p for e in spawn if e["proc_uid"] in procs or e["object"]["child_proc_uid"] in procs for p in [e["proc_uid"],e["object"]["child_proc_uid"]]}
            selected=[e for e in events if e["proc_uid"] in procs or (e["event_type"]=="process.fork" and e["object"]["creation_type"]=="process" and e["object"]["child_proc_uid"] in procs)]
        elif name=="get_evidence_subgraph":
            if not set(args["seed_ids"])<={e["event_id"] for e in events}:raise ValueError("seed_outside_snapshot")
            selected_ids=set(args["seed_ids"]);nodes=set()
            for _ in range(args["hops"]+1):
                matching=[e for e in content["edges"] if set(e["event_ids"])&selected_ids or e["source"] in nodes or e["target"] in nodes]
                selected_ids|={eid for e in matching for eid in e["event_ids"]};nodes|={n for e in matching for n in [e["source"],e["target"]]}
            selected=[e for e in events if e["event_id"] in selected_ids]
        else:
            # Tool callers see stable entity IDs in canonical facts and graph
            # endpoints. Resolve only against this frozen snapshot, while also
            # retaining the raw UID lookup used by the typed history tools.
            uids={target}|{n["entity_uid"] for n in target_nodes};node_ids={n["id"] for n in target_nodes}
            related_ids={eid for f in content["facts"] if {f["subject_id"],f["object_id"]}&node_ids for eid in f["event_ids"]}
            related_ids|={eid for edge in content["edges"] if {edge["source"],edge["target"]}&node_ids for eid in edge["event_ids"]}
            images={(n.get("proc_uid"),n.get("agent_epoch"),n.get("exec_seq")) for n in target_nodes if n["kind"]=="image"}
            selected=[e for e in events if e["event_id"] in related_ids or e["proc_uid"] in uids or (e["proc_uid"],e["agent_epoch"],e["exec_seq"]) in images or uids.intersection([e["object"].get("file_uid"),e["object"].get("connection_id"),(e["object"].get("exe_file") or {}).get("file_uid")])]
        if args.get("event_types"):selected=[e for e in selected if e["event_type"] in args["event_types"]]
        if "start_ns" in args:selected=[e for e in selected if int(e["event_time_mono_ns"])>=int(args["start_ns"])]
        if "end_ns" in args:selected=[e for e in selected if int(e["event_time_mono_ns"])<=int(args["end_ns"])]
        signature=hashlib.sha256(canonical({"snapshot_id":snapshot.id,"name":name,"args":{k:v for k,v in args.items() if k!="cursor"}})).hexdigest()[:16]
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
            if job.config.get("tool_context_version") in [3,4]:
                envelope["facts"]=ordered_facts(content,envelope["facts"])
                envelope["canonical_fact_order_ref"]="facts[].fact_id"
            envelope["status"]="partial" if envelope["truncated"] else "ok"
            wire=response_view(envelope) if response_view is not None else envelope
            size=len(canonical(wire))
            bytes_fit=size<=job.config["limits"]["single_tool_bytes"] and b["tool_bytes"]+size<=job.config["limits"]["tool_bytes"]
            context_fits=response_fits is None or response_fits(wire)
            if bytes_fit and context_fits:envelope=wire;break
            if not selected:raise ValueError("tool_byte_budget_exhausted" if not bytes_fit else "tool_context_budget_exhausted")
            if not context_fits:envelope["coverage"]={**envelope["coverage"],"tool_context_limited":True}
            selected.pop();envelope["truncated"]=True
    except Exception as exc:
        if isinstance(exc,HTTPException):raise
        denied="tool_parameters_invalid" if isinstance(exc,ValidationError) else str(exc).splitlines()[0][:100]
        envelope.update(status="denied",error_code=denied,items=[],facts=[],edges=[],returned_event_ids=[],returned_fact_ids=[],returned_edge_ids=[],next_cursor=None,truncated=False)
    if defer and envelope["status"]=="denied":
        envelope["applied_scope"]={"snapshot_id":snapshot.id};envelope["coverage"]={"evidence_provided":False}
    # Charge the exact final wire JSON, including denied calls and the partial
    # status. If even an empty denial cannot fit, stop without serving a body.
    b=dict(job.budget);size=len(canonical(envelope))
    if size>job.config["limits"]["single_tool_bytes"] or b["tool_bytes"]+size>job.config["limits"]["tool_bytes"]:raise HTTPException(409,"tool_byte_budget_exhausted")
    if response_fits is not None and not response_fits(envelope):raise HTTPException(409,"tool_context_budget_exhausted")
    b["events"]=sorted(set(b["events"])|set(envelope["returned_event_ids"]));b["tool_bytes"]+=size;job.budget=b
    ledger=dict(attempt.served)
    for key,field in [("events","returned_event_ids"),("facts","returned_fact_ids"),("edges","returned_edge_ids")]:ledger[key]=sorted(set(ledger[key])|set(envelope[field]))
    attempt.served=ledger
    s.add(ToolAudit(attempt_id=attempt.id,payload={"tool":name,"arguments":{k:v for k,v in args.items() if k in SCHEMAS.get(name,{}).get("properties",{})},"status":envelope["status"],"error_code":envelope["error_code"],"returned_event_ids":envelope["returned_event_ids"],"returned_fact_ids":envelope["returned_fact_ids"],"returned_edge_ids":envelope["returned_edge_ids"],"truncated":envelope["truncated"],"context_limited":bool(envelope["coverage"].get("tool_context_limited")),"response_bytes":size,"tool_context_version":job.config.get("tool_context_version",0),"duration_ms":round((time.monotonic()-started)*1000,3),"tool_version":"1","provider_mode":job.config["provider_mode"]}))
    check(s,job_id,token)
    return envelope
