import hashlib
import json
from pathlib import Path
from fastapi import HTTPException
from jsonschema import Draft202012Validator
from backend.app.domain.models import AnalysisAttempt,Snapshot
from backend.app.analysis.jobs import check
from backend.app.domain.contracts import canonical
from backend.app.domain.projector import order

ROOT=Path(__file__).resolve().parents[3]
SCHEMA=json.loads((ROOT/"contracts/analysis.v1.schema.json").read_text())


def validate(s,job_id,token,result):
    job=check(s,job_id,token)
    try:Draft202012Validator(SCHEMA).validate(result)
    except Exception as e:raise HTTPException(422,"analysis_schema_invalid") from e
    attempt=s.get(AnalysisAttempt,f"{job_id}:{token}");snapshot=s.get(Snapshot,job.snapshot_id)
    if not snapshot or snapshot.status!="ready":raise HTTPException(409,"snapshot_not_ready")
    if hashlib.sha256(canonical(snapshot.content)).hexdigest()!=snapshot.digest:raise HTTPException(409,"snapshot_digest_mismatch")
    facts={f["fact_id"]:f for f in snapshot.content["facts"]};edges={e["edge_id"]:e for e in snapshot.content["edges"]}
    chosen={f["fact_id"] for f in result["facts"]};timeline=result["timeline_fact_ids"]
    if len(chosen)!=len(result["facts"]):raise HTTPException(422,"duplicate_fact_reference")
    if len(set(result["observed_edge_ids"]))!=len(result["observed_edge_ids"]):raise HTTPException(422,"duplicate_edge_reference")
    citations=chosen|set(timeline)|{f for h in result["hypotheses"] for f in h["supporting_fact_ids"]}|{f for t in result["technique_mappings"] for f in t["supporting_fact_ids"]}
    if not citations<=set(attempt.served["facts"]) or not set(result["observed_edge_ids"])<=set(attempt.served["edges"]):raise HTTPException(422,"unserved_or_forged_reference")
    if not set(timeline)<=chosen:raise HTTPException(422,"timeline_fact_not_selected")
    if len(timeline)!=len(set(timeline)):raise HTTPException(422,"duplicate_timeline")
    sources={event["event_id"]:event for event in snapshot.content["events"]}
    try:positions=[(min(order(sources[eid]) for eid in facts[fid]["event_ids"]),fid) for fid in timeline]
    except (KeyError,ValueError) as exc:raise HTTPException(409,"snapshot_reference_not_closed") from exc
    if positions!=sorted(positions):raise HTTPException(422,"timeline_order_invalid")
    for fid in citations:
        if not set(facts[fid]["event_ids"])<=set(attempt.served["events"]):raise HTTPException(422,"fact_source_unserved")
    for eid in result["observed_edge_ids"]:
        edge=edges[eid]
        if not set(edge["event_ids"])<=set(attempt.served["events"]):raise HTTPException(422,"edge_source_unserved")
    rendered={**result,"facts":[facts[f["fact_id"]] for f in result["facts"]],"observed_edges":[edges[eid] for eid in result["observed_edge_ids"]],"case_id":job.alert_id,"job_id":job.id,"snapshot_id":snapshot.id,"analysis_version":1,"model":job.config["model"],"provider_mode":job.config["provider_mode"],"prompt_version":job.config["prompt_version"],"tool_version":job.config["tool_version"],"summary_source":"fake_generated" if job.config["provider_mode"]=="fake" else "model_generated","facts_source":"backend_templates","semantic_review":"required_for_natural_language"}
    rendered["backend_coverage"]=snapshot.content["coverage"]
    rendered["provider_protocol"]=job.config.get("protocol","openai")
    rendered["backend_missing_conditions"]=snapshot.content["alert"].get("missing_conditions",[])
    rendered["timeline_order_basis"]="event_mono_ns_sequence_event_id_fact_id"
    rendered["timeline_order_is_causality"]=False
    return rendered
