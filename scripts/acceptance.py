"""Report every required DoD gate. Incomplete P0 returns exit 3, never success."""
import csv,hashlib,json,os,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
stages=json.loads((ROOT/"progress/stages.yaml").read_text())["stages"]
executions={name:entry for stage in stages for name,entry in stage["executions"].items()}
LIVE_TARGETS=["doctor-live","live-process","live-file","live-tcp","live-ingest","live-detection"]


def artifact_json(evidence,max_bytes=2*1024*1024):
    """Read bounded JSON only from the resolved artifacts tree."""
    if not isinstance(evidence,str) or not evidence:raise ValueError("invalid artifact path")
    artifact=(ROOT/evidence.replace("\\","/")).resolve()
    artifact_root=(ROOT/"artifacts").resolve()
    if not artifact_root.is_relative_to(ROOT.resolve()) or not artifact.is_relative_to(artifact_root):raise ValueError("outside artifacts")
    if artifact.stat().st_size>max_bytes:raise ValueError("artifact too large")
    return artifact,json.loads(artifact.read_text(encoding="utf-8"))


FLOW_CATEGORIES={"reverse_shell","sensitive_file","download_execute","web_command"}


def flow_require(condition,code):
    if not condition:raise ValueError(code)


def flow_digest(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()).hexdigest()


def live_flow_report(artifact,report):
    """Recheck recorded provenance and served references, without a DB or model."""
    from jsonschema import Draft202012Validator
    identity=lambda value:isinstance(value,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}",value) is not None
    flow_require(report.get("category") in FLOW_CATEGORIES and all(identity(report.get(key)) for key in ["alert_id","job_id","attempt_id","snapshot_id"]),"live_flow_report_identity_invalid")
    flow_require(all(report.get(key) is True for key in ["technical_completed","references_valid","provider_response_recorded","seed_events_served"])
                 and report.get("tool_context_limited") is False and report.get("error_code") is None
                 and report.get("code") is None and report.get("status")=="pass","live_flow_report_not_completed")
    filename="live-model-"+report["category"]+".json"
    flow_require(report.get("evidence")==filename,"live_flow_bundle_path_invalid")
    # Frozen raw members are repeated in the exporter and can exceed 2 MiB;
    # only this known bundle format gets an explicit larger bound.
    bundle_path,bundle=artifact_json((artifact.parent/filename).relative_to(ROOT.resolve()).as_posix(),max_bytes=64*1024*1024)
    job,snapshot,alert,published=bundle["job"],bundle["snapshot"],bundle["alert"],bundle["published"]
    config=job["config"];content=snapshot["content"];scope=content["scope"]
    flow_require(job["id"]==report["job_id"] and job["alert_id"]==report["alert_id"] and job["snapshot_id"]==report["snapshot_id"]
                 and config.get("provider_mode")=="real" and type(config.get("tool_context_version")) is int and config.get("tool_context_version") in [1,2,3,4]
                 and job.get("error_code") is None and type(job["first_claim_at"]) is int and job["first_claim_at"]>0,
                 "live_flow_job_identity_invalid")
    # The exporter verifies the original hash before omitting the endpoint.
    # Do not pretend a redacted config can reproduce the original config hash.
    flow_require(bundle.get("provider_endpoint_omitted") is True and bundle.get("config_sha256_verified") is True,
                 "live_flow_config_proof_missing")
    flow_require(scope.get("space")=="live" and identity(scope.get("host")) and identity(scope.get("boot"))
                 and snapshot["id"]==job["snapshot_id"] and snapshot["alert_id"]==alert["id"]==report["alert_id"]
                 and snapshot["status"]=="ready" and snapshot["digest"]==flow_digest(content)
                 and alert["space"]=="live" and alert["host_id"]==scope["host"] and alert["boot_id"]==scope["boot"]
                 and alert["category"]==content["alert"]["category"]==report["category"]
                 and content["alert"]["alert_id"]==alert["id"] and snapshot["evidence_version"]==alert["evidence_version"]==content["alert"]["evidence_version"]
                 and alert["payload"].get("match_status","matched")=="matched"
                 and content["alert"]["seed_event_ids"]==alert["payload"]["seed_event_ids"],"live_flow_snapshot_identity_invalid")
    events={event["event_id"]:event for event in content["events"]}
    flow_require(events and len(events)==len(content["events"]) and all(event.get("host_id")==scope["host"] and event.get("boot_id")==scope["boot"]
                 and event.get("data_space_id")=="live" and event.get("data_origin")=="live" and event.get("source_origin")=="live" for event in events.values()),"live_flow_non_live_event")
    members=bundle["members"]
    flow_require(len(members)==len(events) and {member["event_id"] for member in members}==set(events),"live_flow_snapshot_members_invalid")
    for member in members:
        row=member["row"];event=events[member["event_id"]]
        flow_require(row["row_id"]==member["event_row_id"] and row["event_id"]==member["event_id"] and row["payload"]==event and row["digest"]==flow_digest(event)
                     and row["space"]=="live" and row["host_id"]==scope["host"] and row["boot_id"]==scope["boot"],"live_flow_member_content_invalid")
    facts={fact["fact_id"]:fact for fact in content["facts"]};edges={edge["edge_id"]:edge for edge in content["edges"]}
    flow_require(len(facts)==len(content["facts"]) and len(edges)==len(content["edges"])
                 and all(value.get("event_ids") and set(value["event_ids"])<=set(events) for value in [*facts.values(),*edges.values()]),"live_flow_snapshot_references_invalid")
    flow_require(type(job["lease_token"]) is int and job["lease_token"]>0 and report["attempt_id"]==f"{job['id']}:{job['lease_token']}","live_flow_attempt_identity_invalid")
    attempts=[attempt for attempt in bundle["attempts"] if attempt["id"]==report["attempt_id"]]
    flow_require(len(attempts)==1,"live_flow_attempt_missing")
    attempt=attempts[0];usage=attempt["usage"];last=usage["last_usage"];served=attempt["served"]
    flow_require(attempt["job_id"]==job["id"] and attempt["lease_token"]==job["lease_token"]
                 and usage.get("provider_mode")=="real" and usage.get("model")==config.get("model")
                 and usage.get("tool_context_version")==config["tool_context_version"]
                 and all(type(last.get(key)) is int and 0<=last[key]<=10**9 for key in ["prompt_tokens","completion_tokens"]),"live_flow_real_usage_missing")
    audited={key:set() for key in ["events","facts","edges"]};evidence_tool=False
    for audit in attempt["tools"]:
        flow_require(audit.get("provider_mode")=="real" and audit.get("tool_context_version")==config["tool_context_version"]
                     and type(audit.get("response_bytes")) is int and audit["response_bytes"]>0 and audit.get("context_limited") is False
                     and audit.get("status") in ["ok","partial","denied"],"live_flow_tool_metadata_invalid")
        flow_require(audit.get("status")=="denied" or audit.get("tool") in ["get_alert","get_process_context","query_events","get_file_history","get_connection_context","get_evidence_subgraph","lookup_attack_technique"],"live_flow_tool_not_allowed")
        for key,field in [("events","returned_event_ids"),("facts","returned_fact_ids"),("edges","returned_edge_ids")]:
            values=audit.get(field,[])
            flow_require(isinstance(values,list) and len(set(values))==len(values) and (audit["status"]!="denied" or not values),"live_flow_tool_ids_invalid")
            audited[key].update(values)
        evidence_tool=evidence_tool or (audit["status"] in ["ok","partial"] and bool(audit.get("returned_fact_ids")))
    for key,available in [("events",events),("facts",facts),("edges",edges)]:
        flow_require(isinstance(served[key],list) and len(set(served[key]))==len(served[key]) and audited[key]==set(served[key])<=set(available),"live_flow_served_ids_invalid")
    seeds=content["alert"]["seed_event_ids"]
    flow_require(evidence_tool and seeds and set(seeds)<=set(served["events"]),"live_flow_seed_evidence_missing")
    payload=published["payload"]
    flow_require(published["job_id"]==job["id"] and published["attempt_id"]==attempt["id"]
                 and payload["job_id"]==job["id"] and payload["snapshot_id"]==snapshot["id"] and payload["case_id"]==alert["id"]
                 and payload.get("provider_mode")=="real" and payload.get("summary_source")=="model_generated"
                 and payload["model"]==config["model"] and payload["prompt_version"]==config["prompt_version"] and payload["tool_version"]==config["tool_version"]
                 and payload["analysis_status"]==job["status"]==report["job_status"]==report["analysis_evidence_status"]
                 and payload["backend_coverage"]==content["coverage"] and payload["backend_missing_conditions"]==content["alert"].get("missing_conditions",[]),"live_flow_published_identity_invalid")
    schema=json.loads((ROOT/"contracts/analysis.v1.schema.json").read_text(encoding="utf-8"))
    raw={key:payload[key] for key in schema["properties"] if key in payload};raw["facts"]=[{"fact_id":fact["fact_id"]} for fact in payload["facts"]];raw["analysis_status"]=payload["model_analysis_status"]
    flow_require(Draft202012Validator(schema).is_valid(raw) and job["status"] in ["partial","succeeded"],"live_flow_published_schema_invalid")
    chosen=[value["fact_id"] for value in raw["facts"]];timeline=raw["timeline_fact_ids"]
    citations=set(chosen)|set(timeline)|{fid for group in [raw["hypotheses"],raw["technique_mappings"]] for value in group for fid in value["supporting_fact_ids"]}
    flow_require(chosen and len(set(chosen))==len(chosen) and len(set(timeline))==len(timeline) and set(timeline)<=set(chosen)
                 and citations<=set(served["facts"]) and len(set(raw["observed_edge_ids"]))==len(raw["observed_edge_ids"])
                 and set(raw["observed_edge_ids"])<=set(served["edges"])
                 and payload["facts"]==[facts[fid] for fid in chosen] and payload["observed_edges"]==[edges[eid] for eid in raw["observed_edge_ids"]]
                 and all(set(facts[fid]["event_ids"])<=set(served["events"]) for fid in citations)
                 and all(set(edges[eid]["event_ids"])<=set(served["events"]) for eid in raw["observed_edge_ids"]),"live_flow_published_references_invalid")
    positions=[(min((int(events[eid]["event_time_mono_ns"]),int(events[eid]["sequence"]),eid) for eid in facts[fid]["event_ids"]),fid) for fid in timeline]
    flow_require(positions==sorted(positions),"live_flow_timeline_invalid")
    complete=job["status"]==raw["analysis_status"]=="succeeded" and not content["coverage"].get("gaps") and not content["coverage"].get("truncated") and not content["alert"].get("missing_conditions") and not raw["evidence_gaps"] and not raw["hypotheses"]
    flow_require(type(report.get("strict_complete")) is bool and report["strict_complete"]==complete and report.get("evidence_complete") is complete,"live_flow_completeness_mismatch")
    return {"category":report["category"],"alert_id":report["alert_id"],"job_id":job["id"],"attempt_id":attempt["id"],"snapshot_id":snapshot["id"],
            "status":"pass","technical_completed":True,"analysis_evidence_status":job["status"],"strict_complete":complete,"evidence_complete":complete,
            "provider_response_metadata_recorded":True,"raw_provider_response_recorded":False,"tool_context_limited":False,"seed_events_served":True,
            "references_valid":True,"evidence":bundle_path.relative_to(ROOT.resolve()).as_posix(),"scope_identity":(scope["host"],scope["boot"])}


def live_flow_verification():
    entry=next((stage.get("supplemental_verification",{}).get("cloud_live_flow") for stage in stages if stage.get("supplemental_verification",{}).get("cloud_live_flow") is not None),None)
    summary={"status":"not_run","technical_status":"not_run","verification_mode":"real_model","evidence_origin":"live","target":"cloud-live-model-flow",
             "scope":"Four explicit live candidates; technical publication is separate from complete evidence and P0 acceptance",
             "technical_completed":False,"strict_complete":False,"evidence_complete":False,"analysis_evidence_status":"unpublished",
             "provider_response_metadata_recorded":False,"raw_provider_response_recorded":False}
    if entry is None:return summary,False
    summary.update(status="unknown",technical_status="unknown")
    try:
        flow_require(isinstance(entry,dict) and entry.get("mode")=="real_model","live_flow_execution_mode_invalid")
        artifact,detail=artifact_json(entry["evidence"])
        flow_require(isinstance(detail,dict) and detail.get("verification_mode")=="real_model" and detail.get("evidence_origin")=="live","live_flow_evidence_mode_invalid")
        actual={"pass":"pass","fail":"fail","failed":"fail","blocked":"blocked","partial":"partial"}.get(detail.get("status"))
        flow_require(actual is not None and entry.get("status")==actual,"live_flow_evidence_status_mismatch")
        summary.update(evidence=artifact.relative_to(ROOT.resolve()).as_posix(),execution_status=entry["status"],technical_status=actual,status=actual)
        if actual!="pass":return summary,True
        reports=detail.get("reports")
        flow_require(isinstance(reports,list) and len(reports)==4 and all(isinstance(report,dict) for report in reports)
                     and {report.get("category") for report in reports}==FLOW_CATEGORIES,"live_flow_four_categories_required")
        for key in ["alert_id","job_id","attempt_id","snapshot_id"]:flow_require(len({report.get(key) for report in reports})==4,"live_flow_duplicate_identity")
        verified=[live_flow_report(artifact,report) for report in reports]
        flow_require(len({report["scope_identity"] for report in verified})==1,"live_flow_cross_scope")
        complete=all(report["strict_complete"] for report in verified)
        evidence_state="succeeded" if complete else "partial" if any(report["analysis_evidence_status"]=="partial" for report in verified) else "unpublished"
        flow_require(detail.get("technical_completed") is True and detail.get("strict_complete") is complete and detail.get("evidence_complete") is complete and detail.get("analysis_evidence_status")==evidence_state,"live_flow_summary_completeness_mismatch")
        summary.update(status="pass" if complete else "partial",technical_status="pass",technical_completed=True,strict_complete=complete,evidence_complete=complete,
                       analysis_evidence_status=evidence_state,provider_response_metadata_recorded=True,reports=[{key:value for key,value in report.items() if key!="scope_identity"} for report in verified])
    except (KeyError,OSError,ValueError,TypeError,RecursionError,AttributeError,IndexError) as error:
        code=str(error)
        summary.update(status="unknown",technical_status="unknown",reason=code if re.fullmatch(r"live_flow_[a-z_]{1,70}",code) else "live_flow_evidence_missing_or_invalid")
    return summary,True


def cloud_model_verification():
    entry=next((stage.get("supplemental_verification",{}).get("cloud_live_model") for stage in stages if stage.get("supplemental_verification",{}).get("cloud_live_model") is not None),None)
    summary={"status":"not_run","target":"cloud-live-model-smoke","verification_mode":"real_model",
             "source":"progress/stages.yaml supplemental_verification.cloud_live_model",
             "scope":"One controlled live alert/provider smoke; independent of four-case development replay and research",
             "evidence_origin":"live","provider_response_recorded":False,"raw_provider_response_recorded":False,
             "provider_response_metadata_recorded":False,"network_call_status":"not_confirmed_by_recorded_metadata"}
    if entry is None:
        summary["reason"]="no_recorded_live_model_smoke"
        return summary,False
    summary["status"]="unknown"
    if not isinstance(entry,dict) or entry.get("mode")!="real_model":
        summary["reason"]="live_model_execution_mode_invalid"
        return summary,True
    summary["execution_status"]=entry.get("status") if entry.get("status") in ["pass","fail","blocked"] else "unknown"
    try:
        artifact,detail=artifact_json(entry["evidence"])
    except (KeyError,OSError,ValueError,TypeError,RecursionError):
        summary["reason"]="live_model_evidence_missing_or_invalid"
        return summary,True
    summary["evidence"]=artifact.relative_to(ROOT.resolve()).as_posix()
    if not isinstance(detail,dict) or detail.get("verification_mode")!="real_model" or detail.get("evidence_origin")!="live" or detail.get("provider_mode")!="real":
        summary["reason"]="live_model_evidence_mode_invalid"
        return summary,True
    actual={"failed":"fail","fail":"fail","pass":"pass","blocked":"blocked"}.get(detail.get("status"))
    if actual is None or actual!=entry.get("status"):
        summary["reason"]="live_model_evidence_status_mismatch"
        return summary,True
    if detail.get("create_http_status")!=202:
        summary["reason"]="live_model_job_not_created"
        return summary,True
    # A completed API status without recorded provider/published-result proof
    # cannot be upgraded to a passed real-provider acceptance gate.
    if actual=="pass" and detail.get("provider_response_recorded") is not True:
        summary["reason"]="live_model_pass_unconfirmed"
        return summary,True
    summary.update(status=actual,job_status=detail["status"],provider_mode="real",create_http_status=202)
    for name in ["model","error_code","source_sha256","source_sha256_after"]:
        value=detail.get(name)
        pattern=r"[a-z][a-z0-9_]{0,79}" if name=="error_code" else r"[a-f0-9]{64}" if name.startswith("source_sha256") else r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}"
        if isinstance(value,str) and re.fullmatch(pattern,value):summary[name]=value
    summary["provider_response_recorded"]=detail.get("provider_response_recorded") is True
    summary["raw_provider_response_recorded"]=summary["provider_response_recorded"]
    # Actual token-usage/tool-call metadata proves a response was received;
    # it is not the complete original provider response body. Never copy the
    # served ledger, raw tools, arbitrary fields or credential variables.
    try:
        attempt_path,attempts=artifact_json((artifact.parent/"attempts.json").relative_to(ROOT.resolve()).as_posix())
        if not isinstance(attempts,list):raise ValueError()
        usage=[]
        for attempt in attempts[:16]:
            data=attempt.get("usage",{}) if isinstance(attempt,dict) else {}
            last=data.get("last_usage",{}) if isinstance(data,dict) else {}
            if not isinstance(last,dict) or data.get("provider_mode")!="real" or data.get("usage_known") is not True:continue
            observed={k:last[k] for k in ["prompt_tokens","completion_tokens","total_tokens"] if type(last.get(k)) is int and 0<=last[k]<=10**9}
            if not observed:continue
            if data.get("last_finish_reason") in ["tool_calls","stop","length","content_filter"]:observed["last_finish_reason"]=data["last_finish_reason"]
            usage.append(observed)
        summary["attempt_usage_metadata"]=usage
        if usage:
            summary["provider_response_metadata_recorded"]=True
            summary["network_call_status"]="usage_metadata_recorded_raw_body_not_saved" if not summary["raw_provider_response_recorded"] else "provider_response_recorded"
            summary["attempt_evidence"]=attempt_path.relative_to(ROOT.resolve()).as_posix()
    except (OSError,ValueError,TypeError,RecursionError):
        summary["provider_response_metadata_recorded"]=False
    return summary,True
def model_verification():
    """Summarize the latest recorded model run, never the current credentials."""
    entry=executions.get("live-model")
    summary={"status":"not_run","target":"live-model","verification_mode":"real_model",
             "source":"progress/stages.yaml latest live-model execution","scope":"unknown","evidence_origin":"unknown"}
    if entry is None:
        summary["reason"]="no_recorded_execution"
        return summary
    summary.update(status="unknown",execution_status=entry.get("status"))
    if entry.get("mode")!="real_model":
        summary["reason"]="execution_mode_mismatch"
        return summary
    try:
        evidence=entry["evidence"]
        if not isinstance(evidence,str):raise ValueError("invalid evidence path")
        artifact=(ROOT/evidence/"real-model-results.json").resolve()
        if not artifact.is_relative_to((ROOT/"artifacts").resolve()):raise ValueError("outside artifacts")
        summary["evidence"]=artifact.relative_to(ROOT.resolve()).as_posix()
        detail=json.loads(artifact.read_text(encoding="utf-8"))
    except (KeyError,OSError,ValueError,TypeError):
        summary["reason"]="model_evidence_missing_or_invalid"
        return summary
    if not isinstance(detail,dict) or detail.get("verification_mode")!="real_model":
        summary["reason"]="model_evidence_mode_invalid"
        return summary
    if detail.get("status") not in ["pass","fail","blocked"] or detail["status"]!=entry.get("status"):
        summary["reason"]="model_evidence_status_mismatch"
        return summary
    reports=detail.get("reports")
    if not isinstance(reports,list) or any(not isinstance(report,dict) for report in reports):
        summary["reason"]="model_evidence_reports_invalid"
        return summary
    if detail["status"]=="pass" and (not reports or any(report.get("status")!="pass" or report.get("provider_response_recorded") is not True for report in reports)):
        summary["reason"]="model_evidence_pass_incomplete"
        return summary
    summary["status"]=detail["status"]
    for key in ["scope","evidence_origin","run_id","code","database_scope","database_cleanup","frozen_evidence"]:
        if isinstance(detail.get(key),str):summary[key]=detail[key]
    if type(detail.get("no_real_calls_performed")) is bool:
        summary["no_real_calls_performed"]=detail["no_real_calls_performed"]
    if isinstance(detail.get("missing_variables"),list):
        summary["missing_variables"]=[name for name in detail["missing_variables"] if name in ["MODEL_BASE_URL","MODEL_ID","MODEL_API_KEY"]]
    # Keep conclusions and source pointers, not tool content, credentials or
    # arbitrary provider response fields. Full attempt evidence stays in place.
    fields=["category","status","job_status","error_code","code","provider_mode","provider_response_recorded","network_call_status","job_id","attempt_id","snapshot_id"]
    summary["reports"]=[{key:report[key] for key in fields if key in report} for report in reports]
    summary["provider_response_recorded"]=any(report.get("provider_response_recorded") is True for report in reports)
    return summary


model_mode=model_verification()
cloud_model_mode,cloud_model_recorded=cloud_model_verification()
live_flow_mode,live_flow_recorded=live_flow_verification()
if cloud_model_recorded:
    executions["cloud-live-model-smoke"]={"mode":"real_model","status":cloud_model_mode["status"],**({"evidence":cloud_model_mode["evidence"]} if "evidence" in cloud_model_mode else {})}
if live_flow_recorded:
    executions["cloud-live-model-flow"]={"mode":"real_model","status":live_flow_mode["status"],**({"evidence":live_flow_mode["evidence"]} if "evidence" in live_flow_mode else {})}


def combined_status(values):
    # A command or mode failure cannot become partial merely because another
    # mode supplied positive-path evidence. not_applicable has no gate weight.
    for status in ["fail","blocked","unknown","not_run","partial"]:
        if status in values:return status
    return "pass"


def gate(targets):
    entries={t:({**executions.get(t,{}),"status":model_mode["status"]} if t=="live-model" else executions.get(t,{"status":"not_run"})) for t in targets}
    for target,entry in entries.items():
        if target in LIVE_TARGETS and target in executions and entry.get("mode")!="live":
            entries[target]={**entry,"status":"unknown","reason":"execution_mode_mismatch"}
    values=[entry["status"] for entry in entries.values()]
    status=combined_status(values)
    return {"status":status,"targets":entries}


def live_verification():
    summary={**gate(LIVE_TARGETS),"verification_mode":"live","source":"progress/stages.yaml target-specific executions",
             "scope":"Controlled target-specific kernel/behavior/ingestion/detection qualification; each recorded source and environment only",
             "environments":[],"not_qualified":["other kernels or later source versions","continuous monitoring above detector capacity","independent research efficacy/performance"]}
    for target,entry in summary["targets"].items():
        if entry.get("mode")!="live" or not isinstance(entry.get("evidence"),str):continue
        context={"target":target,"status":entry["status"],"evidence":entry["evidence"]}
        for filename,fields in [("manifest.json",["environment_id","source_sha256","source_sha256_after","agent_version","contract_version","source_changed_during_run"]),("kernel-environment.json",["environment_id","system","architecture","btf_sha256"])]:
            try:
                _,document=artifact_json(entry["evidence"].replace("\\","/")+"/"+filename)
                if not isinstance(document,dict):continue
                for field in fields:
                    value=document.get(field)
                    if isinstance(value,str) and len(value)<=256 or type(value) in [int,bool]:context[field]=value
            except (OSError,ValueError,TypeError,RecursionError):
                continue
        summary["environments"].append(context)
    return summary


live_mode=live_verification()
docs=["README.md","docs/api.md","docs/openapi.json","docs/operations.md","docs/architecture.md","docs/capabilities.json","docs/experiments.md","docs/linux-cloud-deployment.md","progress/requirements.csv","progress/HANDOFF.md"]
groups={"DOC":{"status":"pass" if all((ROOT/p).is_file() for p in docs) else "fail","files":docs},"SENSOR":gate(["live-process","live-file","live-tcp"]),"PIPELINE":gate(["test-integration","test-agent","test-spool","resilience","live-ingest"]),"DETECTION":gate(["test-rules","replay-all","live-detection"]),"ANALYSIS":gate(["test-snapshots","test-tools","test-jobs","test-analysis","test-analysis-security","live-model"]),"UI":gate(["web-check","web-e2e"]),"OPS":gate(["ci","deploy-check","resilience","loadtest","soak","test-deploy","test-release","release-package","cloud-preflight","deploy-build"]),"RESEARCH":gate(["experiment","evaluate"])}
if live_flow_recorded:
    groups["ANALYSIS"]=gate(["test-snapshots","test-tools","test-jobs","test-analysis","test-analysis-security","live-model","cloud-live-model-flow"])
    groups["ANALYSIS"].update(technical_flow_status=live_flow_mode["technical_status"],evidence_complete=live_flow_mode["evidence_complete"],
                             qualification="technical_publication_separate_from_evidence_completeness",historical_live_smoke=cloud_model_mode)
elif cloud_model_recorded:
    groups["ANALYSIS"]=gate(["test-snapshots","test-tools","test-jobs","test-analysis","test-analysis-security","live-model","cloud-live-model-smoke"])
groups["RESEARCH"].update(status="blocked",reason="33 developmental synthetic cases only; independent live template splits, normal host-hours, model baselines and three Linux performance groups unverified")
for name in ["SENSOR","PIPELINE","DETECTION"]:
    groups[name].update(qualification="target_assertions_only",
                        scope="Recorded target command assertions only; full Definition of Done also requires every case-matrix mode and its remaining checks.")
cases=[
 ("C01","64位契约、非法版本与枚举",["contracts-check"],[],[],"tests/contracts/test_contracts.py; Go record and TypeScript/AJV golden cases"),
 ("C02","PID复用与进程实例",["test-agent"],["live-process"],[],"identity.TestPIDReuseAndBoot"),
 ("C03","成功及失败exec与映像历史",["test-agent","test-projector"],["live-process"],[],"normalize.TestExecAndFailedDoesNotAdvance; test_open_eof_and_failed_exec_no_content_or_exec_edges"),
 ("C04","非主线程exec连续性",["test-agent"],["live-process"],[],"normalize.TestNonleaderExecAliasPersistsForFutureEvents; actual kernel continuity unqualified"),
 ("C05","open/denied/EOF/正数字节",["contracts-check","test-agent","test-projector"],["live-file"],[],"normalize.TestO_RDONLYAndEOF; independent fixture truth"),
 ("C06","文件对象与候选上下文",["test-file-identity"],["live-file"],[],"identity.TestObjectAndSocketGenerations; unconfirmed lifecycle remains visible"),
 ("C07","TCP结果及发起映像",["test-agent","test-projector"],["live-tcp"],[],"unknown callback ownership diagnostic; independent pending/failure/exec fixtures"),
 ("C08","原子ACK、重复、冲突及失败",["test-integration","test-spool"],["live-ingest"],[],"test_ack_atomic_dedupe_and_conflicts; test_commit_failure_has_no_success_ack; TestACKLossRetryStableIDs"),
 ("C09","落盘恢复、队列满及丢失",["test-spool"],["live-ingest"],[],"spool.TestCrashRecoveryAndOverflow; actual kernel loss still requires live"),
 ("C10","重复与乱序回放确定性",["test-rules","replay-all"],[],[],"test_out_of_order_late_rebuild_dedupe_and_image_history; controlled replay isolation"),
 ("C11","反向Shell候选与对照",["test-rules","replay-all"],["live-detection"],[],"independent RS order/failure/maintenance fixtures"),
 ("C12","敏感访问分级与合法主体",["test-rules","replay-all"],["live-detection"],[],"independent SF open/read/eof/denied/allowlist fixtures"),
 ("C13","同对象下载执行与正常CI",["test-rules","replay-all"],["live-detection"],[],"independent DX object/sibling/script/overwrite/CI fixtures"),
 ("C14","实际worker关联与独立分支",["test-rules","replay-all"],["live-detection"],[],"independent WX worker/allowed helper/sibling fixtures"),
 ("C15","行为去重与host/boot/space隔离",["test-integration","test-rules"],["live-ingest"],[],"test_cross_host_boot_space_never_join; incident/replay and credential scopes"),
 ("C16","不可变快照及迟到重算",["test-snapshots"],[],[],"test_snapshot_immutable_after_late_event; test_building_snapshot_not_consumed"),
 ("C17","工具范围、已提供ID及边校验",["test-tools","test-analysis-security"],[],["live-model"],"test_tool_strict_scope_sql_unknown_and_no_file_content; test_unserved_and_forged_fact_rejected_even_when_in_snapshot"),
 ("C18","租约并发与唯一发布",["test-jobs","test-analysis"],[],["live-model"],"test_lease_reclaim_fences_old_worker_and_preserves_budget; test_result_unique_and_review_status_unchanged"),
 ("C19","取消、超时及持久预算",["test-jobs","test-analysis"],[],["live-model"],"test_cancel_requires_no_lease_and_never_publishes; test_budget_reservation_survives_worker_loss_and_deadline"),
 ("C20","429、非法JSON及不可用降级",["test-analysis"],[],["live-model"],"fake provider fault tests; no real-provider reliability claim"),
 ("C21","模型越权及前端文本不执行",["test-analysis-security","web-e2e"],[],["live-model"],"strict tools/result validation and browser stored HTML-text assertion"),
 ("C22","角色、理由、复核版本持久化",["test-integration","test-analysis","web-e2e"],[],[],"three roles; browser review reload; analysis cannot overwrite review"),
 ("C23","真实事件至模型解释完整闭环",["web-e2e"],["live-detection","live-ingest"],["live-model"],"browser/API fixture path passes; real event and model combined demo blocked"),
 ("C24","研究冻结输入与同口径复算",["experiment","evaluate"],[],[],"developmental fixture reproduction only; complete research requires independent real runs"),
]
# A basic live command exercises a bounded positive scenario, not every
# negative/fault/identity case that the corresponding fixture suite covers.
# These are the current command assertions, deliberately independent of optional
# new progress fields so older execution records remain readable and fail safe.
LIVE_CASE_COVERAGE={
 "C02":(["Process exec/fork/exit event kinds on one recorded host and boot"],
         ["Controlled real PID reuse with process-instance identity isolation"]),
 "C03":(["Successful and failed exec event kinds in the controlled helper"],
         ["Failed exec preserves the current image across subsequent events","Executable-object and image-history continuity on real events"]),
 "C04":(["Nonleader exec event contains old_pid different from tgid"],
         ["Post-exec alias continuity for subsequent thread-group events","Repeated nonleader exec and image-lifetime continuity"]),
 "C05":(["Zero-byte EOF read, positive-byte write and helper inode match"],
         ["Permission-denied open/read with EACCES or EPERM","Full open-only, O_PATH and positive-read semantic assertions on real events"]),
 "C06":(["Controlled helper file inode appears in the captured events"],
         ["Real file-object generation and reuse isolation","Same-object context through cross-process, unlink and reuse controls"]),
 "C07":(["Pending, established, failed and closed states in controlled active IPv4 TCP"],
         ["Socket initiator image remains pinned across later exec","Real socket-generation reuse and unknown-owner negative controls"]),
 "C08":(["Captured helper event IDs are retrievable after live upload"],
         ["ACK loss and retry after a real network interruption","Conflicting duplicate batch rejection","Real commit failure never emits a successful ACK"]),
 "C09":(["Controlled helper events persisted through live batch delivery and retrieval"],
         ["Forced collector or spool crash recovery on the target","Real spool overflow and TTL-loss controls","Independently measured kernel drops and missing intervals"]),
 "C11":(["Controlled benign connection followed by shell exec produced a reverse-shell candidate"],
         ["Real maintenance and allowed-shell negative controls","Failed or reversed-order syscall controls"]),
 "C12":(["Controlled sensitive-path activity produced a sensitive-file candidate"],
         ["Real allowed-subject and permission-denied negative controls","Full open, read and EOF content-level differential controls"]),
 "C13":(["Controlled same-object transfer, write and exec produced a download-execute candidate"],
         ["Real normal-CI and allowed-deployment negative controls","Sibling-object, overwritten-generation and script/interpreter differentiation"]),
 "C14":(["Configured controlled worker followed by command exec produced a web-command candidate"],
         ["Real independent and sibling-worker negative controls","Allowed-helper and actual production-service identity controls"]),
 "C15":(["Same-host, same-boot live event identities persisted and were retrieved"],
         ["Real cross-host and cross-boot attribution isolation","Live/replay space, credential-crossing and duplicate-isolation negative controls"]),
}
MODEL_CASE_COVERAGE={
 "C17":(["Recorded normal real-provider tool/result checks on frozen recorded input"],
         ["Adversarial real-provider out-of-scope tools, unserved IDs and forged-edge rejection"]),
 "C18":(["Recorded real-provider attempts on frozen recorded input"],
         ["Real-provider concurrent lease reclaim and stale-worker fencing","Crash or duplicate publication during real-provider latency"]),
 "C19":(["Recorded bounded real-provider attempts on frozen recorded input"],
         ["Real-provider cancellation, deadline, persistent-budget interruption and worker-loss controls"]),
 "C20":([],["Actual provider HTTP 429 recovery","Actual provider invalid-JSON, unavailable and failure-fallback controls"]),
 "C21":(["Recorded normal real-provider read-only tool use on frozen recorded input"],
         ["Adversarial real-provider output attempting forbidden tools or host commands","Actual provider executable or HTML payload through the display path"]),
}
case_rows=[]
for case_id,description,fixture,live,model,scope in cases:
    if case_id=="C23":
        if live_flow_recorded:
            model=["cloud-live-model-flow"]
            scope="Controlled live ingestion/detection status="+gate(["live-detection","live-ingest"])["status"]+"; four-alert technical flow="+live_flow_mode["technical_status"]+"; evidence completeness="+live_flow_mode["analysis_evidence_status"]+"; historical live smoke="+cloud_model_mode["status"]+" retained separately"
        else:
            model=model+["cloud-live-model-smoke"]
            scope="Controlled live ingestion/detection status="+gate(["live-detection","live-ingest"])["status"]+"; one live-alert provider smoke="+cloud_model_mode["status"]+"; development replay remains separate"
            if "error_code" in cloud_model_mode:scope+=" ("+cloud_model_mode["error_code"]+")"
    modes={name:gate(targets) if targets else {"status":"not_applicable","targets":{}} for name,targets in [("fixture",fixture),("live",live),("real_model",model)]}
    live_target_status=modes["live"]["status"]
    model_target_status=modes["real_model"]["status"]
    observed_live,missing_live=LIVE_CASE_COVERAGE.get(case_id,([],[]))
    observed_model,missing_model=MODEL_CASE_COVERAGE.get(case_id,([],[]))
    if missing_live and live_target_status=="pass":modes["live"]["status"]="partial"
    if missing_model and model_target_status=="pass":
        modes["real_model"]["status"]="partial" if observed_model else "not_run"
    if live_target_status!="pass":observed_live=[]
    if model_target_status!="pass":observed_model=[]
    if case_id=="C23":
        observed_live=["Controlled live ingestion and four-class candidate-detection target assertions"] if live_target_status=="pass" else []
        if live_flow_recorded:
            observed_model=["Four live-alert real-provider explanations published with validated references and complete seed provision, without context truncation"] if live_flow_mode["technical_completed"] else []
            missing_model=[] if live_flow_mode["evidence_complete"] else ["Complete evidence remains unqualified; retain frozen sensor coverage and candidate-condition gaps separately from technical publication"]
        else:
            observed_model=["One live-alert real-provider explanation completed"] if cloud_model_mode["status"]=="pass" else []
            missing_model=[] if cloud_model_mode["status"]=="pass" else ["Complete validated real-provider explanation on live frozen evidence"]
    status=combined_status([mode["status"] for mode in modes.values()])
    if case_id=="C24":status="blocked"
    case_rows.append({"case_id":case_id,"description":description,"fixture":modes["fixture"]["status"],"live":modes["live"]["status"],"real_model":modes["real_model"]["status"],"overall":status,"scope":scope,
                      "live_target_status":live_target_status,"observed_live_scope":observed_live,"missing_live_checks":missing_live,
                      "real_model_target_status":model_target_status,"real_model_evidence_origin":cloud_model_mode["evidence_origin"] if case_id=="C23" else model_mode["evidence_origin"] if model else "not_applicable",
                      "observed_real_model_scope":observed_model,"missing_real_model_checks":missing_model,
                      "evidence_paths":";".join(x["evidence"] for mode in modes.values() for x in mode["targets"].values() if "evidence" in x),
                      "real_model_technical_status":live_flow_mode["technical_status"] if case_id=="C23" and live_flow_recorded else "not_applicable",
                      "analysis_evidence_status":live_flow_mode["analysis_evidence_status"] if case_id=="C23" and live_flow_recorded else "not_recorded",
                      "strict_complete":live_flow_mode["strict_complete"] if case_id=="C23" and live_flow_recorded else None,
                      "evidence_complete":live_flow_mode["evidence_complete"] if case_id=="C23" and live_flow_recorded else None,
                      "historical_live_smoke_status":cloud_model_mode["status"] if case_id=="C23" and live_flow_recorded else "not_applicable"})
with (ROOT/"progress/acceptance_cases.csv").open("w",newline="",encoding="utf-8") as f:
    writer=csv.DictWriter(f,fieldnames=list(case_rows[0]));writer.writeheader()
    writer.writerows({key:json.dumps(value,ensure_ascii=False) if isinstance(value,list) else value for key,value in row.items()} for row in case_rows)
case_matrix_complete=all(row["overall"]=="pass" for row in case_rows)
complete=all(g["status"]=="pass" for g in groups.values()) and case_matrix_complete
limits=[
    "Kernel verifier/load/attach passed on the recorded target and source versions only; this is not general Linux compatibility." if gate(["doctor-live"])["status"]=="pass" else "Kernel verifier/load/attach qualification incomplete; recorded doctor-live status="+gate(["doctor-live"])["status"]+".",
    "Controlled process/file/TCP behaviors passed on their recorded kernel/source versions; broader sensor coverage remains unqualified." if groups["SENSOR"]["status"]=="pass" else "Controlled process/file/TCP qualification incomplete; SENSOR status="+groups["SENSOR"]["status"]+".",
    "Controlled live four-class helpers and temporary rule activation passed; independent business coverage and held-out efficacy remain unqualified." if gate(["live-detection"])["status"]=="pass" else "Controlled live four-class detection qualification incomplete; live-detection status="+gate(["live-detection"])["status"]+".",
    "Process cwd remains uncollected; cwd-based allowlists and independent real-service coverage remain unqualified.",
    "Detector now uses a byte-budgeted full-history rebuild after the historical 10,000-event blocker; no rolling checkpoints or automatic retention support unbounded continuous production monitoring.",
    "Target command pass does not complete case-matrix identity, negative or fault checks; see observed_live_scope, missing_live_checks and per-case model scope.",
    "No validated real-model accuracy or independent semantic-quality, normal-host-hour false-positive or sensor-overhead study.",
    "Container configuration exists; fresh Docker build/start remains unqualified: deploy-build="+gate(["deploy-build"])["status"]+", deploy-check="+gate(["deploy-check"])["status"]+"."]
if cloud_model_recorded:
    limits.append("Historical controlled live-alert model smoke status="+cloud_model_mode["status"]+"; it is separate from newer flow validation and does not establish research effectiveness.")
if live_flow_recorded:
    limits.append("Four-alert live technical flow status="+live_flow_mode["technical_status"]+"; evidence status="+live_flow_mode["analysis_evidence_status"]+"; technical publication does not complete evidence gaps, case-matrix negatives or P0.")
result={"definition_of_done_version":"guide-v1.0-section-13","overall":"complete" if complete else "blocked","P0_complete":complete,"groups":groups,"verification_modes":{"fixture":"see target-specific executions; CI covers engineering invariants","live":live_mode,"real_model":model_mode,"real_model_live_smoke":cloud_model_mode},"known_implementation_limits":limits}
result["verification_modes"]["real_model_live_flow"]=live_flow_mode
result["cases"]=case_rows
result["case_matrix_complete"]=case_matrix_complete
(ROOT/"progress/final_acceptance.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
if os.getenv("EVIDENCE_DIR"):(Path(os.environ["EVIDENCE_DIR"])/"final_acceptance.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
print(json.dumps({"overall":result["overall"],"P0_complete":complete,"groups":{name:value["status"] for name,value in groups.items()},"report":"progress/final_acceptance.json"},ensure_ascii=False))
raise SystemExit(0 if complete else 3)
