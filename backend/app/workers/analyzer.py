import json
import threading
import time
from pathlib import Path
from fastapi import HTTPException
from backend.app.db import Session
from backend.app.domain.contracts import canonical
from backend.app.domain.models import AnalysisJob,AnalysisAttempt,Snapshot
from backend.app.analysis.jobs import claim,check,renew,reserve,settle,finish,fail_without_lease
from backend.app.analysis.tools import execute,SCHEMAS,require_snapshot,compact_response,deferred_response,ordered_facts
from backend.app.analysis.provider import RealProvider,ProviderError,build_request
from backend.app.json_bounds import loads as load_json

ROOT=Path(__file__).resolve().parents[3]
PROMPTS={version:(ROOT/f"backend/app/analysis/prompt.v{version}.txt").read_text(encoding="utf-8") for version in ["1","2"]}
PROMPT=PROMPTS["2"]
HEARTBEAT_SECONDS=5
VALIDATION_ERRORS=frozenset(["invalid_json","analysis_schema_invalid","tool_choice_required","duplicate_fact_reference","duplicate_edge_reference","unserved_or_forged_reference","timeline_fact_not_selected","duplicate_timeline","snapshot_reference_not_closed","timeline_order_invalid","fact_source_unserved","edge_source_unserved","snapshot_not_ready","snapshot_digest_mismatch","analysis_validation_error"])


def publication_state(result,initial,tool_limited=False):
    coverage=initial["coverage"]
    limited=tool_limited or coverage.get("truncated") or coverage.get("gaps") or initial["alert"].get("missing_conditions")
    return "partial" if limited or result.get("analysis_status")=="partial" or result.get("evidence_gaps") or result.get("hypotheses") or not result.get("facts") else "succeeded"


def compact_denied_history(messages,sent_prefix):
    """Summarize only zero-evidence denials already sent in a previous round."""
    compacted=[];index=0
    while index<len(messages):
        message=messages[index];calls=message.get("tool_calls")
        eligible=message.get("role")=="assistant" and isinstance(calls,list) and calls and all(isinstance(call,dict) and isinstance(call.get("id"),str) for call in calls)
        if eligible and len({call["id"] for call in calls})==len(calls):
            end=index+1
            while end<min(sent_prefix,len(messages)) and messages[end].get("role")=="tool":end+=1
            replies=messages[index+1:end]
            if len(replies)==len(calls) and [reply.get("tool_call_id") for reply in replies]==[call["id"] for call in calls]:
                try:
                    payloads=[load_json(reply["content"]) for reply in replies]
                    denied=all(payload.get("status")=="denied" and not any(payload.get(key) for key in ["items","facts","edges","returned_event_ids","returned_fact_ids","returned_edge_ids"]) for payload in payloads)
                except (ValueError,TypeError,KeyError,AttributeError):denied=False
                if denied:
                    compacted.append({"role":"user","content":"A previous read-only tool request was denied and returned no evidence. Consult the available tool schemas."})
                    index=end;continue
        compacted.append(message);index+=1
    return compacted


def with_tool_response(messages,call_id,name,out):
    """Build the exact next history without removing previously served evidence."""
    updated=[*messages,{"role":"tool","tool_call_id":call_id,"content":canonical(out).decode("utf-8")}]
    if name=="get_alert" and out["status"] in ["ok","partial"] and out.get("items"):
        updated[1]={"role":"user","content":"Analyze the bound alert using the frozen evidence returned by the read-only tools."}
    return updated


def response_context_guard(config,messages,call_id,name,remaining_calls,input_remaining,pending_replies=()):
    """Leave room for one final answer and one bounded repair before serving IDs.

    Limits remain conservative wire-byte estimates. A tool's per-body allowance
    alone cannot ensure the next complete model request fits the round budget.
    Divide the currently available space among any parallel replies, and keep
    the schema, full existing tool history and a repair margin in the estimate.
    """
    base=len(canonical(build_request(config,messages,1500,final=True)))+512
    ceiling=min(config["limits"]["per_round_input_tokens"]-512,input_remaining//2-512)
    if config.get("tool_context_version") in [2,3,4]:ceiling=min(config["limits"]["per_round_input_tokens"],input_remaining)
    share=base+max(0,ceiling-base)//remaining_calls
    def fits(out):
        history=with_tool_response(messages,call_id,name,out)
        if config.get("tool_context_version") in [2,3,4]:
            history=[*history,*pending_replies]
            return len(canonical(build_request(config,history,1500,final=True)))+512<=ceiling
        return len(canonical(build_request(config,history,1500,final=True)))+512<=min(ceiling,share)
    return fits


def validation_error_code(error):
    code=error.detail if isinstance(error,HTTPException) else "invalid_json"
    return code if isinstance(code,str) and code in VALIDATION_ERRORS else "analysis_validation_error"


def repair_instruction(config,messages,code,result,content,served,final_only):
    base="Repair JSON once; cite only served IDs. Error: "+code
    repair={"role":"user","content":base}
    if config.get("tool_context_version") not in [3,4] or code!="timeline_order_invalid" or not isinstance(result,dict):return repair
    values=result.get("facts")
    if not isinstance(values,list):return repair
    # Never echo arbitrary provider text/IDs. A hint may only reorder exact IDs
    # already sent in this attempt and selected in the failed structured result.
    chosen={fact.get("fact_id") for fact in values if isinstance(fact,dict) and isinstance(fact.get("fact_id"),str)}&set(served["facts"])
    ordered=[fact["fact_id"] for fact in ordered_facts(content,[fact for fact in content["facts"] if fact["fact_id"] in chosen])]
    if not ordered or len(ordered)>20:return repair
    hint={"role":"user","content":base+"; canonical selected fact IDs (display order, not causality): "+json.dumps(ordered,separators=(",",":"))}
    estimate=len(canonical(build_request(config,[*messages,hint],1500,final=final_only)))+512
    return hint if estimate<=config["limits"]["per_round_input_tokens"] else repair


def run_claim(item,provider=None):
    job_id,token=item["id"],item["token"];stop=threading.Event()
    def heartbeat():
        while not stop.wait(HEARTBEAT_SECONDS):
            try:
                with Session.begin() as s:renew(s,job_id,token)
            except HTTPException:stop.set()
            except Exception:
                # A transient database outage does not prove lease loss. Retry
                # renewal; every tool/result write still checks the live lease.
                continue
    thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
    try:
        if provider is None:
            if item["config"]["provider_mode"]=="unconfigured":raise ProviderError("provider_unconfigured")
            provider=RealProvider(item["config"])
        if provider.mode!=item["config"]["provider_mode"]:raise ProviderError("provider_mode_mismatch")
        with Session() as s:
            snapshot=s.get(Snapshot,s.get(AnalysisJob,job_id).snapshot_id)
            require_snapshot(snapshot)
            basis={"alert":snapshot.content["alert"],"coverage":snapshot.content["coverage"]}
            # The full alert (including seed/hash/quality lists) is available
            # from get_alert. Repeating it in the initial message consumes the
            # next round's budget before any additional evidence is requested.
            summary={key:basis["alert"][key] for key in ["alert_id","category","subject_ids","object_ids","missing_conditions","evidence_version"] if key in basis["alert"]}
            initial={"initial_context_version":2,"scope":snapshot.content["scope"],"alert":summary,"seed_event_count":len(basis["alert"]["seed_event_ids"]),"coverage":basis["coverage"],"instruction":"Choose read-only tools; get_alert contains full alert details. No facts have yet been served."}
        prompt=PROMPTS.get(item["config"].get("prompt_version","1"))
        if prompt is None:raise ProviderError("prompt_version_invalid")
        messages=[{"role":"system","content":prompt},{"role":"user","content":json.dumps(initial,ensure_ascii=False)}]
        tool_selected=False;sent_prefix=0;final_only=False;tool_limited=False;core_served=False
        while True:
            with Session.begin() as s:
                job=check(s,job_id,token)
                # UTF-8 bytes plus fixed overhead are a conservative token upper bound.
                estimate=len(canonical(build_request(item["config"],messages,1500,first=not tool_selected)))+512
                if estimate>job.config["limits"]["per_round_input_tokens"]:
                    messages=compact_denied_history(messages,sent_prefix)
                    estimate=len(canonical(build_request(item["config"],messages,1500,first=not tool_selected)))+512
                # Preserve every served fact and source reference. When context
                # is nearly full, spend remaining capacity on the answer rather
                # than repeating definitions for tools we cannot afford to use.
                final_only=final_only or (tool_selected and (
                    core_served or tool_limited or estimate>job.config["limits"]["per_round_input_tokens"]-1500
                    or job.budget["rounds"]>=job.config["limits"]["rounds"]-1
                    or job.budget["tools"]>=job.config["limits"]["tools"]))
                if final_only:
                    estimate=len(canonical(build_request(item["config"],messages,1500,final=True)))+512
                reserve(s,job_id,token,"rounds",input_tokens=estimate,output_tokens=1500)
                attempt=s.get(AnalysisAttempt,f"{job_id}:{token}")
                attempt.usage={**attempt.usage,"initial_context_version":2,"tool_context_version":item["config"].get("tool_context_version",0)}
                remaining=(int(job.deadline)-time.time_ns())/10**9
            sent_prefix=len(messages)
            try:response=provider.request(messages,1500,remaining,first=not tool_selected,cancel_event=stop,final=final_only)
            except ProviderError as e:
                if e.retryable:
                    with Session.begin() as s:
                        job=check(s,job_id,token);job.retries+=1;retry=job.retries<=2 and job.budget["rounds"]<job.config["limits"]["rounds"] and int(job.deadline)-time.time_ns()>5*10**9
                    if retry:
                        if stop.wait(2 if job.retries==1 else 5):raise ProviderError("cancelled_or_lease_lost")
                        continue
                raise
            with Session.begin() as s:
                usage=response["usage"]
                settle(s,job_id,token,estimate,1500,usage.get("prompt_tokens"),usage.get("completion_tokens"))
                attempt=s.get(AnalysisAttempt,f"{job_id}:{token}")
                known=all(type(usage.get(key)) is int and usage[key]>=0 for key in ["prompt_tokens","completion_tokens"])
                attempt.usage={**attempt.usage,"provider_mode":provider.mode,"protocol":item["config"].get("protocol","openai"),"last_usage":usage,"usage_known":known,"model":item["config"]["model"],"temperature":item["config"]["temperature"]}
                attempt.usage={**attempt.usage,"last_finish_reason":response.get("finish_reason"),"final_only":final_only}
            message=response["message"]
            # Never persist unvalidated fragments or internal reasoning.
            calls=message.get("tool_calls") or []
            if calls:
                if final_only:raise ProviderError("provider_tool_after_final_request")
                messages.append({"role":"assistant","content":message.get("content"),"tool_calls":calls})
                reply_start=len(messages);replies={}
                priority=next((call for call in calls if call.get("function",{}).get("name")=="get_alert"),None) if item["config"].get("tool_context_version") in [2,3,4] else None
                ordered=([priority]+[call for call in calls if call is not priority]) if priority is not None else calls
                for call_number,call in enumerate(ordered):
                    function=call.get("function",{});name=function.get("name","")
                    try:
                        args=load_json(function.get("arguments","{}"))
                        if not isinstance(args,dict):raise ValueError()
                        optional=set(SCHEMAS.get(name,{}).get("properties",{}))-set(SCHEMAS.get(name,{}).get("required",[]))
                        args={k:v for k,v in args.items() if v is not None or k not in optional}
                    except (ValueError,TypeError):args={"invalid_json":True}
                    with Session.begin() as s:
                        job=check(s,job_id,token)
                        pending=[{"role":"tool","tool_call_id":future["id"],"content":canonical(deferred_response(snapshot.content,snapshot.id)).decode("utf-8")} for future in ordered[call_number+1:]] if item["config"].get("tool_context_version") in [2,3,4] else []
                        guard=response_context_guard(item["config"],messages,call.get("id","invalid"),name,len(calls)-call_number,job.config["limits"]["input_tokens"]-job.budget["input_tokens"],pending) if item["config"].get("tool_context_version") in [1,2,3,4] else None
                        out=execute(s,job_id,token,name,args,response_fits=guard,response_view=(lambda value:compact_response(value,item["config"]["tool_context_version"])) if guard is not None else None,defer=priority is not None and call is not priority)
                    messages=with_tool_response(messages,call.get("id","invalid"),name,out)
                    replies[call["id"]]=messages[-1]
                    core_served=core_served or (item["config"].get("tool_context_version") in [2,3,4] and name=="get_alert" and out["status"]=="ok" and bool(out["returned_fact_ids"]))
                    tool_limited=tool_limited or bool(out["coverage"].get("tool_context_limited"))
                    if out["status"] in ["ok","partial"]:tool_selected=True
                messages=[*messages[:reply_start],*[replies[call["id"]] for call in calls]]
                continue
            result=None
            try:
                result=load_json(message.get("content") or "")
                if not isinstance(result,dict):raise HTTPException(422,"analysis_schema_invalid")
                if not tool_selected:raise HTTPException(422,"tool_choice_required")
                with Session.begin() as s:
                    job=check(s,job_id,token)
                    state=publication_state(result,basis,tool_limited)
                    finish(s,job_id,token,state,result)
                return
            except (ValueError,TypeError,HTTPException) as e:
                with Session.begin() as s:
                    job=check(s,job_id,token);b=dict(job.budget)
                    code=validation_error_code(e)
                    attempt=s.get(AnalysisAttempt,f"{job_id}:{token}")
                    previous=attempt.usage.get("validation_errors",[])
                    attempt.usage={**attempt.usage,"validation_errors":[*[value for value in previous if value in VALIDATION_ERRORS][-1:],code]}
                    can_repair=b["repairs"]<1
                    if can_repair:b["repairs"]+=1;job.budget=b
                    repair=repair_instruction(item["config"],messages,code,result,snapshot.content,attempt.served,final_only)
                if not can_repair:raise ProviderError("analysis_validation_failed")
                messages.append(repair)
    except Exception as e:
        code=e.code if isinstance(e,ProviderError) else str(e.detail) if isinstance(e,HTTPException) else type(e).__name__
        with Session.begin() as s:fail_without_lease(s,job_id,token,code)
    finally:
        stop.set();thread.join(timeout=1)


def once():
    with Session.begin() as s:item=claim(s)
    if item:run_claim(item);return True
    return False


if __name__=="__main__":
    import argparse
    parser=argparse.ArgumentParser();parser.add_argument("--once",action="store_true");args=parser.parse_args()
    if args.once:once()
    else:
        while True:
            try:
                if not once():time.sleep(.2)
            except Exception as e:
                print({"event":"analyzer_failed","error_type":type(e).__name__},flush=True);time.sleep(1)
