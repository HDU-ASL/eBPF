import json
import threading
import time
from pathlib import Path
from fastapi import HTTPException
from backend.app.db import Session
from backend.app.domain.contracts import canonical
from backend.app.domain.models import AnalysisJob,AnalysisAttempt,Snapshot
from backend.app.analysis.jobs import claim,check,renew,reserve,settle,finish,fail_without_lease
from backend.app.analysis.tools import execute,SCHEMAS,require_snapshot
from backend.app.analysis.provider import RealProvider,ProviderError,strict_tools

ROOT=Path(__file__).resolve().parents[3]
PROMPT=(ROOT/"backend/app/analysis/prompt.v1.txt").read_text(encoding="utf-8")


def run_claim(item,provider=None):
    job_id,token=item["id"],item["token"];stop=threading.Event()
    def heartbeat():
        while not stop.wait(5):
            try:
                with Session.begin() as s:renew(s,job_id,token)
            except Exception:stop.set()
    thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
    try:
        if provider is None:
            if item["config"]["provider_mode"]=="unconfigured":raise ProviderError("provider_unconfigured")
            provider=RealProvider(item["config"])
        if provider.mode!=item["config"]["provider_mode"]:raise ProviderError("provider_mode_mismatch")
        with Session() as s:
            snapshot=s.get(Snapshot,s.get(AnalysisJob,job_id).snapshot_id)
            require_snapshot(snapshot)
            initial={"alert":snapshot.content["alert"],"coverage":snapshot.content["coverage"],"instruction":"Choose read-only tools; no facts have yet been served."}
        messages=[{"role":"system","content":PROMPT},{"role":"user","content":json.dumps(initial,ensure_ascii=False)}]
        tool_selected=False
        while True:
            with Session.begin() as s:
                job=check(s,job_id,token)
                # UTF-8 bytes plus fixed overhead are a conservative token upper bound.
                estimate=len(canonical(messages))+len(canonical(strict_tools()))+512
                reserve(s,job_id,token,"rounds",input_tokens=estimate,output_tokens=1500)
                remaining=(int(job.deadline)-time.time_ns())/10**9
            try:response=provider.request(messages,1500,remaining,first=not tool_selected)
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
                attempt.usage={**attempt.usage,"provider_mode":provider.mode,"last_usage":usage,"usage_known":known,"model":item["config"]["model"],"temperature":item["config"]["temperature"]}
            message=response["message"]
            # Never persist unvalidated fragments or internal reasoning.
            calls=message.get("tool_calls") or []
            if calls:
                messages.append({"role":"assistant","content":message.get("content"),"tool_calls":calls})
                for call in calls:
                    function=call.get("function",{});name=function.get("name","")
                    try:
                        args=json.loads(function.get("arguments","{}"))
                        if not isinstance(args,dict):raise ValueError()
                        optional=set(SCHEMAS.get(name,{}).get("properties",{}))-set(SCHEMAS.get(name,{}).get("required",[]))
                        args={k:v for k,v in args.items() if v is not None or k not in optional}
                    except (ValueError,TypeError):args={"invalid_json":True}
                    with Session.begin() as s:out=execute(s,job_id,token,name,args)
                    messages.append({"role":"tool","tool_call_id":call.get("id","invalid"),"content":canonical(out).decode("utf-8")})
                    if out["status"] in ["ok","partial"]:tool_selected=True
                continue
            try:
                result=json.loads(message.get("content") or "")
                if not isinstance(result,dict):raise HTTPException(422,"analysis_schema_invalid")
                if not tool_selected:raise HTTPException(422,"tool_choice_required")
                with Session.begin() as s:
                    job=check(s,job_id,token)
                    state="partial" if result.get("evidence_gaps") or result.get("hypotheses") or not result.get("facts") else "succeeded"
                    finish(s,job_id,token,state,result)
                return
            except (ValueError,TypeError,HTTPException) as e:
                with Session.begin() as s:
                    job=check(s,job_id,token);b=dict(job.budget)
                    if b["repairs"]>=1:raise ProviderError("analysis_validation_failed")
                    b["repairs"]+=1;job.budget=b
                messages.append({"role":"assistant","content":str(message.get("content",""))[:12000]})
                messages.append({"role":"user","content":"One bounded repair allowed. Return schema-compliant JSON using only served IDs. Error: "+(str(e.detail) if isinstance(e,HTTPException) else "invalid_json")})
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
