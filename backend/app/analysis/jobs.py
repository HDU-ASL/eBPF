import hashlib
import os
import time
from sqlalchemy import select,or_
from fastapi import HTTPException
from backend.app.domain.contracts import canonical
from backend.app.domain.models import Alert,AnalysisJob,AnalysisAttempt,AnalysisResult,Idempotency,Snapshot
from backend.app.security import lock
from backend.app.analysis.snapshots import freeze

TERMINAL={"succeeded","partial","failed","cancelled"}


def analyzer_config():
    from urllib.parse import urlsplit
    protocol=os.getenv("MODEL_PROTOCOL","openai")
    if protocol not in ["openai","deepseek"]:raise HTTPException(422,"model_protocol_invalid")
    endpoint=urlsplit(os.getenv("MODEL_BASE_URL",""))
    if endpoint.username or endpoint.password or endpoint.query or endpoint.fragment:raise HTTPException(422,"model_url_must_not_contain_credentials")
    return {"version":1,"prompt_version":"2","tool_version":"1","tool_context_version":4,"protocol":protocol,"provider_mode":"real" if os.getenv("MODEL_BASE_URL") and os.getenv("MODEL_ID") and os.getenv("MODEL_API_KEY") else "unconfigured","model":os.getenv("MODEL_ID","unconfigured"),"provider_url":os.getenv("MODEL_BASE_URL",""),"temperature":0,"limits":{"wall_seconds":60,"rounds":4,"tools":6,"events":200,"tool_bytes":262144,"single_tool_bytes":65536,"input_tokens":36000,"per_round_input_tokens":12000,"output_tokens":6000}}


def create_job(s,alert_id,user_id,key,config=None):
    config=config or analyzer_config();request_digest=hashlib.sha256(canonical({"alert_id":alert_id,"config":config})).hexdigest()
    identity=hashlib.sha256((user_id+":"+key).encode()).hexdigest()
    lock(s,"idempotency:"+identity)
    old=s.get(Idempotency,identity)
    if old:
        if old.digest!=request_digest:raise HTTPException(409,"idempotency_content_conflict")
        return {"id":old.job_id,"existing":True}
    s.add(Idempotency(id=identity,digest=request_digest,job_id=None));s.flush()
    alert=s.get(Alert,alert_id)
    if not alert:raise HTTPException(404,"alert_not_found")
    # The projector takes the partition lock before touching alerts. Preserve
    # that order here: alert-row -> partition would deadlock with a rebuild.
    lock(s,"detector:"+":".join([alert.space,alert.host_id,alert.boot_id]))
    alert=s.scalar(select(Alert).where(Alert.id==alert_id).with_for_update().execution_options(populate_existing=True))
    if alert.payload.get("match_status","matched")!="matched":raise HTTPException(409,"alert_evidence_invalidated")
    snapshot=freeze(s,alert)
    config_hash=hashlib.sha256(canonical(config)).hexdigest()
    natural=": ".join([alert_id,snapshot.id,config_hash,"0"])
    lock(s,"job:"+natural)
    job=s.scalar(select(AnalysisJob).where(AnalysisJob.alert_id==alert_id,AnalysisJob.snapshot_id==snapshot.id,AnalysisJob.config_hash==config_hash,AnalysisJob.replicate_id==0))
    if not job:
        job=AnalysisJob(alert_id=alert_id,snapshot_id=snapshot.id,config_hash=config_hash,config=config,budget={"rounds":0,"tools":0,"events":[],"tool_bytes":0,"input_tokens":0,"output_tokens":0,"repairs":0,"unknown_reservations":0});s.add(job);s.flush()
    s.get(Idempotency,identity).job_id=job.id
    return {"id":job.id,"snapshot_id":job.snapshot_id,"status":job.status,"existing":False}


def check(s,job_id,token,now=None):
    now=time.time_ns() if now is None else now
    job=s.scalar(select(AnalysisJob).where(AnalysisJob.id==job_id).with_for_update())
    if not job or job.status!="running" or job.lease_token!=token or int(job.lease_until)<=now or job.cancel_requested or int(job.deadline)<=now:
        raise HTTPException(409,"lease_cancel_or_deadline_invalid")
    return job


def claim(s,now=None,job_id=None):
    now=time.time_ns() if now is None else now
    # Reclaim only expired running tasks. Persistent original deadline/usage survive.
    stale=list(s.scalars(select(AnalysisJob).where(AnalysisJob.status=="running",AnalysisJob.lease_until<=now).with_for_update(skip_locked=True)))
    for job in stale:
        job.status="cancelled" if job.cancel_requested else "failed" if int(job.deadline)<=now else "queued"
        if job.status=="failed":job.error_code="deadline_exceeded"
    s.flush()
    q=select(AnalysisJob).where(or_(AnalysisJob.status=="queued",(AnalysisJob.status=="retry_wait")&(AnalysisJob.retry_after<=now)))
    if job_id:q=q.where(AnalysisJob.id==job_id)
    job=s.scalar(q.order_by(AnalysisJob.id).with_for_update(skip_locked=True).limit(1))
    if not job:return None
    snapshot=s.get(Snapshot,job.snapshot_id)
    if not snapshot or snapshot.status!="ready":job.status="failed";job.error_code="snapshot_not_ready";return None
    if job.cancel_requested:job.status="cancelled";return None
    if not int(job.first_claim_at):job.first_claim_at=now;job.deadline=now+job.config["limits"]["wall_seconds"]*10**9
    if int(job.deadline)<=now:job.status="failed";job.error_code="deadline_exceeded";return None
    job.status="running";job.lease_token+=1;job.lease_until=now+15*10**9
    attempt=AnalysisAttempt(id=f"{job.id}:{job.lease_token}",job_id=job.id,lease_token=job.lease_token,served={"events":[],"facts":[],"edges":[]},usage={})
    s.add(attempt);s.flush()
    return {"id":job.id,"token":job.lease_token,"attempt_id":attempt.id,"config":job.config,"deadline":int(job.deadline)}


def renew(s,job_id,token,now=None):
    now=time.time_ns() if now is None else now
    job=check(s,job_id,token,now);job.lease_until=min(now+15*10**9,int(job.deadline));return int(job.lease_until)


def cancel(s,job_id):
    job=s.scalar(select(AnalysisJob).where(AnalysisJob.id==job_id).with_for_update())
    if not job:raise HTTPException(404,"job_not_found")
    if job.status in TERMINAL:return {"id":job.id,"status":job.status}
    job.cancel_requested=True
    if job.status in ["queued","retry_wait"]:job.status="cancelled"
    return {"id":job.id,"status":job.status,"cancel_requested":True}


def reserve(s,job_id,token,kind,input_tokens=0,output_tokens=0,now=None):
    job=check(s,job_id,token,now);b=dict(job.budget);limits=job.config["limits"]
    if kind not in ["rounds","tools"] or any(type(v) is not int or v<0 for v in [input_tokens,output_tokens]):
        raise HTTPException(409,"budget_reservation_invalid")
    b[kind]+=1
    if b[kind]>limits[kind]:raise HTTPException(409,"budget_"+kind+"_exhausted")
    if kind=="rounds":
        if input_tokens>limits["per_round_input_tokens"]:raise HTTPException(409,"round_input_exceeded")
        b["input_tokens"]+=input_tokens;b["output_tokens"]+=output_tokens;b["unknown_reservations"]+=1
        if b["input_tokens"]>limits["input_tokens"] or b["output_tokens"]>limits["output_tokens"]:raise HTTPException(409,"token_budget_exhausted")
    job.budget=b;return b


def settle(s,job_id,token,reserved_input,reserved_output,actual_input,actual_output,now=None):
    job=check(s,job_id,token,now);b=dict(job.budget)
    if any(type(v) is not int or v<0 for v in [reserved_input,reserved_output]):raise HTTPException(409,"budget_reservation_invalid")
    if any(v is not None and (type(v) is not int or v<0) for v in [actual_input,actual_output]):raise HTTPException(409,"provider_usage_invalid")
    if actual_input is not None and actual_output is not None:
        if b["unknown_reservations"]<1 or b["input_tokens"]<reserved_input or b["output_tokens"]<reserved_output:raise HTTPException(409,"budget_reservation_invalid")
        if actual_input>reserved_input or actual_output>reserved_output:raise HTTPException(409,"provider_usage_over_reserved")
        b["input_tokens"]-=reserved_input-actual_input;b["output_tokens"]-=reserved_output-actual_output;b["unknown_reservations"]-=1
    job.budget=b


def finish(s,job_id,token,status,result=None,error=None,now=None):
    job=check(s,job_id,token,now)
    if status not in ["succeeded","partial","failed"]:raise ValueError("invalid final status")
    if status in ["succeeded","partial"] and result is None:raise ValueError("validated result required")
    if result is not None:
        from backend.app.analysis.validator import validate
        validated=validate(s,job_id,token,result)
        validated["model_analysis_status"]=validated["analysis_status"]
        validated["analysis_status"]=status
        s.add(AnalysisResult(id=f"{job_id}:1",job_id=job_id,attempt_id=f"{job_id}:{token}",payload=validated))
    job.status=status;job.error_code=error
    return {"id":job_id,"status":status}


def fail_without_lease(s,job_id,token,error,now=None):
    now=time.time_ns() if now is None else now
    job=s.scalar(select(AnalysisJob).where(AnalysisJob.id==job_id).with_for_update())
    if job and job.status=="running" and job.lease_token==token:
        if job.cancel_requested:job.status="cancelled";job.error_code=error
        elif int(job.deadline)<=now:job.status="failed";job.error_code="deadline_exceeded"
        elif int(job.lease_until)>now:job.status="failed";job.error_code=error
        # An expired owner cannot turn a recoverable task into a terminal
        # failure. The queue reclaimer retains its deadline and reservations.
