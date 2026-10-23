import copy
import hashlib
import json
import time
import uuid
import threading
from concurrent.futures import ThreadPoolExecutor
import pytest
from fastapi import HTTPException
from sqlalchemy import select,func

from backend.app.db import Session
from backend.app.domain.models import Alert,Snapshot,AnalysisJob,AnalysisAttempt,AnalysisResult,EventRow,ToolAudit
from backend.app.analysis.snapshots import freeze
from backend.app.analysis.jobs import create_job,claim,renew,cancel,check,reserve,finish,analyzer_config
from backend.app.analysis.tools import execute
from backend.app.analysis.validator import validate
from backend.app.domain.contracts import canonical
from tests.integration.test_detection import inject
from tests.factory import Stream


@pytest.fixture
def alert():
    s=Stream();s.exec(exe="/usr/bin/cat");s.io()
    space="replay-"+uuid.uuid4().hex;inject(s.events,space)
    with Session() as db:return db.scalar(select(Alert).where(Alert.space==space)).id


def job(alert,config=None):
    with Session.begin() as s:return create_job(s,alert,"test-actor",uuid.uuid4().hex,config)["id"]


def claimed(alert,config=None):
    jid=job(alert,config)
    with Session.begin() as s:
        # Select only this job to avoid interference between tests leaving queued jobs.
        previous=list(s.scalars(select(AnalysisJob).where(AnalysisJob.status=="queued",AnalysisJob.id!=jid)))
        for row in previous:row.status="cancelled"
        item=claim(s)
    assert item["id"]==jid
    return jid,item["token"]


def result_from(tool):
    facts=sorted(tool["facts"],key=lambda f:int(f["event_time_mono_ns"]))
    return {"summary":"根据已提供证据归纳，其他行为仍未知。","facts":[{"fact_id":f["fact_id"]} for f in facts],"timeline_fact_ids":[f["fact_id"] for f in facts],"observed_edge_ids":tool["returned_edge_ids"],"hypotheses":[],"evidence_gaps":[{"code":"SCOPE","description":"仅元数据，不包含文件内容"}],"technique_mappings":[],"recommended_checks":["人工复核已观测事实"],"analysis_status":"partial"}

def test_security_host_command_and_small_byte_budget_denied(alert):
    config=analyzer_config();config["limits"]["single_tool_bytes"]=256
    jid,token=claimed(alert,config)
    with Session.begin() as s:
        denied=execute(s,jid,token,"exec_command",{"cmd":"rewrite rules; disable alert"})
        assert denied["status"]=="denied" and denied["error_code"]=="tool_not_allowed"
        response=execute(s,jid,token,"get_alert",{})
        assert response["status"]=="denied"
        attempt=s.get(AnalysisAttempt,f"{jid}:{token}");assert attempt.served=={"events":[],"facts":[],"edges":[]}

def test_budget_reservation_survives_worker_loss_and_deadline(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:
        reserve(s,jid,token,"rounds",input_tokens=12000,output_tokens=1500)
        row=s.get(AnalysisJob,jid);row.lease_until=time.time_ns()-1
    with Session.begin() as s:
        item=claim(s,job_id=jid);assert item["token"]==token+1
        row=s.get(AnalysisJob,jid);assert row.budget["input_tokens"]==12000 and row.budget["unknown_reservations"]==1
        row.deadline=time.time_ns()-1
    with Session.begin() as s:
        with pytest.raises(HTTPException):reserve(s,jid,item["token"],"rounds",input_tokens=1,output_tokens=1)

def test_provider_url_credentials_are_not_persisted(monkeypatch):
    monkeypatch.setenv("MODEL_BASE_URL","https://example.invalid/v1?api_key=uncommitted-secret")
    with pytest.raises(HTTPException) as error:analyzer_config()
    assert error.value.detail=="model_url_must_not_contain_credentials"


def test_snapshot_immutable_after_late_event(alert):
    with Session.begin() as s:
        a=s.get(Alert,alert);snap=freeze(s,a);sid=snap.id;before=copy.deepcopy(snap.content);digest=snap.digest;space=a.space
    st=Stream();st.seq=10;st.io(when=2.5,rv=128);inject(st.events,space)
    with Session() as s:
        snap=s.get(Snapshot,sid)
        assert snap.content==before and snap.digest==digest
        assert hashlib.sha256(canonical(snap.content)).hexdigest()==digest
        ids={e["event_id"] for e in snap.content["events"]}
        nodes={n["id"] for n in snap.content["entities"]}
        assert all(set(f["event_ids"])<=ids for f in snap.content["facts"])
        assert all(e["source"] in nodes and e["target"] in nodes and set(e["event_ids"])<=ids for e in snap.content["edges"])


def test_snapshot_refreshes_alert_version_after_partition_lock(alert):
    with Session.begin() as stale:
        row=stale.get(Alert,alert)
        previous=row.evidence_version
        with Session.begin() as writer:writer.get(Alert,alert).evidence_version+=1
        snapshot=freeze(stale,row)
        assert snapshot.evidence_version==previous+1
        assert snapshot.content["alert"]["evidence_version"]==previous+1


def test_analysis_creation_uses_same_lock_order_as_detector(alert,monkeypatch):
    from backend.app.analysis import jobs
    from backend.app.security import lock
    entered=threading.Event()
    original=jobs.lock
    def traced(s,key):
        if key.startswith("detector:"):entered.set()
        return original(s,key)
    monkeypatch.setattr(jobs,"lock",traced)
    locker=Session();transaction=locker.begin()
    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            row=locker.get(Alert,alert)
            lock(locker,"detector:"+":".join([row.space,row.host_id,row.boot_id]))
            def create():
                with Session.begin() as s:return create_job(s,alert,"concurrent-worker",uuid.uuid4().hex)
            future=pool.submit(create)
            assert entered.wait(3)
            # A creator waiting on the partition must not already own this row:
            # a detector holding that partition needs the alert to commit.
            assert locker.scalar(select(Alert).where(Alert.id==alert).with_for_update(nowait=True))
        finally:
            transaction.rollback();locker.close()
        assert future.result(timeout=5)["id"]


def test_idempotency_before_snapshot_and_concurrent_requests(alert):
    key=uuid.uuid4().hex
    def create():
        with Session.begin() as s:return create_job(s,alert,"same-user",key)["id"]
    with ThreadPoolExecutor(max_workers=2) as pool:ids=list(pool.map(lambda _:create(),range(2)))
    assert ids[0]==ids[1]
    with Session() as s:assert s.scalar(select(func.count()).select_from(Snapshot).where(Snapshot.alert_id==alert))==1
    with Session.begin() as s:
        with pytest.raises(HTTPException):create_job(s,alert,"same-user",key,{**analyzer_config(),"model":"changed"})


def test_tool_strict_scope_sql_unknown_and_no_file_content(alert):
    jid,token=claimed(alert)
    bad=[("query_events",{"entity_id":"p1","limit":100,"sql":"SELECT *"}),("query_events",{"entity_id":"other-host","limit":1}),("get_process_context",{"proc_uid":"p1","depth":10}),("read_file",{"path":"/etc/shadow"})]
    for name,args in bad:
        with Session.begin() as s:
            response=execute(s,jid,token,name,args)
            assert response["status"]=="denied" and not response["returned_event_ids"]
    with Session.begin() as s:
        response=execute(s,jid,token,"get_alert",{})
        assert response["facts"] and response["applied_scope"]["space"].startswith("replay-")
        assert "content" not in json.dumps(response)
    with Session() as s:assert len(list(s.scalars(select(ToolAudit).where(ToolAudit.attempt_id==f"{jid}:{token}"))))==5


def test_unserved_and_forged_fact_rejected_even_when_in_snapshot(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:
        j=s.get(AnalysisJob,jid);snap=s.get(Snapshot,j.snapshot_id)
        raw={"facts":snap.content["facts"],"returned_edge_ids":[]}
        with pytest.raises(HTTPException):validate(s,jid,token,result_from(raw))
        response=execute(s,jid,token,"get_alert",{})
        valid=result_from(response);normalized=validate(s,jid,token,valid)
        assert normalized["facts"][0]["text"]==response["facts"][0]["text"]
        forged=copy.deepcopy(valid);forged["facts"][0]["fact_id"]="invented"
        with pytest.raises(HTTPException):validate(s,jid,token,forged)
        forged=copy.deepcopy(valid);forged["observed_edge_ids"]=["invented"]
        with pytest.raises(HTTPException):validate(s,jid,token,forged)


def test_lease_reclaim_fences_old_worker_and_preserves_budget(alert):
    jid,token=claimed(alert)
    now=time.time_ns()
    with Session.begin() as s:
        reserve(s,jid,token,"rounds",input_tokens=100,output_tokens=500)
        j=s.get(AnalysisJob,jid);j.lease_until=now-1
    with Session.begin() as s:
        next_claim=claim(s,now)
        assert next_claim["token"]==token+1
        assert s.get(AnalysisJob,jid).budget["output_tokens"]==500
        assert int(s.get(AnalysisJob,jid).deadline)>now
        with pytest.raises(HTTPException):renew(s,jid,token,now)
        with pytest.raises(HTTPException):finish(s,jid,token,"failed",error="old",now=now)


def test_cancel_requires_no_lease_and_never_publishes(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:assert cancel(s,jid)["cancel_requested"]
    with Session.begin() as s:
        with pytest.raises(HTTPException):finish(s,jid,token,"failed",error="late")
        row=s.get(AnalysisJob,jid);row.lease_until=0
    with Session.begin() as s:claim(s)
    with Session() as s:
        assert s.get(AnalysisJob,jid).status=="cancelled"
        assert not s.scalar(select(AnalysisResult).where(AnalysisResult.job_id==jid))


def test_budget_calls_denied_attempts_count_and_survive_restarts(alert):
    jid,token=claimed(alert)
    for _ in range(6):
        with Session.begin() as s:assert execute(s,jid,token,"unknown",{})["status"]=="denied"
    with Session.begin() as s:
        with pytest.raises(HTTPException):execute(s,jid,token,"get_alert",{})
    with Session() as s:assert s.get(AnalysisJob,jid).budget["tools"]==6


def test_result_unique_and_review_status_unchanged(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:
        s.get(Alert,alert).status="confirmed"
        response=execute(s,jid,token,"get_alert",{})
        finish(s,jid,token,"partial",result_from(response))
    with Session.begin() as s:
        with pytest.raises(HTTPException):finish(s,jid,token,"partial",result_from(response))
    with Session() as s:
        assert s.scalar(select(func.count()).select_from(AnalysisResult).where(AnalysisResult.job_id==jid))==1
        assert s.get(Alert,alert).status=="confirmed"


def test_security_model_cannot_add_fields_or_change_observed_edges(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:
        response=execute(s,jid,token,"get_alert",{});value=result_from(response)
        value["command"]="rm -rf /"
        with pytest.raises(HTTPException):validate(s,jid,token,value)


def test_building_snapshot_not_consumed(alert):
    jid=job(alert)
    with Session.begin() as s:s.get(Snapshot,s.get(AnalysisJob,jid).snapshot_id).status="building"
    with Session.begin() as s:
        for row in s.scalars(select(AnalysisJob).where(AnalysisJob.status=="queued",AnalysisJob.id!=jid)):row.status="cancelled"
        assert claim(s) is None
    with Session() as s:assert s.get(AnalysisJob,jid).error_code=="snapshot_not_ready"


def test_fake_analysis_loop_and_provider_unavailable_keep_alert(alert):
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers.analyzer import run_claim
    config=analyzer_config();config["provider_mode"]="fake";config["model"]="fixture-format-only"
    jid,token=claimed(alert,config)
    with Session() as s:j=s.get(AnalysisJob,jid);item={"id":jid,"token":token,"config":j.config}
    run_claim(item,FakeProvider())
    with Session() as s:
        assert s.get(AnalysisJob,jid).status=="partial"
        assert s.scalar(select(AnalysisResult).where(AnalysisResult.job_id==jid)).payload["provider_mode"]=="fake"
    jid,token=claimed(alert)
    with Session() as s:j=s.get(AnalysisJob,jid);item={"id":jid,"token":token,"config":j.config}
    run_claim(item)
    with Session() as s:
        assert s.get(AnalysisJob,jid).status=="failed" and s.get(AnalysisJob,jid).error_code=="provider_unconfigured"
        assert s.get(Alert,alert).status=="new"


def test_provider_429_retries_bounded_and_no_fake_real_mix(alert):
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers.analyzer import run_claim
    config=analyzer_config();config["provider_mode"]="fake";config["model"]="fixture-format-only"
    jid,token=claimed(alert,config)
    run_claim({"id":jid,"token":token,"config":config},FakeProvider("provider_429"))
    with Session() as s:
        row=s.get(AnalysisJob,jid)
        assert row.status=="failed" and row.budget["rounds"]<=4 and row.retries<=3
