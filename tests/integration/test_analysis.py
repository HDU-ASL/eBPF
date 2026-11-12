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
from backend.app.analysis.jobs import create_job,claim,renew,cancel,check,reserve,settle,finish,fail_without_lease,analyzer_config
from backend.app.analysis.tools import execute,expand_response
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
        previous=list(s.scalars(select(AnalysisJob).where(AnalysisJob.status.in_(["queued","running","retry_wait"]),AnalysisJob.id!=jid)))
        for row in previous:row.status="cancelled";row.cancel_requested=True
        item=claim(s,job_id=jid)
    assert item["id"]==jid
    return jid,item["token"]


def result_from(tool):
    tool=expand_response(tool)
    facts=sorted(tool["facts"],key=lambda f:(min((int(f["event_time_mono_ns"]),int(eid.rsplit(":",1)[1]),eid) for eid in f["event_ids"]),f["fact_id"]))
    return {"summary":"根据已提供证据归纳，其他行为仍未知。","facts":[{"fact_id":f["fact_id"]} for f in facts],"timeline_fact_ids":[f["fact_id"] for f in facts],"observed_edge_ids":tool["returned_edge_ids"],"hypotheses":[],"evidence_gaps":[{"code":"SCOPE","description":"仅元数据，不包含文件内容"}],"technique_mappings":[],"recommended_checks":["人工复核已观测事实"],"analysis_status":"partial"}

def test_security_host_command_and_small_byte_budget_denied(alert):
    config=analyzer_config();config["limits"]["single_tool_bytes"]=1024
    jid,token=claimed(alert,config)
    with Session.begin() as s:
        denied=execute(s,jid,token,"exec_command",{"cmd":"rewrite rules; disable alert"})
        assert denied["status"]=="denied" and denied["error_code"]=="tool_not_allowed"
        response=execute(s,jid,token,"get_alert",{})
        assert response["status"]=="denied"
        attempt=s.get(AnalysisAttempt,f"{jid}:{token}");assert attempt.served=={"events":[],"facts":[],"edges":[]}


def test_tool_stable_entity_query_and_final_response_bytes(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:
        snap=s.get(Snapshot,s.get(AnalysisJob,jid).snapshot_id)
        process=next(n for n in snap.content["entities"] if n["kind"]=="process")
        response=execute(s,jid,token,"query_events",{"entity_id":process["id"],"limit":1})
        assert response["status"]=="partial" and response["items"]
        first_size=len(canonical(response))
        assert s.get(AnalysisJob,jid).budget["tool_bytes"]==first_size
        denied=execute(s,jid,token,"read_file",{"path":"/fixture-only"})
        assert denied["status"]=="denied"
        assert s.get(AnalysisJob,jid).budget["tool_bytes"]==first_size+len(canonical(denied))
        outside=execute(s,jid,token,"query_events",{"entity_id":"entity-outside-this-snapshot","limit":1})
        assert outside["status"]=="denied" and not outside["returned_event_ids"]
        row=s.get(AnalysisJob,jid);before=row.budget["tool_bytes"]
        limited=copy.deepcopy(row.config);limited["limits"]["tool_bytes"]=before+1;row.config=limited
        with pytest.raises(HTTPException):execute(s,jid,token,"unknown",{})
        assert row.budget["tool_bytes"]==before


def test_tool_cursor_is_bound_to_frozen_snapshot_version(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:
        first=execute(s,jid,token,"query_events",{"entity_id":"p1","limit":1})
        old_cursor=first["next_cursor"]
        assert old_cursor
        continued=execute(s,jid,token,"query_events",{"entity_id":"p1","limit":1,"cursor":old_cursor})
        assert continued["status"]=="ok"
        old_snapshot=s.get(AnalysisJob,jid).snapshot_id
        space=s.get(Alert,alert).space
    stream=Stream();stream.seq=20;stream.io(rv=128,when=3)
    inject(stream.events,space)
    newer,new_token=claimed(alert)
    with Session.begin() as s:
        assert s.get(AnalysisJob,newer).snapshot_id!=old_snapshot
        denied=execute(s,newer,new_token,"query_events",{"entity_id":"p1","limit":1,"cursor":old_cursor})
        assert denied["status"]=="denied" and denied["error_code"]=="cursor_invalid"


def test_tool_eof_object_history_is_in_scope_without_read_fact(alert):
    with Session() as s:space=s.get(Alert,alert).space
    stream=Stream();stream.seq=10;stream.io(file="eof-only-object",path="/tmp/lab/empty",rv=0,when=3)
    inject(stream.events,space)
    jid,token=claimed(alert)
    with Session.begin() as s:
        response=execute(s,jid,token,"get_file_history",{"file_uid":"eof-only-object"})
        assert response["status"]=="ok" and response["returned_event_ids"]==[stream.events[0]["event_id"]]
        assert response["items"][0]["object"]["bytes_count"]==0
        assert response["facts"]==[] and response["edges"]==[]


def test_tool_cannot_serve_even_denial_beyond_byte_limit(alert):
    config=analyzer_config();config["limits"]["single_tool_bytes"]=256
    jid,token=claimed(alert,config)
    with Session.begin() as s:
        with pytest.raises(HTTPException) as error:execute(s,jid,token,"read_file",{"path":"/fixture-only"})
        assert error.value.detail=="tool_byte_budget_exhausted"
        assert s.get(AnalysisJob,jid).budget["tool_bytes"]==0
        assert s.get(AnalysisAttempt,f"{jid}:{token}").served=={"events":[],"facts":[],"edges":[]}


def test_tools_refuse_snapshot_digest_change_before_serving(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:
        snap=s.get(Snapshot,s.get(AnalysisJob,jid).snapshot_id)
        changed=copy.deepcopy(snap.content);changed["scope"]["host"]="tampered-scope";snap.content=changed
    with Session.begin() as s:
        with pytest.raises(HTTPException) as error:execute(s,jid,token,"get_alert",{})
        assert error.value.detail=="snapshot_digest_mismatch"
        assert s.get(AnalysisAttempt,f"{jid}:{token}").served=={"events":[],"facts":[],"edges":[]}


@pytest.mark.parametrize("invalid",[-1,True,1.5,"4"])
def test_provider_usage_cannot_refund_negative_or_noninteger_tokens(alert,invalid):
    jid,token=claimed(alert)
    with Session.begin() as s:
        reserve(s,jid,token,"rounds",input_tokens=100,output_tokens=50)
        with pytest.raises(HTTPException) as error:settle(s,jid,token,100,50,invalid,1)
        assert error.value.detail=="provider_usage_invalid"
        budget=s.get(AnalysisJob,jid).budget
        assert budget["input_tokens"]==100 and budget["output_tokens"]==50 and budget["unknown_reservations"]==1
        settle(s,jid,token,100,50,20,5)
        with pytest.raises(HTTPException):settle(s,jid,token,100,50,20,5)
        assert s.get(AnalysisJob,jid).budget["input_tokens"]==20


def test_snapshot_seed_overflow_does_not_create_snapshot_or_job(alert,monkeypatch):
    from backend.app.analysis import snapshots
    with Session.begin() as s:
        row=s.get(Alert,alert)
        ids=list(s.scalars(select(EventRow.event_id).where(EventRow.space==row.space)))
        assert len(ids)==2
        row.payload={**row.payload,"seed_event_ids":ids}
    monkeypatch.setitem(snapshots.POLICY,"max_events",1)
    with pytest.raises(HTTPException) as error:
        with Session.begin() as s:create_job(s,alert,"overflow-fixture",uuid.uuid4().hex)
    assert error.value.detail=="snapshot_seed_capacity_exceeded"
    with Session() as s:
        assert s.scalar(select(func.count()).select_from(Snapshot).where(Snapshot.alert_id==alert))==0
        assert s.scalar(select(func.count()).select_from(AnalysisJob).where(AnalysisJob.alert_id==alert))==0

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


def test_synthetic_snapshot_explicitly_does_not_qualify_live_capture(alert):
    with Session.begin() as s:
        snap=freeze(s,s.get(Alert,alert))
        assert snap.content["policy"]["version"]==2
        coverage=snap.content["coverage"]
        assert coverage["evidence_scope"]=="synthetic_scope"
        assert coverage["source_origins"]==["synthetic"]
        assert coverage["live_qualification"]=="not_live_qualification"
        assert coverage["sensor_coverage"]=="unknown_not_historically_frozen"
        assert "sensor_coverage_unqualified" not in coverage["gaps"]


@pytest.mark.parametrize("origin",["live","replay"])
def test_live_shaped_fixture_keeps_sensor_window_unknown_and_result_partial(origin):
    # Synthetic observations exercise both API-shaped live and captured-source
    # replay storage. This is fixture verification, never a live sensor run.
    from backend.app.ingest import ingest
    from backend.app.workers.detector import drain
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers.analyzer import run_claim
    from tests.factory import batch
    stream=Stream(host=str(uuid.uuid4()))
    stream.exec(exe="/usr/bin/cat");stream.io()
    space=("fixture-live-" if origin=="live" else "replay-")+uuid.uuid4().hex
    for event in stream.events:event["source_origin"]="live"
    with Session.begin() as s:
        ingest(s,batch(stream.events,space=space,origin=origin),space,registered_host=stream.host,replay=origin=="replay")
    drain()
    with Session() as s:
        alert_id=s.scalar(select(Alert.id).where(Alert.space==space,Alert.host_id==stream.host))
    config=analyzer_config();config.update(provider_mode="fake",model="fixture-format-only")
    jid,token=claimed(alert_id,config)
    class CompleteAdvice(FakeProvider):
        def request(self,*args,**kwargs):
            response=super().request(*args,**kwargs)
            if response["message"].get("content"):
                result=json.loads(response["message"]["content"])
                result.update(evidence_gaps=[],analysis_status="succeeded")
                response["message"]["content"]=json.dumps(result)
            return response
    run_claim({"id":jid,"token":token,"config":config},CompleteAdvice())
    with Session() as s:
        row=s.get(AnalysisJob,jid);snap=s.get(Snapshot,row.snapshot_id)
        coverage=snap.content["coverage"]
        assert coverage["evidence_scope"]==("live_scope" if origin=="live" else "replay_scope")
        assert coverage["sensor_coverage"]=="unknown_not_historically_frozen"
        assert coverage["live_qualification"]=="not_live_qualification"
        assert "sensor_coverage_unqualified" in coverage["gaps"]
        assert (row.status,row.error_code)==("partial",None)
        result=s.get(AnalysisResult,f"{jid}:1").payload
        assert result["analysis_status"]=="partial" and result["model_analysis_status"]=="succeeded"
        assert result["backend_coverage"]==coverage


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
        assert {f["fact_id"]:f for f in normalized["facts"]}=={f["fact_id"]:f for f in response["facts"]}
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


def test_expired_owner_error_does_not_destroy_recoverable_task(alert):
    jid,token=claimed(alert);now=time.time_ns()
    with Session.begin() as s:
        reserve(s,jid,token,"rounds",input_tokens=100,output_tokens=50)
        row=s.get(AnalysisJob,jid);row.lease_until=now-1
        fail_without_lease(s,jid,token,"old_network_error",now=now)
        assert row.status=="running" and row.error_code is None
    with Session.begin() as s:
        recovered=claim(s,now=now,job_id=jid)
        assert recovered["token"]==token+1
        fail_without_lease(s,jid,token,"late_old_error",now=now)
        row=s.get(AnalysisJob,jid)
        assert row.status=="running" and row.lease_token==token+1
        assert row.budget["input_tokens"]==100 and row.budget["unknown_reservations"]==1


def test_deadline_failure_uses_deadline_reason_not_provider_error(alert):
    jid,token=claimed(alert);now=time.time_ns()
    with Session.begin() as s:
        row=s.get(AnalysisJob,jid);row.deadline=now-1;row.lease_until=now-1
        fail_without_lease(s,jid,token,"temporary_provider_error",now=now)
        assert row.status=="failed" and row.error_code=="deadline_exceeded"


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


@pytest.mark.parametrize("kind",["facts","observed_edge_ids"])
def test_duplicate_canonical_references_are_not_published(alert,kind):
    jid,token=claimed(alert)
    with Session.begin() as s:
        response=execute(s,jid,token,"get_alert",{});result=result_from(response)
        result[kind].append(copy.deepcopy(result[kind][0]))
        with pytest.raises(HTTPException) as error:validate(s,jid,token,result)
        assert error.value.detail in ["duplicate_fact_reference","duplicate_edge_reference"]
        assert not s.scalar(select(AnalysisResult).where(AnalysisResult.job_id==jid))


def test_timeline_uses_complete_source_order_when_monotonic_time_ties():
    from backend.app.domain.projector import order
    stream=Stream();stream.exec(exe="/usr/bin/cat",when=0)
    stream.io(when=1);stream.io(when=1)
    space="replay-"+uuid.uuid4().hex;inject(stream.events,space)
    with Session() as s:alert_id=s.scalar(select(Alert.id).where(Alert.space==space))
    jid,token=claimed(alert_id)
    with Session.begin() as s:
        response=execute(s,jid,token,"get_alert",{})
        result=result_from(response)
        snapshot=s.get(Snapshot,s.get(AnalysisJob,jid).snapshot_id)
        events={event["event_id"]:event for event in snapshot.content["events"]}
        facts={fact["fact_id"]:fact for fact in response["facts"]}
        expected=sorted(facts,key=lambda fid:(min(order(events[eid]) for eid in facts[fid]["event_ids"]),fid))
        reads=[fid for fid in expected if facts[fid]["action"]=="read"]
        assert len(reads)==2
        result["timeline_fact_ids"]=expected
        normalized=validate(s,jid,token,result)
        assert normalized["timeline_order_is_causality"] is False
        incorrect=list(expected)
        left,right=[incorrect.index(fid) for fid in reads]
        incorrect[left],incorrect[right]=incorrect[right],incorrect[left]
        result["timeline_fact_ids"]=incorrect
        with pytest.raises(HTTPException) as error:validate(s,jid,token,result)
        assert error.value.detail=="timeline_order_invalid"


def test_result_requires_snapshot_to_remain_ready(alert):
    jid,token=claimed(alert)
    with Session.begin() as s:
        response=execute(s,jid,token,"get_alert",{})
        s.get(Snapshot,s.get(AnalysisJob,jid).snapshot_id).status="building"
        with pytest.raises(HTTPException) as error:validate(s,jid,token,result_from(response))
        assert error.value.detail=="snapshot_not_ready"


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
        assert s.get(AnalysisJob,jid).budget["rounds"]==2
        assert s.get(AnalysisAttempt,f"{jid}:{token}").usage["initial_context_version"]==2
        assert s.scalar(select(AnalysisResult).where(AnalysisResult.job_id==jid)).payload["provider_mode"]=="fake"
    config=analyzer_config();config["provider_mode"]="unconfigured"
    jid,token=claimed(alert,config)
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


def test_array_model_output_gets_one_bounded_repair_and_wire_budget(alert):
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers.analyzer import run_claim
    class ArrayOnce(FakeProvider):
        calls=0
        wire_bytes=0
        def request(self,messages,*args,**kwargs):
            self.calls+=1
            self.wire_bytes=sum(len(m["content"].encode("utf-8")) for m in messages if m["role"]=="tool")
            if self.calls==2:return {"message":{"role":"assistant","content":"[]"},"usage":{"prompt_tokens":100,"completion_tokens":10},"provider_mode":"fake"}
            return super().request(messages,*args,**kwargs)
    config=analyzer_config();config.update(provider_mode="fake",model="fixture-format-only")
    jid,token=claimed(alert,config);provider=ArrayOnce()
    run_claim({"id":jid,"token":token,"config":config},provider)
    with Session() as s:
        row=s.get(AnalysisJob,jid)
        assert row.status=="partial" and row.budget["repairs"]==1 and row.budget["rounds"]==3
        assert row.budget["tool_bytes"]==provider.wire_bytes
        assert s.scalar(select(AnalysisResult).where(AnalysisResult.job_id==jid))


@pytest.mark.parametrize("usage",[{"total_tokens":1},{"prompt_tokens":1},{"prompt_tokens":1,"completion_tokens":None}])
def test_partial_provider_usage_stays_unknown_and_keeps_reservations(alert,usage):
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers.analyzer import run_claim
    class PartialUsage(FakeProvider):
        def request(self,*args,**kwargs):
            response=super().request(*args,**kwargs);response["usage"]=usage
            return response
    config=analyzer_config();config.update(provider_mode="fake",model="fixture-format-only")
    jid,token=claimed(alert,config)
    run_claim({"id":jid,"token":token,"config":config},PartialUsage())
    with Session() as s:
        row=s.get(AnalysisJob,jid);attempt=s.get(AnalysisAttempt,f"{jid}:{token}")
        assert row.status=="partial" and attempt.usage["usage_known"] is False
        assert row.budget["unknown_reservations"]==2
        assert row.budget["input_tokens"]>1 and row.budget["output_tokens"]==3000


@pytest.mark.parametrize("condition,expected",[("truncated","partial"),("model_partial","partial"),("complete","succeeded")])
def test_publication_state_uses_backend_coverage_and_model_partial_advice(alert,condition,expected):
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers.analyzer import run_claim
    class NoReportedGaps(FakeProvider):
        def request(self,*args,**kwargs):
            response=super().request(*args,**kwargs)
            if response["message"].get("content"):
                result=json.loads(response["message"]["content"])
                result.update(evidence_gaps=[],hypotheses=[],analysis_status="partial" if condition=="model_partial" else "succeeded")
                response["message"]["content"]=json.dumps(result)
            return response
    config=analyzer_config();config.update(provider_mode="fake",model="fixture-format-only")
    jid,token=claimed(alert,config)
    with Session.begin() as s:
        snapshot=s.get(Snapshot,s.get(AnalysisJob,jid).snapshot_id)
        content=copy.deepcopy(snapshot.content)
        content["alert"]["missing_conditions"]=[]
        content["coverage"].update(truncated=condition=="truncated",gaps=["snapshot_max_events"] if condition=="truncated" else [])
        snapshot.content=content;snapshot.digest=hashlib.sha256(canonical(content)).hexdigest()
    run_claim({"id":jid,"token":token,"config":config},NoReportedGaps())
    with Session() as s:
        assert s.get(AnalysisJob,jid).status==expected
        result=s.scalar(select(AnalysisResult).where(AnalysisResult.job_id==jid)).payload
        assert result["backend_coverage"]["truncated"]==(condition=="truncated")
        assert result["analysis_status"]==expected
        assert result["model_analysis_status"]==("partial" if condition=="model_partial" else "succeeded")


def test_heartbeat_recovers_after_transient_database_error(alert,monkeypatch):
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers import analyzer
    renewed=threading.Event();calls=[];original=analyzer.renew
    def transient(s,*args,**kwargs):
        calls.append(True)
        if len(calls)==1:raise RuntimeError("fixture transient renewal outage")
        value=original(s,*args,**kwargs);renewed.set();return value
    class WaitForRenewal(FakeProvider):
        def request(self,*args,**kwargs):
            assert renewed.wait(1),"renewal did not recover"
            return super().request(*args,**kwargs)
    monkeypatch.setattr(analyzer,"HEARTBEAT_SECONDS",.01)
    monkeypatch.setattr(analyzer,"renew",transient)
    config=analyzer_config();config.update(provider_mode="fake",model="fixture-format-only")
    jid,token=claimed(alert,config)
    analyzer.run_claim({"id":jid,"token":token,"config":config},WaitForRenewal())
    with Session() as s:assert s.get(AnalysisJob,jid).status=="partial"
    assert len(calls)>=2


def mock_http_provider(monkeypatch,payload=None,response_factory=None):
    """HTTP adapter fixture only; this never calls or qualifies a real model."""
    import httpx
    from backend.app.analysis import provider
    original=provider.httpx.AsyncClient
    def handle(request):
        assert request.url=="https://fixture.invalid/v1/chat/completions"
        assert request.headers["accept-encoding"]=="identity"
        if response_factory:return response_factory(request)
        raw=json.dumps(payload).encode("utf-8")
        return httpx.Response(200,stream=httpx.ByteStream(raw))
    transport=httpx.MockTransport(handle)
    monkeypatch.setattr(provider.httpx,"AsyncClient",lambda **kwargs:original(transport=transport,trust_env=False,**kwargs))
    def no_unmocked_client(**kwargs):raise AssertionError("fixture forbids unmocked synchronous HTTP")
    monkeypatch.setattr(provider.httpx,"Client",no_unmocked_client)
    monkeypatch.setenv("MODEL_API_KEY","fixture-local-placeholder")
    return provider.RealProvider({"provider_url":"https://fixture.invalid/v1","model":"fixture-only","temperature":0,"limits":{"tools":6}})


@pytest.mark.parametrize("invalid",["content","calls_boolean","calls_object","call_string","call_type","call_id","function","name","arguments","duplicate_ids","too_many"])
def test_http_provider_mock_rejects_malformed_message_shape(monkeypatch,invalid):
    from backend.app.analysis.provider import ProviderError
    call={"id":"mock-call","type":"function","function":{"name":"get_alert","arguments":"{}"}}
    message={"role":"assistant","content":None,"tool_calls":[call]}
    if invalid=="content":message["content"]={"not":"text"}
    elif invalid=="calls_boolean":message["tool_calls"]=True
    elif invalid=="calls_object":message["tool_calls"]={"not":"list"}
    elif invalid=="call_string":message["tool_calls"]=["not-object"]
    elif invalid=="call_type":call["type"]="host-command"
    elif invalid=="call_id":call["id"]=3
    elif invalid=="function":call["function"]=[]
    elif invalid=="name":call["function"]["name"]=[]
    elif invalid=="arguments":call["function"]["arguments"]={}
    elif invalid=="duplicate_ids":message["tool_calls"]=[call,copy.deepcopy(call)]
    elif invalid=="too_many":message["tool_calls"]=[{**copy.deepcopy(call),"id":f"mock-call-{i}"} for i in range(7)]
    provider=mock_http_provider(monkeypatch,{"choices":[{"message":message}]})
    with pytest.raises(ProviderError) as error:provider.request([],1,1)
    assert error.value.code=="provider_response_invalid"


def test_http_provider_mock_preserves_unknown_tool_for_deny_audit(monkeypatch):
    call={"id":"mock-unknown","type":"function","function":{"name":"host_command_not_allowed","arguments":"{}"}}
    message={"role":"assistant","content":None,"tool_calls":[call]}
    provider=mock_http_provider(monkeypatch,{"choices":[{"message":message}]})
    assert provider.request([],1,1)["message"]==message


@pytest.mark.parametrize("invalid",[-1,True,1.5,"4"])
def test_http_provider_mock_rejects_invalid_usage(monkeypatch,invalid):
    from backend.app.analysis.provider import ProviderError
    provider=mock_http_provider(monkeypatch,{"choices":[{"message":{"role":"assistant","content":"{}"}}],"usage":{"prompt_tokens":invalid,"completion_tokens":1}})
    with pytest.raises(ProviderError) as error:provider.request([],1,1)
    assert error.value.code=="provider_usage_invalid"


def test_http_provider_mock_preserves_unknown_usage(monkeypatch):
    provider=mock_http_provider(monkeypatch,{"choices":[{"message":{"role":"assistant","content":"{}"}}]})
    response=provider.request([],1,1)
    assert response["usage"]=={} and response["message"]["role"]=="assistant"


def test_http_provider_mock_drops_unrecognized_usage_text(monkeypatch):
    payload={"choices":[{"message":{"role":"assistant","content":"{}"}}],"usage":{"prompt_tokens":10,"completion_tokens":1,"total_tokens":11,"unrecognized_text":"must not be persisted as usage"}}
    provider=mock_http_provider(monkeypatch,payload)
    assert provider.request([],1,1)["usage"]=={"prompt_tokens":10,"completion_tokens":1,"total_tokens":11}


def test_http_provider_mock_deadline_closes_slow_body(monkeypatch):
    import asyncio,httpx
    from backend.app.analysis.provider import ProviderError
    class Slow(httpx.AsyncByteStream):
        closed=False
        async def __aiter__(self):
            await asyncio.sleep(1)
            yield b"{}"
        async def aclose(self):self.closed=True
    stream=Slow()
    provider=mock_http_provider(monkeypatch,response_factory=lambda request:httpx.Response(200,stream=stream))
    with pytest.raises(ProviderError) as error:provider.request([],1,.02)
    until=time.monotonic()+.5
    while not stream.closed and time.monotonic()<until:time.sleep(.001)
    assert error.value.code=="provider_deadline_exceeded" and stream.closed


def test_http_provider_mock_dns_deadlines_have_bounded_resolver_workers(monkeypatch):
    import asyncio,httpx
    from backend.app.analysis.provider import ProviderError
    release=threading.Event();finished=threading.Event();guard=threading.Lock()
    counts={"started":0,"finished":0}
    def slow_dns():
        with guard:counts["started"]+=1
        try:release.wait(3)
        finally:
            with guard:
                counts["finished"]+=1
                if counts["finished"]==2:finished.set()
    async def response(request):
        await asyncio.get_running_loop().run_in_executor(None,slow_dns)
        return httpx.Response(200,stream=httpx.ByteStream(b"{}"))
    provider=mock_http_provider(monkeypatch,response_factory=response)
    errors=[];started=time.monotonic()
    try:
        for _ in range(6):
            with pytest.raises(ProviderError) as error:provider.request([],1,.08)
            errors.append(error.value.code)
        assert time.monotonic()-started<1.5
        assert errors[:2]==["provider_deadline_exceeded"]*2
        assert errors[2:]==["provider_resolver_capacity_exceeded"]*4
        assert counts["started"]==2 and counts["finished"]==0
        assert len([thread for thread in threading.enumerate() if thread.name.startswith("hostsec-model-dns")])<=2
        assert len([thread for thread in threading.enumerate() if thread.name=="hostsec-model-http"])<=1
    finally:
        release.set()
        assert finished.wait(1)


def test_http_provider_mock_refuses_compression_before_read(monkeypatch):
    import httpx
    from backend.app.analysis.provider import ProviderError
    class Unread(httpx.AsyncByteStream):
        async def __aiter__(self):
            raise AssertionError("compressed body must not be decoded or read")
            yield b""
    provider=mock_http_provider(monkeypatch,response_factory=lambda request:httpx.Response(200,headers={"content-encoding":"gzip"},stream=Unread()))
    with pytest.raises(ProviderError) as error:provider.request([],1,1)
    assert error.value.code=="provider_content_encoding_invalid"


def test_http_provider_mock_cancellation_closes_inflight_body(monkeypatch):
    import asyncio,httpx
    from backend.app.analysis.provider import ProviderError
    entered=threading.Event();closed=threading.Event();cancelled=threading.Event()
    class Waiting(httpx.AsyncByteStream):
        async def __aiter__(self):
            entered.set();await asyncio.sleep(2);yield b"{}"
        async def aclose(self):closed.set()
    def request_cancel():
        if entered.wait(1):cancelled.set()
    canceller=threading.Thread(target=request_cancel,daemon=True);canceller.start()
    provider=mock_http_provider(monkeypatch,response_factory=lambda request:httpx.Response(200,stream=Waiting()))
    started=time.monotonic()
    with pytest.raises(ProviderError) as error:provider.request([],1,2,cancel_event=cancelled)
    assert error.value.code=="cancelled_or_lease_lost" and time.monotonic()-started<1
    assert closed.wait(.5)
    canceller.join(timeout=1)


def test_http_provider_mock_deep_json_has_fixed_error_code(monkeypatch):
    import httpx
    from backend.app.analysis.provider import ProviderError
    raw=b'{"nested":'*5000+b'0'+b'}'*5000
    provider=mock_http_provider(monkeypatch,response_factory=lambda request:httpx.Response(200,stream=httpx.ByteStream(raw)))
    with pytest.raises(ProviderError) as error:provider.request([],1,1)
    assert error.value.code=="provider_response_invalid"


@pytest.mark.parametrize("where",["arguments","content"])
def test_deep_model_json_is_denied_or_repaired_without_recursion_failure(alert,where):
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers.analyzer import run_claim
    raw='{"nested":'*65+'0'+'}'*65
    class DeepOnce(FakeProvider):
        calls=0
        denied_bytes=0
        evidence_bytes=0
        def request(self,*args,**kwargs):
            self.calls+=1
            if where=="arguments" and self.calls==2:
                self.denied_bytes=sum(len(message["content"].encode()) for message in args[0] if message["role"]=="tool")
            if where=="arguments" and self.calls==3:
                replies=[message for message in args[0] if message["role"]=="tool"]
                assert len(replies)==1 and json.loads(replies[0]["content"])["status"] in ["ok","partial"]
                self.evidence_bytes=len(replies[0]["content"].encode())
            response=super().request(*args,**kwargs)
            if where=="arguments" and self.calls==1:
                response["message"]["tool_calls"][0]["function"]["arguments"]=raw
            if where=="content" and self.calls==2:
                response["message"]["content"]=raw
            return response
    config=analyzer_config();config.update(provider_mode="fake",model="fixture-format-only")
    jid,token=claimed(alert,config)
    provider=DeepOnce()
    run_claim({"id":jid,"token":token,"config":config},provider)
    with Session() as s:
        row=s.get(AnalysisJob,jid)
        assert (row.status,row.error_code)==("partial",None)
        assert row.budget["repairs"]==(1 if where=="content" else 0)
        if where=="arguments":
            audit=list(s.scalars(select(ToolAudit).where(ToolAudit.attempt_id==f"{jid}:{token}")))
            assert len(audit)==2 and sum(item.payload["status"]=="denied" for item in audit)==1
            assert row.budget["tools"]==2
            assert row.budget["tool_bytes"]==provider.denied_bytes+provider.evidence_bytes
