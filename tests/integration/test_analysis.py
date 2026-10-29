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
from backend.app.analysis.jobs import create_job,claim,renew,cancel,check,reserve,settle,finish,analyzer_config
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
    return provider.RealProvider({"provider_url":"https://fixture.invalid/v1","model":"fixture-only","temperature":0})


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
