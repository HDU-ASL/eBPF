"""DeepSeek wire compatibility with mocked HTTP only; never real_model evidence."""
import copy
import json
import uuid

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select

from backend.app.analysis import provider
from backend.app.analysis.jobs import analyzer_config, claim, create_job
from backend.app.analysis.tools import SCHEMAS,compact_response,execute,expand_response
from backend.app.analysis.validator import SCHEMA
from backend.app.db import Session
from backend.app.domain.contracts import canonical
from backend.app.domain.models import Alert,Snapshot,AnalysisAttempt, AnalysisJob, AnalysisResult, ToolAudit
from backend.app.workers import analyzer
from tests.integration.test_analysis import alert, result_from
from tests.integration.test_detection import inject
from tests.factory import Stream


CANARY_KEY = "fixture-deepseek-not-a-real-secret"


@pytest.fixture
def deepseek_config(monkeypatch):
    monkeypatch.setenv("MODEL_PROTOCOL", "deepseek")
    monkeypatch.setenv("MODEL_BASE_URL", "https://deepseek-fixture.invalid/v1")
    monkeypatch.setenv("MODEL_ID", "deepseek-fixture-only")
    monkeypatch.setenv("MODEL_API_KEY", CANARY_KEY)
    return analyzer_config()


def mock_transport(monkeypatch, respond):
    """Both HTTP entry points are patched: a test cannot reach an actual server."""
    original = httpx.AsyncClient
    requests = []

    def handle(request):
        body = json.loads(request.content)
        requests.append(body)
        assert str(request.url) == "https://deepseek-fixture.invalid/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer " + CANARY_KEY
        value = {"choices": [{"message": respond(body, len(requests))}],
                 "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}}
        return httpx.Response(200, stream=httpx.ByteStream(canonical(value)))

    transport = httpx.MockTransport(handle)
    monkeypatch.setattr(provider.httpx, "AsyncClient",
                        lambda **kwargs: original(transport=transport, trust_env=False, **kwargs))

    def no_sync_client(**kwargs):
        raise AssertionError("Fixture forbids unmocked synchronous HTTP")

    monkeypatch.setattr(provider.httpx, "Client", no_sync_client)
    return requests


def tool_message(name="get_alert", arguments=None, call_id="fixture-tool-call"):
    return {"role": "assistant", "content": None, "tool_calls": [
        {"id": call_id, "type": "function", "function": {
            "name": name, "arguments": json.dumps(arguments or {})}}]}


def claimed_job(alert_id, config):
    with Session.begin() as session:
        created = create_job(session, alert_id, "deepseek-fixture", uuid.uuid4().hex, config)
    with Session.begin() as session:
        return claim(session, job_id=created["id"])


def test_deepseek_request_uses_supported_fields_and_does_not_mutate_history(deepseek_config):
    history = [{"role": "system", "content": "Use read-only evidence tools and output JSON."},
               {"role": "user", "content": "Analyze this frozen fixture."}]
    before = copy.deepcopy(history)
    schemas_before = copy.deepcopy(SCHEMAS)
    body = provider.build_request(deepseek_config, history, 1500, first=True)
    assert history == before and SCHEMAS == schemas_before
    assert body["messages"][-2:] == history
    schema_prompt = body["messages"][0]
    assert schema_prompt["role"] == "system"
    assert "json" in schema_prompt["content"].lower()
    assert all(field in schema_prompt["content"] for field in SCHEMA["required"])
    assert body["max_tokens"] == 1500
    assert body["thinking"] == {"type": "disabled"}
    assert body["response_format"] == {"type": "json_object"}
    assert body["tool_choice"] == "required" and body["stream"] is False
    assert not {"max_completion_tokens", "parallel_tool_calls"} & body.keys()
    assert {item["function"]["name"] for item in body["tools"]} == set(SCHEMAS)
    for item in body["tools"]:
        function = item["function"]
        assert "strict" not in function
        assert function["parameters"] == SCHEMAS[function["name"]]
    # A second request must not accumulate repeated prompt/schema text.
    assert provider.build_request(deepseek_config, history, 1500)["messages"] == body["messages"]


def test_legacy_config_keeps_openai_strict_request(deepseek_config):
    legacy = {key: value for key, value in deepseek_config.items() if key not in ["protocol","tool_context_version"]}
    messages = [{"role": "user", "content": "fixture JSON"}]
    body = provider.build_request(legacy, messages, 123, first=False)
    assert body["messages"] == messages
    assert body["max_completion_tokens"] == 123
    assert body["response_format"]["type"] == "json_schema"
    assert body["response_format"]["json_schema"]["strict"] is True
    assert body["parallel_tool_calls"] is False and body["tool_choice"] == "auto"
    assert "thinking" not in body and "max_tokens" not in body
    assert all(item["function"]["strict"] is True for item in body["tools"])


@pytest.mark.parametrize("protocol", ["invalid", "DeepSeek", "", None])
def test_invalid_protocol_is_not_silently_downgraded(deepseek_config, protocol):
    config = {**deepseek_config, "protocol": protocol}
    with pytest.raises(provider.ProviderError) as error:
        provider.build_request(config, [], 100)
    assert error.value.code == "provider_protocol_invalid"


def test_analyzer_config_rejects_unknown_protocol(monkeypatch, deepseek_config):
    monkeypatch.setenv("MODEL_PROTOCOL", "typo-provider")
    with pytest.raises(HTTPException) as error:
        analyzer_config()
    assert error.value.status_code == 422 and error.value.detail == "model_protocol_invalid"


def test_protocol_is_frozen_without_key_and_part_of_job_identity(alert, monkeypatch, deepseek_config):
    key = uuid.uuid4().hex
    with Session.begin() as session:
        first = create_job(session, alert, "deepseek-fixture", key)
    monkeypatch.setenv("MODEL_PROTOCOL", "openai")
    with Session.begin() as session:
        with pytest.raises(HTTPException) as error:
            create_job(session, alert, "deepseek-fixture", key)
        assert error.value.detail == "idempotency_content_conflict"
    with Session.begin() as session:
        second = create_job(session, alert, "deepseek-fixture", uuid.uuid4().hex)
    with Session() as session:
        old = session.get(AnalysisJob, first["id"])
        new = session.get(AnalysisJob, second["id"])
        assert old.id != new.id and old.config_hash != new.config_hash
        assert old.snapshot_id == new.snapshot_id
        assert old.config["protocol"] == "deepseek" and new.config["protocol"] == "openai"
        assert CANARY_KEY.encode() not in canonical(old.config)
        assert CANARY_KEY.encode() not in canonical(new.config)


def test_deepseek_mock_tool_to_validated_result_and_wire_budget(alert, monkeypatch, deepseek_config):
    reserved = []
    original_reserve = analyzer.reserve

    def reserve_with_capture(*args, **kwargs):
        if args[3] == "rounds":
            reserved.append(kwargs["input_tokens"])
        return original_reserve(*args, **kwargs)

    monkeypatch.setattr(analyzer, "reserve", reserve_with_capture)

    def respond(body, round_number):
        if round_number == 1:
            return tool_message()
        served = json.loads(next(message["content"] for message in reversed(body["messages"])
                                 if message["role"] == "tool"))
        assert served["status"] in ["ok", "partial"] and served["facts"]
        result = result_from(served)
        result["summary"] = "模拟 DeepSeek HTTP 响应，仅用于 fixture 验证。"
        return {"role": "assistant", "content": json.dumps(result, ensure_ascii=False)}

    requests = mock_transport(monkeypatch, respond)
    item = claimed_job(alert, deepseek_config)
    analyzer.run_claim(item)
    assert len(requests) == 2
    assert reserved == [len(canonical(body)) + 512 for body in requests]
    assert requests[0]["tool_choice"] == "required" and requests[1]["tool_choice"] == "none"
    assert "tools" not in requests[1]
    with Session() as session:
        job = session.get(AnalysisJob, item["id"])
        result = session.scalar(select(AnalysisResult).where(AnalysisResult.job_id == job.id))
        attempt = session.get(AnalysisAttempt, item["attempt_id"])
        assert job.status == "partial" and job.error_code is None
        assert result is not None and result.attempt_id == attempt.id
        assert result.payload["facts"]
        assert {fact["fact_id"] for fact in result.payload["facts"]} <= set(attempt.served["facts"])
        assert job.budget["rounds"] == 2 and job.budget["tools"] == 1
        assert job.budget["input_tokens"] == 200 and job.budget["output_tokens"] == 40


def test_final_request_keeps_all_evidence_but_closes_tools(deepseek_config):
    history=[{"role":"tool","tool_call_id":"served","content":"{\"facts\":[{\"fact_id\":\"served-only\"}]}"}]
    before=copy.deepcopy(history)
    body=provider.build_request(deepseek_config,history,1500,final=True)
    assert history==before and history[0] in body["messages"]
    assert "tools" not in body and body["tool_choice"]=="none"
    assert body["response_format"]=={"type":"json_object"}
    with pytest.raises(provider.ProviderError):
        provider.build_request(deepseek_config,history,1500,first=True,final=True)


def test_provider_cannot_reopen_tools_after_final_budget_request(alert,monkeypatch,deepseek_config):
    requests=mock_transport(monkeypatch,lambda body,number:tool_message(call_id=f"call-{number}"))
    item=claimed_job(alert,deepseek_config)
    analyzer.run_claim(item)
    with Session() as session:
        job=session.get(AnalysisJob,item["id"])
        audits=list(session.scalars(select(ToolAudit).where(ToolAudit.attempt_id==item["attempt_id"])))
        assert job.status=="failed" and job.error_code=="provider_tool_after_final_request"
        assert len(requests)==2 and len(audits)==1
        assert session.scalar(select(AnalysisResult).where(AnalysisResult.job_id==job.id)) is None


def test_isolated_model_refuses_an_already_loaded_application_database(deepseek_config,tmp_path):
    from scripts.live_model import isolated_acceptance
    with pytest.raises(RuntimeError,match="isolated_model_requires_fresh_process"):
        isolated_acceptance(tmp_path)


def test_deepseek_mock_unknown_tool_is_denied_and_audited(alert, monkeypatch, deepseek_config):
    def respond(body, round_number):
        if round_number == 1:
            return tool_message("exec_command", {"cmd": "must never execute"}, "denied-tool")
        if round_number == 2:
            denied = json.loads(next(message["content"] for message in reversed(body["messages"])
                                    if message["role"] == "tool"))
            assert denied["status"] == "denied" and denied["error_code"] == "tool_not_allowed"
            assert not denied["returned_event_ids"] and not denied["returned_fact_ids"]
            return tool_message(call_id="allowed-tool")
        served = json.loads(next(message["content"] for message in reversed(body["messages"])
                                 if message["role"] == "tool"))
        return {"role": "assistant", "content": json.dumps(result_from(served), ensure_ascii=False)}

    requests = mock_transport(monkeypatch, respond)
    item = claimed_job(alert, deepseek_config)
    analyzer.run_claim(item)
    with Session() as session:
        job = session.get(AnalysisJob, item["id"])
        audits = list(session.scalars(select(ToolAudit).where(ToolAudit.attempt_id == item["attempt_id"])))
        denied = next(row.payload for row in audits if row.payload["tool"] == "exec_command")
        assert denied["status"] == "denied" and denied["error_code"] == "tool_not_allowed"
        assert not denied["returned_event_ids"] and not denied["returned_fact_ids"]
        assert job.status == "partial" and len(requests) == 3


@pytest.mark.parametrize("invalid", ["unserved_reference", "blank", "schema"])
def test_deepseek_mock_invalid_final_json_is_not_published(alert, monkeypatch, deepseek_config, invalid):
    def respond(body, round_number):
        if round_number == 1:
            return tool_message()
        if invalid == "blank":
            return {"role": "assistant", "content": "   "}
        if invalid == "schema":
            return {"role": "assistant", "content": '{"summary":"JSON but not the analysis contract"}'}
        served = json.loads(next(message["content"] for message in reversed(body["messages"])
                                 if message["role"] == "tool"))
        result = result_from(served)
        result["facts"].append({"fact_id": "forged-unserved-fixture-id"})
        return {"role": "assistant", "content": json.dumps(result, ensure_ascii=False)}

    requests = mock_transport(monkeypatch, respond)
    item = claimed_job(alert, deepseek_config)
    analyzer.run_claim(item)
    with Session() as session:
        job = session.get(AnalysisJob, item["id"])
        assert job.status == "failed" and job.error_code == "analysis_validation_failed"
        assert job.budget["repairs"] == 1 and len(requests) == 3
        assert session.scalar(select(AnalysisResult).where(AnalysisResult.job_id == job.id)) is None


def test_shared_tool_view_keeps_all_typed_relations_sources_and_ids(alert,deepseek_config):
    item=claimed_job(alert,deepseek_config)
    with Session.begin() as session:
        full=execute(session,item["id"],item["token"],"get_alert",{})
    original=copy.deepcopy(full);view=compact_response(full)
    assert full==original and len(canonical(view))<len(canonical(full))
    assert view["evidence_view"]=="shared-references-v1"
    facts={fact["fact_id"]:fact for fact in view["facts"]}
    for fact in full["facts"]:
        actual=facts[fact["fact_id"]]
        assert {k:v for k,v in fact.items() if k!="text"}=={k:v for k,v in actual.items() if k!="text"}
    for field in ["returned_event_ids","returned_fact_ids","returned_edge_ids","coverage","applied_scope"]:
        assert view[field]==full[field]
    for edge in view["edges"]:
        original_edge=next(row for row in full["edges"] if row["edge_id"]==edge["edge_id"])
        if "same_relation_as_fact_id" in edge:
            fact=facts[edge["same_relation_as_fact_id"]]
            assert [original_edge[k] for k in ["source","target","edge_type","event_ids","result","event_time_mono_ns","version"]]==[fact[k] for k in ["subject_id","object_id","action","event_ids","result","event_time_mono_ns","version"]]
        else:assert edge==original_edge
    changed=copy.deepcopy(full);changed["edges"][0]["future_metadata"]="must remain visible"
    assert compact_response(changed)["edges"][0]==changed["edges"][0]


@pytest.mark.parametrize("read_count",[5,6,8])
def test_default_context_budget_serves_full_multievent_alert_and_finishes(alert,monkeypatch,deepseek_config,read_count):
    stream=Stream();stream.exec(exe="/usr/bin/cat")
    for second in range(2,read_count+2):stream.io(when=second)
    space="replay-"+uuid.uuid4().hex;inject(stream.events,space)
    with Session() as session:alert_id=session.scalar(select(Alert.id).where(Alert.space==space))
    item=claimed_job(alert_id,deepseek_config)
    with Session() as session:
        snapshot=session.get(Snapshot,session.get(AnalysisJob,item["id"]).snapshot_id)
        seed_ids=set(snapshot.content["alert"]["seed_event_ids"])
        seed_facts={f["fact_id"] for f in snapshot.content["facts"] if set(f["event_ids"])<=seed_ids}
        assert len(seed_ids)==read_count+1 and len(seed_facts)==read_count+1
    def respond(body,number):
        assert len(canonical(body))+512<=12000
        if number==1:return tool_message()
        served=json.loads(next(m["content"] for m in reversed(body["messages"]) if m["role"]=="tool"))
        assert set(served["returned_event_ids"])==seed_ids
        assert set(served["returned_fact_ids"])==seed_facts
        assert not served["truncated"] and not served["coverage"].get("tool_context_limited")
        return {"role":"assistant","content":json.dumps(result_from(served),ensure_ascii=False)}
    requests=mock_transport(monkeypatch,respond);analyzer.run_claim(item)
    with Session() as session:
        job=session.get(AnalysisJob,item["id"])
        last_tool=json.loads(next(m["content"] for m in reversed(requests[-1]["messages"]) if m["role"]=="tool"))
        assert job.status=="partial" and job.error_code is None,(job.error_code,len(canonical(requests[-1]))+512,len(last_tool["returned_event_ids"]),len(canonical(last_tool)),last_tool["truncated"])
        assert len(requests)==2
        result=session.scalar(select(AnalysisResult).where(AnalysisResult.job_id==job.id))
        assert {f["fact_id"] for f in result.payload["facts"]}==seed_facts
        assert set(session.get(AnalysisAttempt,item["attempt_id"]).served["facts"])==seed_facts
        assert not any(row.payload["context_limited"] for row in session.scalars(select(ToolAudit).where(ToolAudit.attempt_id==item["attempt_id"])))


def test_context_truncation_never_grants_trimmed_fact_ids(alert,monkeypatch,deepseek_config):
    import hashlib
    item=claimed_job(alert,deepseek_config)
    with Session.begin() as session:
        snap=session.get(Snapshot,session.get(AnalysisJob,item["id"]).snapshot_id)
        content=copy.deepcopy(snap.content)
        read_fact=next(f for f in content["facts"] if f["action"]=="read")
        omitted=read_fact["fact_id"]
        # A large future fact field must not silently disappear during compacting.
        read_fact["fixture_context_padding"]="X"*16000
        snap.content=content;snap.digest=hashlib.sha256(canonical(content)).hexdigest()
    def respond(body,number):
        assert len(canonical(body))+512<=12000
        if number==1:return tool_message()
        served=json.loads(next(m["content"] for m in reversed(body["messages"]) if m["role"]=="tool"))
        assert served["truncated"] and served["coverage"]["tool_context_limited"]
        assert served["returned_fact_ids"] and omitted not in served["returned_fact_ids"]
        result=result_from(served);result["facts"].append({"fact_id":omitted})
        return {"role":"assistant","content":json.dumps(result,ensure_ascii=False)}
    requests=mock_transport(monkeypatch,respond);analyzer.run_claim(item)
    with Session() as session:
        job=session.get(AnalysisJob,item["id"])
        assert job.status=="failed" and job.error_code=="analysis_validation_failed"
        assert len(requests)==3 and job.budget["repairs"]==1
        assert omitted not in session.get(AnalysisAttempt,item["attempt_id"]).served["facts"]
        assert session.scalar(select(AnalysisResult).where(AnalysisResult.job_id==job.id)) is None


@pytest.mark.parametrize("context_version",[2,3,4])
@pytest.mark.parametrize("core_last",[False,True])
def test_parallel_context_calls_cannot_starve_core_seed_evidence(alert,monkeypatch,deepseek_config,core_last,context_version):
    deepseek_config=copy.deepcopy(deepseek_config);deepseek_config["tool_context_version"]=context_version
    item=claimed_job(alert,deepseek_config)
    assert item["config"]["tool_context_version"]==context_version
    with Session() as session:
        content=session.get(Snapshot,session.get(AnalysisJob,item["id"]).snapshot_id).content
        seeds=set(content["alert"]["seed_event_ids"])
    calls=[tool_message()["tool_calls"][0],tool_message("get_process_context",{"proc_uid":"p1","depth":4},"expand-process")["tool_calls"][0],tool_message("get_connection_context",{"connection_id":"out-of-core"},"expand-connection")["tool_calls"][0]]
    if core_last:calls=calls[1:]+calls[:1]
    def respond(body,number):
        assert len(canonical(body))+512<=12000
        if number==1:return {"role":"assistant","content":None,"tool_calls":calls}
        assert body["tool_choice"]=="none"
        replies=[message for message in body["messages"] if message["role"]=="tool"]
        assert [reply["tool_call_id"] for reply in replies]==[call["id"] for call in calls]
        payloads={reply["tool_call_id"]:json.loads(reply["content"]) for reply in replies}
        served=payloads["fixture-tool-call"]
        assert set(served["returned_event_ids"])==seeds and served["returned_fact_ids"] and not served["truncated"]
        for key in ["expand-process","expand-connection"]:
            assert payloads[key]["status"]=="denied" and payloads[key]["error_code"]=="tool_context_deferred"
            assert not any(payloads[key][field] for field in ["returned_event_ids","returned_fact_ids","returned_edge_ids"])
        return {"role":"assistant","content":json.dumps(result_from(served),ensure_ascii=False)}
    requests=mock_transport(monkeypatch,respond);analyzer.run_claim(item)
    with Session() as session:
        row=session.get(AnalysisJob,item["id"])
        assert row.status=="partial" and row.error_code is None and len(requests)==2
        assert row.budget["tools"]==3 and row.budget["rounds"]==2
        assert set(session.get(AnalysisAttempt,item["attempt_id"]).served["events"])==seeds
        audits=list(session.scalars(select(ToolAudit).where(ToolAudit.attempt_id==item["attempt_id"])))
        assert len(audits)==3 and all(audit.payload["context_limited"] is False for audit in audits)


@pytest.mark.parametrize("repeat_error",[False,True])
def test_timeline_repair_reports_only_enums_and_orders_only_served_selected_ids(alert,monkeypatch,deepseek_config,repeat_error):
    item=claimed_job(alert,deepseek_config)
    assert item["config"]["tool_context_version"]==4
    private="fixture-invalid-provider-text-never-persist"
    canonical_ids=[]
    def respond(body,number):
        assert len(canonical(body))+512<=12000
        if number==1:return tool_message()
        served=json.loads(next(m["content"] for m in reversed(body["messages"]) if m["role"]=="tool"))
        assert served["canonical_fact_order_ref"]=="facts[].fact_id"
        result=result_from(served)
        assert [fact["fact_id"] for fact in served["facts"]]==result["timeline_fact_ids"]
        if number==2:
            canonical_ids.extend(result["timeline_fact_ids"])
            assert len(canonical_ids)>1
        else:
            hint=body["messages"][-2] if body["messages"][-1]["content"].startswith("Final JSON now") else body["messages"][-1]
            assert "timeline_order_invalid" in hint["content"]
            assert json.dumps(canonical_ids,separators=(",",":")) in hint["content"]
            assert private not in canonical(body).decode()
        if number==2 or repeat_error:
            result["timeline_fact_ids"]=list(reversed(result["timeline_fact_ids"]))
            result["summary"]=private
        return {"role":"assistant","content":json.dumps(result,ensure_ascii=False)}
    requests=mock_transport(monkeypatch,respond);analyzer.run_claim(item)
    with Session() as session:
        row=session.get(AnalysisJob,item["id"]);attempt=session.get(AnalysisAttempt,item["attempt_id"])
        assert len(requests)==3 and row.budget["repairs"]==1
        assert attempt.usage["validation_errors"]==["timeline_order_invalid"]*(2 if repeat_error else 1)
        assert private not in canonical(attempt.usage).decode()
        result=session.scalar(select(AnalysisResult).where(AnalysisResult.job_id==row.id))
        if repeat_error:assert row.status=="failed" and row.error_code=="analysis_validation_failed" and result is None
        else:assert row.status=="partial" and row.error_code is None and result.payload["timeline_fact_ids"]==canonical_ids


def test_validation_diagnostic_whitelist_and_backend_equal_time_order():
    from backend.app.analysis.tools import ordered_facts
    assert analyzer.validation_error_code(HTTPException(422,"fixture-untrusted-raw-error"))=="analysis_validation_error"
    assert analyzer.validation_error_code(HTTPException(422,["fixture-untrusted-raw-error"]))=="analysis_validation_error"
    assert analyzer.validation_error_code(ValueError("fixture-untrusted-raw-error"))=="invalid_json"
    content={"events":[{"event_id":"event-b","event_time_mono_ns":"100","sequence":"2"},{"event_id":"event-a","event_time_mono_ns":"100","sequence":"1"}]}
    facts=[{"fact_id":"fact-0","event_ids":["event-b"]},{"fact_id":"fact-z","event_ids":["event-a"]},{"fact_id":"fact-a","event_ids":["event-a"]}]
    assert [fact["fact_id"] for fact in ordered_facts(content,facts)]==["fact-a","fact-z","fact-0"]


def test_v4_indexed_fields_roundtrip_preserves_all_fields_ids_and_unknown_metadata(alert,deepseek_config):
    item=claimed_job(alert,deepseek_config)
    with Session.begin() as session:full=execute(session,item["id"],item["token"],"get_alert",{})
    full["facts"][0]["future_metadata"]={"bool":True,"number":1,"float":1.0}
    full["facts"][0]["record"]={"future_canonical_field":"preserve without decoding"}
    full["edges"][0]["future_metadata"]={"preserved":"exactly"}
    original=copy.deepcopy(full);view=compact_response(full,4)
    assert full==original and view["evidence_view"]=="indexed-fields-v4"
    assert {fact["fact_id"] for fact in view["facts"]}==set(full["returned_fact_ids"])
    assert {edge["edge_id"] for edge in view["edges"]}==set(full["returned_edge_ids"])
    assert expand_response(view)==full
