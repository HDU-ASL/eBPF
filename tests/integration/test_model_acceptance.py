"""Fixture-only acceptance gate tests; injected runners never contact a model."""
import uuid

import pytest
from sqlalchemy import select

from backend.app.analysis.jobs import analyzer_config, claim, create_job, finish
from backend.app.analysis.tools import execute
from backend.app.db import Session
from backend.app.domain.models import Alert, AnalysisAttempt, AnalysisJob
from scripts import live_model
from tests.factory import Stream
from tests.integration.test_analysis import result_from
from tests.integration.test_detection import inject

discover_alert = live_model.select_alert


@pytest.fixture
def model_case(monkeypatch):
    stream = Stream()
    stream.exec(exe="/usr/bin/cat")
    stream.io()
    space = "replay-" + uuid.uuid4().hex
    inject(stream.events, space)
    with Session() as session:
        alert_id = session.scalar(select(Alert).where(Alert.space == space)).id
    monkeypatch.setenv("MODEL_BASE_URL", "https://fixture-provider.invalid/v1")
    monkeypatch.setenv("MODEL_ID", "fixture-only-model")
    monkeypatch.setenv("MODEL_API_KEY", "fixture-no-network-canary")
    monkeypatch.setattr(live_model, "select_alert", lambda session, category: session.get(Alert, alert_id))
    return alert_id


def publish_fixture_attempt(item, mode="real"):
    # This is a database stub for the gate, not an invocation of RealProvider.
    with Session.begin() as session:
        tool = execute(session, item["id"], item["token"], "get_alert", {})
        attempt = session.get(AnalysisAttempt, item["attempt_id"])
        attempt.usage = {"provider_mode": mode, "last_usage": {"prompt_tokens": 10, "completion_tokens": 10}}
        finish(session, item["id"], item["token"], "partial", result_from(tool))


def test_model_gate_never_reuses_old_terminal_result_or_tools(model_case, monkeypatch):
    first = live_model.acceptance(runner=publish_fixture_attempt, categories=["sensitive_file"])
    assert first["status"] == "pass"
    assert first["reports"][0]["tools"] and first["reports"][0]["provider_response_recorded"]
    monkeypatch.setenv("MODEL_API_KEY", "changed-invalid-fixture-key")
    second = live_model.acceptance(runner=lambda item: pytest.fail("cached job must not run"), categories=["sensitive_file"])
    assert second["status"] == "blocked" and second["no_real_calls_performed"]
    assert second["reports"][0]["code"] == "blocked_requires_fresh_attempt"
    assert second["reports"][0]["job_id"] == first["reports"][0]["job_id"]
    assert "tools" not in second["reports"][0]
    assert second["run_id"] != first["run_id"]


def test_model_gate_blocks_when_another_owner_already_claimed(model_case):
    with Session.begin() as session:
        job_id = create_job(session, model_case, "fixture-owner", uuid.uuid4().hex)["id"]
    with Session.begin() as session:
        assert claim(session, job_id=job_id)
    report = live_model.acceptance(runner=lambda item: pytest.fail("another owner must not run"), categories=["sensitive_file"])
    assert report["status"] == "blocked" and report["no_real_calls_performed"]
    assert report["reports"][0]["code"] == "blocked_requires_fresh_attempt"


def test_model_gate_excludes_audits_and_result_from_previous_attempt(model_case):
    first = live_model.acceptance(runner=publish_fixture_attempt, categories=["sensitive_file"])
    previous = first["reports"][0]
    with Session.begin() as session:
        # Deliberately retain stale terminal records to test the attempt fence.
        session.get(AnalysisJob, previous["job_id"]).status = "queued"
    def current_without_evidence(item):
        with Session.begin() as session:
            session.get(AnalysisJob, item["id"]).status = "partial"
            session.get(AnalysisAttempt, item["attempt_id"]).usage = {"provider_mode": "real", "last_usage": {}}
    report = live_model.acceptance(runner=current_without_evidence, categories=["sensitive_file"])
    current = report["reports"][0]
    assert report["status"] == "fail" and current["tools"] == []
    assert current["attempt_id"] != previous["attempt_id"]
    assert current["result_attempt_id"] == previous["attempt_id"]
    assert "no_real_calls_performed" not in report


def test_model_gate_refuses_fixture_provider_usage(model_case):
    report = live_model.acceptance(runner=lambda item: publish_fixture_attempt(item, "fake"), categories=["sensitive_file"])
    assert report["status"] == "fail"
    assert not report["reports"][0]["provider_response_recorded"]
    assert report["reports"][0]["network_call_status"] == "unknown"
    assert "no_real_calls_performed" not in report


def test_model_gate_runner_failure_does_not_claim_no_network_calls(model_case):
    def uncertain_failure(item):
        raise TimeoutError("fixture cannot know whether a remote request reached the provider")
    report = live_model.acceptance(runner=uncertain_failure, categories=["sensitive_file"])
    assert report["status"] == "fail"
    assert report["reports"][0]["network_call_status"] == "unknown"
    assert report["reports"][0]["runner_error_type"] == "TimeoutError"
    assert "no_real_calls_performed" not in report


def test_model_gate_missing_credentials_is_import_safe_and_does_not_open_database(monkeypatch):
    for key in ["MODEL_BASE_URL", "MODEL_ID", "MODEL_API_KEY"]:
        monkeypatch.delenv(key, raising=False)
    result = live_model.acceptance(session_factory=lambda: pytest.fail("must not open a database"))
    assert result["status"] == "blocked" and result["no_real_calls_performed"]
    assert result["reports"] == []


def test_model_gate_discovery_excludes_invalidated_alerts(model_case):
    # Use the real discovery function, with a unique category to isolate this test.
    category = "fixture-" + uuid.uuid4().hex
    with Session.begin() as session:
        alert = session.get(Alert, model_case)
        alert.category = category
        alert.payload = {**alert.payload, "match_status": "invalidated"}
    with Session() as session:
        assert discover_alert(session, category) is None
