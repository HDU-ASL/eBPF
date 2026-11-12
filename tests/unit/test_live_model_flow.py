"""Fixture-only live-flow gate tests: no DB, SSH, service or provider access."""
import copy
import json

import pytest

from scripts import live_model as flow


@pytest.fixture
def document():
    return {"run_name": "controlled-fixture-only", "collection_stopped": True,
            "source_origin": "live", "data_space_id": "live", "host_id": "host-fixture",
            "boot_id": "boot-fixture", "event_ids": ["event-fixture"], "rule_versions": ["fixture-v2"],
            "alerts": [{"id": "alert-" + category, "category": category} for category in flow.CATEGORIES]}


def make_bundle(document, category, *, state="partial"):
    alert_id = "alert-" + category
    event = {"event_id": "event-fixture", "host_id": document["host_id"], "boot_id": document["boot_id"],
             "data_space_id": "live", "data_origin": "live", "source_origin": "live",
             "event_time_mono_ns": "100", "sequence": "1"}
    row = {"row_id": "event-row-fixture", "event_id": event["event_id"], "host_id": event["host_id"],
           "boot_id": event["boot_id"], "space": "live", "digest": flow._digest(event), "payload": event}
    payload = {"alert_id": alert_id, "category": category, "seed_event_ids": [event["event_id"]],
               "rule_version": "fixture-v2", "evidence_version": 1, "missing_conditions": ["fd_unknown"]}
    alert = {"id": alert_id, "category": category, "space": "live", "host_id": document["host_id"],
             "boot_id": document["boot_id"], "evidence_version": 1, "payload": payload,
             "job_ids": [], "seed_rows": [row]}
    fact = {"fact_id": "fact-fixture", "event_ids": [event["event_id"]], "action": "read"}
    content = {"scope": {"space": "live", "host": document["host_id"], "boot": document["boot_id"]},
               "alert": payload, "events": [event], "facts": [fact], "edges": [],
               "coverage": {"gaps": ["sensor_coverage_unqualified"]}}
    config = {"provider_mode": "real", "model": "fixture-never-called", "prompt_version": "2",
              "tool_version": "1", "tool_context_version": 1, "provider_url": "https://fixture.invalid/v1"}
    job_id = "job-" + category
    job = {"id": job_id, "alert_id": alert_id, "snapshot_id": "snapshot-" + category, "status": state,
           "error_code": None, "config": config, "config_hash": flow._digest(config), "lease_token": 1,
           "first_claim_at": 101, "budget": {"input_tokens": 20, "output_tokens": 10}}
    audit = {"tool": "get_alert", "provider_mode": "real", "tool_context_version": 1,
             "status": "ok", "returned_event_ids": [event["event_id"]], "returned_fact_ids": [fact["fact_id"]],
             "returned_edge_ids": [], "response_bytes": 512, "context_limited": False}
    attempt = {"id": job_id + ":1", "job_id": job_id, "lease_token": 1,
               "served": {"events": [event["event_id"]], "facts": [fact["fact_id"]], "edges": []},
               "usage": {"provider_mode": "real", "model": config["model"], "tool_context_version": 1,
                         "last_usage": {"prompt_tokens": 20, "completion_tokens": 10}}, "tools": [audit]}
    result = {"summary": "Fixture gate data, never a real-provider verification.", "facts": [fact],
              "timeline_fact_ids": [fact["fact_id"]], "observed_edge_ids": [], "observed_edges": [],
              "hypotheses": [], "evidence_gaps": [], "technique_mappings": [], "recommended_checks": [],
              "analysis_status": state, "model_analysis_status": "partial" if state == "partial" else "succeeded",
              "job_id": job_id, "snapshot_id": job["snapshot_id"], "case_id": alert_id,
              "provider_mode": "real", "summary_source": "model_generated", "model": config["model"],
              "prompt_version": "2", "tool_version": "1", "backend_coverage": content["coverage"],
              "backend_missing_conditions": payload["missing_conditions"]}
    return {"job": job, "alert": alert,
            "snapshot": {"id": job["snapshot_id"], "alert_id": alert_id, "evidence_version": 1,
                         "status": "ready", "digest": flow._digest(content), "content": content},
            "members": [{"event_id": row["event_id"], "event_row_id": row["row_id"], "row": row}],
            "attempts": [attempt], "published": {"id": job_id + ":1", "job_id": job_id,
                                                 "attempt_id": attempt["id"], "payload": result}}


class Repository:
    def __init__(self, document):
        self.bundles = {"job-" + category: make_bundle(document, category) for category in flow.CATEGORIES}

    def alert(self, alert_id):
        return copy.deepcopy(next(bundle["alert"] for bundle in self.bundles.values() if bundle["alert"]["id"] == alert_id))

    def bundle(self, job_id):
        return copy.deepcopy(self.bundles[job_id])


class Api:
    def __init__(self, repository):
        self.repository = repository
        self.calls = []
        self.pending = False
        self.mismatch_result = False

    def request(self, method, path, **kwargs):
        self.calls.append((method, path, kwargs))
        value = {}
        if method == "POST":
            category = path.removeprefix("/api/v1/alerts/alert-").removesuffix("/analyses")
            value = {"id": "job-" + category, "existing": False, "snapshot_id": "snapshot-" + category}
        elif path.startswith("/api/v1/alerts/"):
            alert_id = path.removeprefix("/api/v1/alerts/")
            value = {"id": alert_id, "analyses": [{"id": jid} for jid in self.repository.alert(alert_id)["job_ids"]]}
        else:
            bundle = self.repository.bundle(path.removeprefix("/api/v1/analyses/"))
            job = bundle["job"]
            value = {"id": job["id"], "alert_id": job["alert_id"], "status": "running" if self.pending else job["status"],
                     "snapshot_id": job["snapshot_id"], "result": bundle["published"]["payload"], "evidence_current": True}
            if self.mismatch_result:
                value["result"] = {"summary": "wrong response"}
        return type("Response", (), {"status_code": 202 if method == "POST" else 200, "json": lambda self: value})()


def run(document, tmp_path, repository=None, api=None, **kwargs):
    repository = repository or Repository(document)
    api = api or Api(repository)
    return flow.live_alert_acceptance(document, tmp_path, repository=repository, client=api,
                                      wall_clock=lambda: 100, **kwargs)


def test_valid_partial_is_technical_pass_but_never_strict_complete(document, tmp_path):
    repository = Repository(document)
    api = Api(repository)
    result = run(document, tmp_path, repository, api)
    assert result["status"] == "pass" and result["technical_completed"]
    assert not result["strict_complete"] and not result["evidence_complete"]
    assert result["analysis_evidence_status"] == "partial"
    assert len(result["reports"]) == 4
    assert all(row["analysis_evidence_status"] == "partial" and row["references_valid"] for row in result["reports"])
    assert sum(method == "POST" for method, *_ in api.calls) == 4
    # Every candidate is queued/frozen before polling starts. No self-claim path.
    assert [method for method, *_ in api.calls] == ["GET"] * 4 + ["POST"] * 4 + ["GET"] * 4
    for category in flow.CATEGORIES:
        saved = json.loads((tmp_path / ("live-model-" + category + ".json")).read_text())
        assert "provider_url" not in saved["job"]["config"]
        assert saved["published"]["payload"]["analysis_status"] == "partial"


def test_context_limited_publication_does_not_pass_flow_gate(document, tmp_path):
    repository = Repository(document)
    repository.bundles["job-sensitive_file"]["attempts"][0]["tools"][0]["context_limited"] = True
    result = run(document, tmp_path, repository)
    assert result["status"] == "partial" and result["technical_completed"]
    report = next(row for row in result["reports"] if row["category"] == "sensitive_file")
    assert report["tool_context_limited"] and report["snapshot_coverage_gaps"] == ["sensor_coverage_unqualified"]


def test_api_result_must_match_durable_publication(document, tmp_path):
    repository = Repository(document)
    api = Api(repository)
    api.mismatch_result = True
    result = run(document, tmp_path, repository, api)
    assert result["status"] == "fail" and not result["technical_completed"]
    assert all(row["code"] == "api_published_result_mismatch_or_stale" for row in result["reports"])


def test_previous_analysis_blocks_before_any_post(document, tmp_path):
    repository = Repository(document)
    repository.bundles["job-web_command"]["alert"]["job_ids"] = ["previous-job"]
    api = Api(repository)
    result = run(document, tmp_path, repository, api)
    assert result["status"] == "blocked" and result["no_real_calls_performed"]
    assert not any(method == "POST" for method, *_ in api.calls)


def test_independent_worker_timeout_remains_blocked(document, tmp_path):
    repository = Repository(document)
    api = Api(repository)
    api.pending = True
    ticks = iter([0, 0, 2])
    result = run(document, tmp_path, repository, api, timeout_seconds=1,
                 clock=lambda: next(ticks), sleep=lambda _: None)
    assert result["status"] == "blocked" and not result["technical_completed"]
    assert len(result["reports"]) == 4
    assert all(row["code"] == "independent_analyzer_poll_timeout" for row in result["reports"])
    assert "no_real_calls_performed" not in result


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000", "http://[::1]:8000/", "https://localhost:18443"])
def test_api_url_allows_local_http_8000_or_ca_verified_tls(url):
    assert flow.validate_live_api_url(url) == url.rstrip("/")


@pytest.mark.parametrize("url", ["http://127.0.0.1:8001", "http://localhost", "http://120.55.119.187:8000",
                                 "https://example.com", "https://user:secret@localhost", "http://127.0.0.1:8000?token=x",
                                 "http://127.0.0.1:8000/api", "http://127.0.0.1:8000#x"])
def test_api_url_never_sends_admin_bearer_outside_local_boundary(url):
    with pytest.raises(flow.LiveFlowError):
        flow.validate_live_api_url(url)


@pytest.mark.parametrize("mutation", [
    lambda d: d.update(collection_stopped=False),
    lambda d: d.update(source_origin="synthetic"),
    lambda d: d.update(data_space_id="replay"),
    lambda d: d.update(alerts=d["alerts"][:3]),
    lambda d: d["alerts"][1].update(id=d["alerts"][0]["id"]),
    lambda d: d["alerts"][1].update(category="reverse_shell"),
    lambda d: d["alerts"][1].update(host_id="other-host"),
    lambda d: d.update(event_ids=[]),
])
def test_handoff_rejects_incomplete_synthetic_or_cross_scope_set(document, mutation):
    mutation(document)
    with pytest.raises(flow.LiveFlowError):
        flow.validate_live_handoff(document)


@pytest.mark.parametrize("mutation,code", [
    (lambda b: b["alert"]["payload"].update(seed_event_ids=["old-run-event"]), "alert_seeds_outside_this_run"),
    (lambda b: b["members"][0]["row"].update(boot_id="other-boot"), "non_live_or_cross_scope_event"),
    (lambda b: b["members"][0]["row"].update(digest="bad"), "live_event_digest_mismatch"),
    (lambda b: b["snapshot"].update(digest="bad"), "frozen_snapshot_invalid"),
    (lambda b: b["job"].update(first_claim_at=99), "fresh_independent_attempt_required"),
    (lambda b: b["published"].update(attempt_id="old-attempt"), "published_current_attempt_result_required"),
    (lambda b: b["attempts"][0]["usage"].update(provider_mode="fake"), "real_provider_response_required"),
    (lambda b: b["attempts"][0]["usage"].update(last_usage={}), "real_provider_response_required"),
    (lambda b: b["attempts"][0]["tools"][0].update(provider_mode="fake"), "tool_audit_provider_or_version_invalid"),
    (lambda b: b["attempts"][0]["tools"][0].update(returned_fact_ids=["forged-fact"]), "audit_ids_not_served"),
    (lambda b: b["published"]["payload"].update(timeline_fact_ids=["forged-fact"]), "published_references_invalid"),
    (lambda b: b["published"]["payload"]["facts"][0].update(action="invented-action"), "frozen_snapshot_invalid"),
    (lambda b: b["job"].update(error_code="round_input_exceeded"), "published_job_has_error_code"),
])
def test_durable_gate_rejects_wrong_scope_stale_attempt_and_forged_references(document, mutation, code):
    bundle = make_bundle(document, "sensitive_file")
    mutation(bundle)
    with pytest.raises(flow.LiveFlowError, match=code):
        flow.validate_live_bundle(bundle, document["alerts"][1], document, submitted_ns=100)


def test_missing_admin_token_does_not_open_database_or_contact_api(document, tmp_path, monkeypatch):
    monkeypatch.delenv("LIVE_ADMIN_TOKEN", raising=False)
    monkeypatch.setattr(flow, "LiveEvidenceRepository", lambda: pytest.fail("must not open real DB"))
    result = flow.live_alert_acceptance(document, tmp_path)
    assert result["status"] == "blocked" and result["code"] == "LIVE_ADMIN_TOKEN_required"
    assert result["no_real_calls_performed"]


def test_rendered_fact_cannot_change_the_frozen_backend_template(document):
    bundle = make_bundle(document, "sensitive_file")
    bundle["published"]["payload"]["facts"] = copy.deepcopy(bundle["published"]["payload"]["facts"])
    bundle["published"]["payload"]["facts"][0]["action"] = "invented-action"
    with pytest.raises(flow.LiveFlowError, match="published_templates_changed"):
        flow.validate_live_bundle(bundle, document["alerts"][1], document, submitted_ns=100)


def test_lost_submission_response_keeps_uncertain_outcome_without_secret(document, tmp_path):
    repository = Repository(document)
    api = Api(repository)
    original = api.request
    def request(method, path, **kwargs):
        if method == "POST":
            raise TimeoutError("fixture-secret-must-not-appear")
        return original(method, path, **kwargs)
    api.request = request
    result = run(document, tmp_path, repository, api)
    assert result["status"] == "fail" and len(result["reports"]) == 4
    assert result["reports"][0]["code"] == "api_submission_outcome_unknown"
    assert "fixture-secret" not in json.dumps(result)
    assert "no_real_calls_performed" not in result


def test_denied_call_without_evidence_can_recover_to_valid_publication(document):
    bundle = make_bundle(document, "sensitive_file")
    bundle["attempts"][0]["tools"].insert(0, {"tool": "unavailable_tool", "provider_mode": "real",
        "tool_context_version": 1, "status": "denied", "returned_event_ids": [], "returned_fact_ids": [],
        "returned_edge_ids": [], "response_bytes": 200, "context_limited": False})
    result = flow.validate_live_bundle(bundle, document["alerts"][1], document, submitted_ns=100)
    assert result["status"] == "pass" and result["technical_completed"] and not result["strict_complete"]


def prior_repository(document, *, same_config=False):
    repository = Repository(document)
    for category in flow.CATEGORIES:
        current = repository.bundles["job-" + category]
        old = copy.deepcopy(current)
        old_id = "old-job-" + category
        old["job"]["id"] = old_id
        if not same_config:
            old["job"]["config"]["tool_context_version"] = 0
            old["job"]["config_hash"] = flow._digest(old["job"]["config"])
        repository.bundles[old_id] = old
        current["alert"]["job_ids"] = [old_id]
    return repository


def test_explicit_retry_keeps_old_jobs_and_requires_new_config(document, tmp_path):
    repository = prior_repository(document)
    before = copy.deepcopy(repository.bundles)
    result = run(document, tmp_path, repository, retry_live_flow=True)
    assert result["status"] == "pass" and result["retry_live_flow"]
    assert len(result["reports"]) == 4
    assert all(row["prior_job_ids"] and row["config_hash"] not in row["prior_config_hashes"] for row in result["reports"])
    assert repository.bundles == before
    assert json.loads((tmp_path / "live-model-prior-jobs.json").read_text())["retry_live_flow"]


def test_retry_refuses_same_configuration_even_with_new_job_id(document, tmp_path):
    result = run(document, tmp_path, prior_repository(document, same_config=True), retry_live_flow=True)
    assert result["status"] == "fail" and result["code"] == "retry_requires_new_configuration"
    assert not result["technical_completed"]


def test_retry_refuses_old_claim_timestamp(document, tmp_path):
    repository = prior_repository(document)
    repository.bundles["job-web_command"]["job"]["first_claim_at"] = 99
    result = run(document, tmp_path, repository, retry_live_flow=True)
    assert result["status"] == "fail"
    assert result["reports"][-1]["code"] == "fresh_independent_attempt_required"


def test_retry_refuses_prior_snapshot_from_other_run(document, tmp_path):
    repository = prior_repository(document)
    repository.bundles["old-job-sensitive_file"]["snapshot"]["content"]["alert"]["seed_event_ids"] = ["different-run-event"]
    result = run(document, tmp_path, repository, retry_live_flow=True)
    assert result["status"] == "blocked" and result["no_real_calls_performed"]
    assert result["code"] == "retry_prior_job_belongs_to_different_live_run"


def test_retry_refuses_api_reuse_of_prior_job(document, tmp_path):
    repository = prior_repository(document)
    api = Api(repository)
    original = api.request
    def request(method, path, **kwargs):
        response = original(method, path, **kwargs)
        if method == "POST":
            value = response.json()
            value["id"] = "old-" + value["id"]
        return response
    api.request = request
    result = run(document, tmp_path, repository, api, retry_live_flow=True)
    assert result["status"] == "fail" and result["code"] == "retry_cannot_reuse_prior_job"
