"""Qualify only a newly claimed real-provider attempt, never a cached result."""
import argparse
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import quote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CATEGORIES = ("reverse_shell", "sensitive_file", "download_execute", "web_command")
REPLAY_DATASETS = ("d-bd964a85d6d3", "d-c9ff178dcb17", "d-24476fed6287", "d-feec0425d0be")


def select_alert(session, category):
    from sqlalchemy import func, select
    from backend.app.domain.models import Alert
    return session.scalar(select(Alert).where(
        Alert.category == category,
        func.coalesce(Alert.payload["match_status"].as_string(), "matched") == "matched",
    ).order_by(Alert.id))


def acceptance(session_factory=None, runner=None, categories=CATEGORIES):
    missing = [key for key in ["MODEL_BASE_URL", "MODEL_ID", "MODEL_API_KEY"] if not os.getenv(key)]
    if missing:
        return {"status": "blocked", "verification_mode": "real_model", "code": "BLOCKED_MODEL", "missing_variables": missing,
                "provider_mode": "unconfigured", "no_real_calls_performed": True, "reports": []}
    from sqlalchemy import select
    from backend.app.db import Session
    from backend.app.domain.models import AnalysisJob, AnalysisAttempt, AnalysisResult, ToolAudit
    from backend.app.analysis.jobs import create_job, claim
    from backend.app.analysis.tools import SCHEMAS
    from backend.app.workers.analyzer import run_claim
    session_factory = session_factory or Session
    runner = runner or run_claim
    run_id = uuid.uuid4().hex
    reports = []
    entered_runner = False
    for category in categories:
        with session_factory.begin() as session:
            alert = select_alert(session, category)
            if alert is None:
                reports.append({"category": category, "status": "blocked", "code": "matched_alert_required",
                                "no_real_calls_performed": True})
                continue
            # A fresh HTTP idempotency identity does not bypass the natural
            # alert/snapshot/config/replicate=0 job identity.
            created = create_job(session, alert.id, "real-model-acceptance", run_id + ":" + category)
            job_id = created["id"]
        with session_factory.begin() as session:
            item = claim(session, job_id=job_id)
        if item is None:
            reports.append({"category": category, "job_id": job_id, "status": "blocked",
                            "code": "blocked_requires_fresh_attempt", "no_real_calls_performed": True})
            continue
        attempt_id = item["attempt_id"]
        entered_runner = True
        runner_error = None
        try:
            runner(item)
        except Exception as error:
            runner_error = type(error).__name__
        with session_factory() as session:
            job = session.get(AnalysisJob, job_id)
            attempt = session.get(AnalysisAttempt, attempt_id)
            audits = list(session.scalars(select(ToolAudit).where(ToolAudit.attempt_id == attempt_id)))
            result = session.scalar(select(AnalysisResult).where(AnalysisResult.job_id == job_id))
            usage = attempt.usage if attempt else {}
            tools = [audit.payload for audit in audits]
            evidence_tools = [tool for tool in tools if tool.get("provider_mode") == "real"
                              and tool.get("tool") in SCHEMAS and tool.get("status") in ["ok", "partial"]
                              and any(tool.get(key) for key in ["returned_event_ids", "returned_fact_ids", "returned_edge_ids"])]
            real_response = usage.get("provider_mode") == "real" and isinstance(usage.get("last_usage"), dict)
            passed = (runner_error is None and job.config.get("provider_mode") == "real" and real_response
                      and job.status in ["partial", "succeeded"] and attempt is not None
                      and attempt.lease_token == item["token"] and job.lease_token == item["token"] and result is not None
                      and result.attempt_id == attempt_id and bool(evidence_tools))
            report = {"category": category, "job_id": job_id, "snapshot_id": job.snapshot_id,
                      "attempt_id": attempt_id, "lease_token": item["token"],
                      "status": "pass" if passed else "fail", "job_status": job.status,
                      "error_code": job.error_code, "provider_mode": job.config.get("provider_mode"),
                      "provider_response_recorded": real_response, "network_call_status": "response_recorded" if real_response else "unknown",
                      "result_attempt_id": result.attempt_id if result else None,
                      "budget_cumulative": job.budget, "tools": tools, "usage": usage}
            if runner_error:
                report["runner_error_type"] = runner_error
            reports.append(report)
    status = "fail" if any(row["status"] == "fail" for row in reports) else "blocked" if not reports or any(row["status"] == "blocked" for row in reports) else "pass"
    result = {"status": status, "verification_mode": "real_model", "run_id": run_id, "reports": reports,
              "scope": "newly claimed real-provider attempts on matched frozen alerts; no live-sensor claim"}
    if not entered_runner:
        result["no_real_calls_performed"] = True
    return result


def isolated_acceptance(out):
    """Real model, synthetic frozen evidence, disposable project-local database."""
    if any(not os.getenv(key) for key in ["MODEL_BASE_URL", "MODEL_ID", "MODEL_API_KEY"]):
        return acceptance()
    if "backend.app.db" in sys.modules:
        raise RuntimeError("isolated_model_requires_fresh_process")
    from scripts.isolation import isolated_database
    # The application database module must not be loaded before isolation.
    with isolated_database("hostsec_model_"):
        from scripts.replay import run_replays
        replays = run_replays(REPLAY_DATASETS)
        result = acceptance()
        from backend.app.db import Session
        from backend.app.domain.models import AnalysisJob, AnalysisResult, Snapshot
        from sqlalchemy import select
        frozen = []
        with Session() as session:
            for report in result["reports"]:
                if not report.get("job_id"):
                    continue
                job = session.get(AnalysisJob, report["job_id"])
                snapshot = session.get(Snapshot, job.snapshot_id)
                published = session.scalar(select(AnalysisResult).where(AnalysisResult.job_id == job.id))
                frozen.append({"job_id":job.id,"config":job.config,"snapshot_id":snapshot.id,
                               "snapshot_digest":snapshot.digest,"snapshot":snapshot.content,
                               "result":published.payload if published else None})
        (out/"model-frozen-evidence.json").write_text(json.dumps({"replays":replays,"analyses":frozen},ensure_ascii=False,indent=2),encoding="utf-8")
    result.update(database_scope="disposable", database_cleanup="completed", evidence_origin="synthetic_replay",
                  dataset_ids=list(REPLAY_DATASETS), frozen_evidence="model-frozen-evidence.json",
                  scope="Real provider on four development replay cases; not live sensor or held-out research validation")
    return result


class LiveFlowError(ValueError):
    """A bounded evidence code; never include response bodies or credentials."""


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _require(condition, code):
    if not condition:
        raise LiveFlowError(code)


def _identifier(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", value) is not None


def validate_live_handoff(document):
    """Accept four explicit new candidates, never discover an old category match."""
    _require(isinstance(document, dict), "live_handoff_invalid")
    _require(document.get("collection_stopped") is True, "live_collection_must_be_stopped")
    _require(document.get("source_origin") == "live" and document.get("data_space_id") == "live"
             and document.get("space", "live") == "live", "live_handoff_scope_invalid")
    _require(all(_identifier(document.get(k)) for k in ["host_id", "boot_id"]), "live_handoff_identity_invalid")
    event_ids = document.get("event_ids")
    _require(isinstance(event_ids, list) and 0 < len(event_ids) <= 100000
             and all(_identifier(v) for v in event_ids) and len(set(event_ids)) == len(event_ids),
             "live_handoff_events_invalid")
    versions = document.get("rule_versions")
    _require(isinstance(versions, list) and versions and all(_identifier(v) for v in versions),
             "live_handoff_rule_versions_invalid")
    alerts = document.get("alerts")
    _require(isinstance(alerts, list) and len(alerts) == 4
             and all(isinstance(row, dict) and _identifier(row.get("id")) for row in alerts),
             "exactly_four_live_alerts_required")
    _require(len({row["id"] for row in alerts}) == 4
             and {row.get("category") for row in alerts} == set(CATEGORIES), "four_live_categories_required")
    for row in alerts:
        _require(all(row.get(key, document[key]) == document[key] for key in ["host_id", "boot_id"])
                 and row.get("space", "live") == "live", "live_alert_handoff_scope_invalid")
    return document


def validate_live_api_url(value):
    """Keep the local admin bearer on loopback; HTTPS uses normal CA checks."""
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        local = hostname == "localhost" or bool(hostname and ipaddress.ip_address(hostname).is_loopback)
        port = parsed.port
    except (TypeError, ValueError):
        raise LiveFlowError("live_api_url_invalid") from None
    _require(local and not parsed.username and not parsed.password and not parsed.query and not parsed.fragment
             and parsed.path in ["", "/"] and (parsed.scheme == "https" or parsed.scheme == "http" and port == 8000),
             "live_api_requires_loopback_http_8000_or_trusted_https")
    return value.rstrip("/")


class LiveEvidenceRepository:
    """Read-only, repeatable PostgreSQL views; API/analyzer own all mutations."""
    def __init__(self, session_factory=None):
        if session_factory is None:
            from backend.app.db import Session
            session_factory = Session
        self.session_factory = session_factory

    @staticmethod
    def _event(row):
        return {"row_id": row.id, "event_id": row.event_id, "space": row.space,
                "host_id": row.host_id, "boot_id": row.boot_id, "digest": row.digest, "payload": row.payload}

    @staticmethod
    def _alert(session, alert_id):
        from sqlalchemy import select
        from backend.app.domain.models import Alert, AnalysisJob, EventRow
        row = session.get(Alert, alert_id)
        if row is None:
            raise LiveFlowError("live_alert_not_found")
        seeds = row.payload.get("seed_event_ids", [])
        return {"id": row.id, "category": row.category, "space": row.space, "host_id": row.host_id,
                "boot_id": row.boot_id, "evidence_version": row.evidence_version, "payload": row.payload,
                "job_ids": list(session.scalars(select(AnalysisJob.id).where(AnalysisJob.alert_id == row.id))),
                "seed_rows": [LiveEvidenceRepository._event(event) for event in session.scalars(select(EventRow).where(
                    EventRow.space == row.space, EventRow.host_id == row.host_id, EventRow.boot_id == row.boot_id,
                    EventRow.event_id.in_(seeds)))]}

    def alert(self, alert_id):
        from sqlalchemy import text
        with self.session_factory() as session:
            session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
            return self._alert(session, alert_id)

    def bundle(self, job_id):
        from sqlalchemy import select, text
        from backend.app.domain.models import AnalysisJob, AnalysisAttempt, AnalysisResult, Snapshot, SnapshotMember, EventRow, ToolAudit
        with self.session_factory() as session:
            session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
            job = session.get(AnalysisJob, job_id)
            _require(job is not None, "analysis_job_not_found")
            snapshot = session.get(Snapshot, job.snapshot_id)
            attempts = []
            for attempt in session.scalars(select(AnalysisAttempt).where(AnalysisAttempt.job_id == job.id)):
                attempts.append({"id": attempt.id, "job_id": attempt.job_id, "lease_token": attempt.lease_token,
                                 "served": attempt.served, "usage": attempt.usage,
                                 "tools": [audit.payload for audit in session.scalars(select(ToolAudit).where(ToolAudit.attempt_id == attempt.id))]})
            published = session.scalar(select(AnalysisResult).where(AnalysisResult.job_id == job.id))
            members = list(session.execute(select(SnapshotMember, EventRow).outerjoin(
                EventRow, SnapshotMember.event_row_id == EventRow.id).where(SnapshotMember.snapshot_id == job.snapshot_id)))
            return {"job": {"id": job.id, "alert_id": job.alert_id, "snapshot_id": job.snapshot_id,
                            "status": job.status, "error_code": job.error_code, "config": job.config,
                            "config_hash": job.config_hash, "lease_token": job.lease_token,
                            "first_claim_at": int(job.first_claim_at), "budget": job.budget},
                    "alert": self._alert(session, job.alert_id),
                    "snapshot": None if snapshot is None else {"id": snapshot.id, "alert_id": snapshot.alert_id,
                        "evidence_version": snapshot.evidence_version, "status": snapshot.status,
                        "digest": snapshot.digest, "policy_hash": snapshot.policy_hash, "content": snapshot.content},
                    "members": [{"event_id": member.event_id, "event_row_id": member.event_row_id,
                                 "row": self._event(event) if event is not None else None} for member, event in members],
                    "attempts": attempts,
                    "published": None if published is None else {"id": published.id, "job_id": published.job_id,
                        "attempt_id": published.attempt_id, "payload": published.payload}}


def _validate_event_rows(rows, document):
    _require(rows and len({row["event_id"] for row in rows}) == len(rows), "live_event_members_invalid")
    for row in rows:
        event = row["payload"]
        _require(row["space"] == "live" and row["host_id"] == document["host_id"]
                 and row["boot_id"] == document["boot_id"] and row["event_id"] == event.get("event_id")
                 and event.get("host_id") == row["host_id"] and event.get("boot_id") == row["boot_id"]
                 and event.get("data_space_id") == "live" and event.get("data_origin") == "live"
                 and event.get("source_origin") == "live", "non_live_or_cross_scope_event")
        _require(row["digest"] == _digest(event), "live_event_digest_mismatch")


def validate_live_alert(alert, expected, document, *, fresh=False):
    _require(alert["id"] == expected["id"] and alert["category"] == expected["category"]
             and alert["space"] == "live" and alert["host_id"] == document["host_id"]
             and alert["boot_id"] == document["boot_id"], "live_alert_scope_mismatch")
    payload = alert["payload"]
    _require(payload.get("match_status", "matched") == "matched"
             and payload.get("rule_version") in document["rule_versions"], "live_alert_rule_or_match_mismatch")
    seeds = payload.get("seed_event_ids", [])
    _require(seeds and set(seeds) <= set(document["event_ids"]), "alert_seeds_outside_this_run")
    _validate_event_rows(alert["seed_rows"], document)
    _require({row["event_id"] for row in alert["seed_rows"]} == set(seeds), "live_seed_rows_missing")
    if fresh:
        _require(not alert["job_ids"], "blocked_requires_new_live_alert_without_previous_analysis")


def validate_live_bundle(bundle, expected, document, *, submitted_ns):
    """Recheck durable provenance and references after the independent worker finishes."""
    from jsonschema import Draft202012Validator
    job, snapshot, published = bundle["job"], bundle["snapshot"], bundle["published"]
    validate_live_alert(bundle["alert"], expected, document)
    _require(job["alert_id"] == expected["id"] and job["config"].get("provider_mode") == "real"
             and _digest(job["config"]) == job["config_hash"], "real_frozen_config_required")
    _require(job["first_claim_at"] >= submitted_ns, "fresh_independent_attempt_required")
    _require(snapshot and snapshot["id"] == job["snapshot_id"] and snapshot["alert_id"] == expected["id"]
             and snapshot["status"] == "ready" and _digest(snapshot["content"]) == snapshot["digest"],
             "frozen_snapshot_invalid")
    content = snapshot["content"]
    _require(content["scope"] == {"space": "live", "host": document["host_id"], "boot": document["boot_id"]},
             "frozen_snapshot_scope_invalid")
    _require(snapshot["evidence_version"] == bundle["alert"]["evidence_version"]
             and content["alert"].get("alert_id") == expected["id"]
             and content["alert"].get("category") == expected["category"]
             and content["alert"].get("rule_version") in document["rule_versions"]
             and content["alert"].get("evidence_version") == snapshot["evidence_version"]
             and content["alert"].get("seed_event_ids") == bundle["alert"]["payload"]["seed_event_ids"],
             "frozen_alert_changed_or_invalid")
    events = {event["event_id"]: event for event in content["events"]}
    _require(len(events) == len(content["events"]) and events, "snapshot_events_invalid")
    members = bundle["members"]
    _require(len(members) == len(events) and {member["event_id"] for member in members} == set(events)
             and all(member["row"] is not None for member in members), "snapshot_members_missing")
    _validate_event_rows([member["row"] for member in members], document)
    _require(all(member["event_row_id"] == member["row"]["row_id"]
                 and member["event_id"] == member["row"]["event_id"]
                 and member["row"]["payload"] == events[member["event_id"]] for member in members),
             "snapshot_member_content_mismatch")
    facts = {fact["fact_id"]: fact for fact in content["facts"]}
    edges = {edge["edge_id"]: edge for edge in content["edges"]}
    _require(len(facts) == len(content["facts"]) and len(edges) == len(content["edges"])
             and all(item.get("event_ids") and set(item["event_ids"]) <= set(events) for item in [*facts.values(), *edges.values()]),
             "snapshot_references_not_closed")
    attempt_id = f"{job['id']}:{job['lease_token']}"
    attempts = [attempt for attempt in bundle["attempts"] if attempt["id"] == attempt_id]
    _require(len(attempts) == 1, "current_attempt_missing")
    attempt = attempts[0]
    _require(attempt["job_id"] == job["id"] and attempt["lease_token"] == job["lease_token"], "attempt_lease_mismatch")
    usage = attempt["usage"]
    real_response = usage.get("provider_mode") == "real" and isinstance(usage.get("last_usage"), dict)
    _require(real_response and usage.get("model") == job["config"].get("model")
             and all(type(usage["last_usage"].get(key)) is int and usage["last_usage"][key] >= 0
                     for key in ["prompt_tokens", "completion_tokens"])
             and usage.get("tool_context_version", 0) == job["config"].get("tool_context_version", 0),
             "real_provider_response_required")
    served = attempt["served"]
    for key, available in [("events", events), ("facts", facts), ("edges", edges)]:
        _require(set(served.get(key, [])) <= set(available), "served_ids_outside_snapshot")
    schemas = json.loads((ROOT / "contracts/tools.v1.schema.json").read_text(encoding="utf-8"))
    real_tools = []
    audited = {key: set() for key in ["events", "facts", "edges"]}
    for audit in attempt["tools"]:
        _require(audit.get("provider_mode") == "real"
                 and type(audit.get("response_bytes")) is int and audit["response_bytes"] > 0
                 and audit.get("tool_context_version", 0) == job["config"].get("tool_context_version", 0),
                 "tool_audit_provider_or_version_invalid")
        fields = ["returned_event_ids", "returned_fact_ids", "returned_edge_ids"]
        _require((audit.get("status") == "denied" and not any(audit.get(field) for field in fields))
                 or (audit.get("status") in ["ok", "partial"] and audit.get("tool") in schemas),
                 "tool_audit_status_invalid")
        for key, field in [("events", "returned_event_ids"), ("facts", "returned_fact_ids"), ("edges", "returned_edge_ids")]:
            ids = set(audit.get(field, []))
            _require(ids <= set(served[key]), "audit_ids_not_served")
            audited[key].update(ids)
        if audit.get("status") in ["ok", "partial"] and any(audit.get(field) for field in ["returned_event_ids", "returned_fact_ids", "returned_edge_ids"]):
            real_tools.append(audit)
    _require(real_tools and all(audited[key] == set(served[key]) for key in audited), "real_evidence_tools_required")
    _require(published and published["job_id"] == job["id"] and published["attempt_id"] == attempt_id,
             "published_current_attempt_result_required")
    result = published["payload"]
    _require(result.get("job_id") == job["id"] and result.get("snapshot_id") == snapshot["id"]
             and result.get("case_id") == expected["id"] and result.get("provider_mode") == "real"
             and result.get("summary_source") == "model_generated"
             and result.get("model") == job["config"].get("model")
             and result.get("prompt_version") == job["config"].get("prompt_version")
             and result.get("tool_version") == job["config"].get("tool_version")
             and result.get("backend_coverage") == content["coverage"]
             and result.get("backend_missing_conditions") == content["alert"].get("missing_conditions", [])
             and result.get("analysis_status") == job["status"], "published_result_identity_invalid")
    schema = json.loads((ROOT / "contracts/analysis.v1.schema.json").read_text(encoding="utf-8"))
    raw = {key: result[key] for key in schema["properties"] if key in result}
    raw["facts"] = [{"fact_id": fact["fact_id"]} for fact in result.get("facts", [])]
    raw["analysis_status"] = result.get("model_analysis_status")
    _require(Draft202012Validator(schema).is_valid(raw), "published_analysis_schema_invalid")
    chosen = [fact["fact_id"] for fact in raw["facts"]]
    citations = set(chosen) | set(raw["timeline_fact_ids"]) | {
        fid for group in [raw["hypotheses"], raw["technique_mappings"]] for item in group for fid in item["supporting_fact_ids"]}
    _require(chosen and len(chosen) == len(set(chosen)) and citations <= set(served["facts"])
             and set(raw["timeline_fact_ids"]) <= set(chosen)
             and len(raw["timeline_fact_ids"]) == len(set(raw["timeline_fact_ids"]))
             and len(raw["observed_edge_ids"]) == len(set(raw["observed_edge_ids"]))
             and set(raw["observed_edge_ids"]) <= set(served["edges"]), "published_references_invalid")
    _require(result["facts"] == [facts[fid] for fid in chosen]
             and result.get("observed_edges") == [edges[eid] for eid in raw["observed_edge_ids"]],
             "published_templates_changed")
    _require(all(set(facts[fid]["event_ids"]) <= set(served["events"]) for fid in citations)
             and all(set(edges[eid]["event_ids"]) <= set(served["events"]) for eid in raw["observed_edge_ids"]),
             "published_source_events_unserved")
    positions = [(min((int(events[eid]["event_time_mono_ns"]), int(events[eid]["sequence"]), eid)
                     for eid in facts[fid]["event_ids"]), fid) for fid in raw["timeline_fact_ids"]]
    _require(positions == sorted(positions), "published_timeline_order_invalid")
    context_limited = any(audit.get("context_limited") for audit in attempt["tools"])
    seeds_served = set(content["alert"]["seed_event_ids"]) <= set(served["events"])
    complete = (job["status"] == "succeeded" and raw["analysis_status"] == "succeeded" and not context_limited
                and seeds_served and not content["coverage"].get("gaps") and not content["coverage"].get("truncated")
                and not content["alert"].get("missing_conditions") and not raw["evidence_gaps"] and not raw["hypotheses"])
    _require(job["error_code"] is None, "published_job_has_error_code")
    return {"technical_completed": True, "references_valid": True, "provider_response_recorded": True,
            "network_call_status": "response_recorded", "analysis_evidence_status": job["status"],
            "strict_complete": complete, "evidence_complete": complete,
            "attempt_id": attempt_id, "lease_token": job["lease_token"], "snapshot_digest": snapshot["digest"],
            "snapshot_event_count": len(events), "tool_context_limited": context_limited,
            "seed_events_served": seeds_served, "model_evidence_gap_codes": [gap["code"] for gap in raw["evidence_gaps"]],
            "hypothesis_count": len(raw["hypotheses"]),
            "snapshot_coverage_gaps": content["coverage"].get("gaps", []),
            "backend_missing_conditions": result.get("backend_missing_conditions", []),
            "model_analysis_status": result.get("model_analysis_status"),
            "status": "partial" if context_limited or not seeds_served else "pass"}


def _api_json(client, method, path, **kwargs):
    response = client.request(method, path, **kwargs)
    if response.status_code not in [200, 202]:
        raise LiveFlowError(f"live_api_http_{response.status_code}")
    value = response.json()
    _require(isinstance(value, dict), "live_api_response_invalid")
    return value


def _save_live_bundle(out, filename, bundle):
    evidence = json.loads(json.dumps(bundle))
    evidence["config_sha256_verified"] = _digest(bundle["job"]["config"]) == bundle["job"]["config_hash"]
    evidence["provider_endpoint_omitted"] = True
    evidence["job"]["config"].pop("provider_url", None)
    (out / filename).write_text(json.dumps(evidence, ensure_ascii=False, indent=2), encoding="utf-8")


def live_alert_acceptance(document, out, *, client=None, repository=None, timeout_seconds=300, retry_live_flow=False,
                          clock=time.monotonic, sleep=time.sleep, wall_clock=time.time_ns):
    """API creates/freeze jobs; the independently running analyzer executes them."""
    out = Path(out)
    result = {"status": "blocked", "verification_mode": "real_model", "evidence_origin": "live",
              "scope": "technical flow on four explicit live candidates; valid partial publication retains evidence gaps; not complete P0 acceptance",
              "technical_completed": False, "strict_complete": False, "evidence_complete": False,
              "analysis_evidence_status": "unpublished", "reports": []}
    own_client = None
    submitted = False
    try:
        validate_live_handoff(document)
        _require(type(timeout_seconds) in [int, float] and 0 < timeout_seconds <= 540, "live_poll_timeout_invalid")
        if client is None:
            token = os.getenv("LIVE_ADMIN_TOKEN")
            _require(bool(token), "LIVE_ADMIN_TOKEN_required")
            import httpx
            import ssl
            base_url = validate_live_api_url(os.getenv("LIVE_API_URL", "http://127.0.0.1:8000"))
            own_client = client = httpx.Client(base_url=base_url, headers={"Authorization": "Bearer " + token},
                timeout=15, trust_env=False, follow_redirects=False, verify=ssl.create_default_context())
        repository = repository or LiveEvidenceRepository()
        # Validate all four before incurring any provider work. Existing natural
        # jobs are not new evidence even when a new idempotency key is supplied.
        prior_by_alert = {}
        for expected in document["alerts"]:
            alert = repository.alert(expected["id"])
            validate_live_alert(alert, expected, document, fresh=not retry_live_flow)
            prior = []
            if retry_live_flow:
                _require(_identifier(document.get("run_name"))
                         and document.get("run_id", document["run_name"]) == document["run_name"], "retry_live_run_identity_invalid")
                _require(bool(alert["job_ids"]), "retry_requires_prior_live_jobs")
                for old_id in alert["job_ids"]:
                    old = repository.bundle(old_id)
                    old_job, old_snapshot = old["job"], old["snapshot"]
                    _require(old_job["id"] == old_id and old_job["alert_id"] == expected["id"]
                             and old_snapshot and old_snapshot["alert_id"] == expected["id"]
                             and old_snapshot["content"]["scope"] == {"space": "live", "host": document["host_id"], "boot": document["boot_id"]}
                             and old_snapshot["content"]["alert"].get("seed_event_ids") == alert["payload"]["seed_event_ids"]
                             and old_snapshot["content"]["alert"].get("rule_version") == alert["payload"]["rule_version"],
                             "retry_prior_job_belongs_to_different_live_run")
                    _require(_digest(old_job["config"]) == old_job["config_hash"], "retry_prior_config_invalid")
                    prior.append({"id": old_id, "config_hash": old_job["config_hash"], "snapshot_id": old_job["snapshot_id"],
                                  "status": old_job["status"], "lease_token": old_job["lease_token"]})
            prior_by_alert[expected["id"]] = prior
            view = _api_json(client, "GET", "/api/v1/alerts/" + quote(expected["id"], safe=""))
            _require(view.get("id") == expected["id"] and {row["id"] for row in view.get("analyses", [])} == set(alert["job_ids"]),
                     "live_api_and_prior_job_inventory_mismatch")
        result["retry_live_flow"] = retry_live_flow
        result["live_run_name"] = document.get("run_name")
        (out / "live-model-prior-jobs.json").write_text(json.dumps({"retry_live_flow": retry_live_flow,
            "run_name": document.get("run_name"), "alerts": prior_by_alert}, ensure_ascii=False, indent=2), encoding="utf-8")
        run_id = uuid.uuid4().hex
        result["run_id"] = run_id
        pending = {}
        result["reports"] = [{"category": expected["category"], "alert_id": expected["id"],
                              "prior_job_ids": [row["id"] for row in prior_by_alert[expected["id"]]],
                              "prior_config_hashes": [row["config_hash"] for row in prior_by_alert[expected["id"]]],
                              "status": "blocked", "technical_completed": False, "code": "job_not_submitted"}
                             for expected in document["alerts"]]
        for expected, report in zip(document["alerts"], result["reports"]):
            started_ns = wall_clock()
            submitted = True  # A lost HTTP response does not prove no remote call.
            report.update(status="fail", code="api_submission_outcome_unknown")
            created = _api_json(client, "POST", "/api/v1/alerts/" + quote(expected["id"], safe="") + "/analyses",
                                headers={"Idempotency-Key": "live-fullflow:" + run_id + ":" + expected["category"]})
            _require(_identifier(created.get("id")) and created.get("existing") is False, "fresh_api_job_required")
            report.update(job_id=created["id"], snapshot_id=created.get("snapshot_id"), status="blocked")
            _require(created["id"] not in report["prior_job_ids"], "retry_cannot_reuse_prior_job")
            if retry_live_flow:
                new_job = repository.bundle(created["id"])["job"]
                _require(new_job["id"] == created["id"] and new_job["alert_id"] == expected["id"]
                         and _digest(new_job["config"]) == new_job["config_hash"]
                         and new_job["config_hash"] not in report["prior_config_hashes"], "retry_requires_new_configuration")
                report["config_hash"] = new_job["config_hash"]
            report.pop("code", None)
            pending[created["id"]] = (expected, report, started_ns)
        deadline = clock() + timeout_seconds
        while pending and clock() < deadline:
            for job_id, (expected, report, started_ns) in list(pending.items()):
                view = _api_json(client, "GET", "/api/v1/analyses/" + quote(job_id, safe=""))
                _require(view.get("id") == job_id and view.get("alert_id") == expected["id"], "live_api_job_identity_invalid")
                report["job_status"] = view.get("status")
                if view.get("status") not in ["succeeded", "partial", "failed", "cancelled"]:
                    continue
                bundle = repository.bundle(job_id)
                filename = "live-model-" + expected["category"] + ".json"
                # Provider URLs are configuration, but are unnecessary in public
                # evidence. Credentials are never part of the analyzer config.
                _save_live_bundle(out, filename, bundle)
                report.update(evidence=filename, error_code=bundle["job"]["error_code"])
                try:
                    _require(bundle["job"]["id"] not in report["prior_job_ids"]
                             and bundle["job"]["config_hash"] not in report["prior_config_hashes"], "retry_cannot_reuse_prior_job_or_config")
                    _require(view.get("status") == bundle["job"]["status"] and view.get("snapshot_id") == bundle["job"]["snapshot_id"],
                             "api_and_durable_job_mismatch")
                    _require(view.get("status") in ["succeeded", "partial"], "independent_analyzer_did_not_publish")
                    report.update(validate_live_bundle(bundle, expected, document, submitted_ns=started_ns))
                    _require(view.get("result") == bundle["published"]["payload"] and view.get("evidence_current") is True,
                             "api_published_result_mismatch_or_stale")
                except (LiveFlowError, KeyError, TypeError, ValueError) as error:
                    report.update(status="fail", technical_completed=False,
                                  code=str(error) if isinstance(error, LiveFlowError) else "malformed_durable_evidence")
                del pending[job_id]
            if pending:
                sleep(.5)
        for expected, report, _ in pending.values():
            report.update(status="blocked", code="independent_analyzer_poll_timeout")
            # Pending is never a pass. Preserve the actual frozen snapshot and
            # any partial usage/audit state for diagnosing a stopped worker.
            try:
                filename = "live-model-" + expected["category"] + ".json"
                _save_live_bundle(out, filename, repository.bundle(report["job_id"]))
                report["evidence"] = filename
            except Exception as error:
                report["evidence_read_error_type"] = type(error).__name__
        statuses = [report["status"] for report in result["reports"]]
        result["status"] = "fail" if "fail" in statuses else "blocked" if "blocked" in statuses else "partial" if "partial" in statuses else "pass"
        result["technical_completed"] = len(result["reports"]) == 4 and all(report["technical_completed"] for report in result["reports"])
        result["strict_complete"] = len(result["reports"]) == 4 and all(report.get("strict_complete", False) for report in result["reports"])
        result["evidence_complete"] = result["strict_complete"]
        result["analysis_evidence_status"] = ("succeeded" if result["strict_complete"] else "partial"
            if any(report.get("analysis_evidence_status") == "partial" for report in result["reports"]) else "unpublished")
    except Exception as error:
        result.update(status="blocked" if not submitted else "fail",
                      code=str(error) if isinstance(error, LiveFlowError) else "live_flow_" + type(error).__name__)
    finally:
        if own_client is not None:
            own_client.close()
    if not submitted:
        result["no_real_calls_performed"] = True
    return result


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--isolated-replay",action="store_true",help="Use synthetic replay evidence in a disposable local database; makes billable real-model calls")
    mode.add_argument("--live-alert-file", type=Path, help="Analyze four explicit new live alerts using the API and independent analyzer")
    parser.add_argument("--retry-live-flow", action="store_true", help="Requalify the same four live candidates only with a new frozen configuration and new jobs")
    args = parser.parse_args()
    if args.retry_live_flow and not args.live_alert_file:
        parser.error("--retry-live-flow requires --live-alert-file")
    out = Path(os.getenv("EVIDENCE_DIR", ROOT / ".local"))
    out.mkdir(parents=True, exist_ok=True)
    if args.live_alert_file:
        try:
            if args.live_alert_file.stat().st_size > 8 * 1024 * 1024:
                raise LiveFlowError("live_handoff_too_large")
            document = json.loads(args.live_alert_file.read_text(encoding="utf-8"))
            result = live_alert_acceptance(document, out, retry_live_flow=args.retry_live_flow)
        except (OSError, ValueError) as error:
            result = {"status": "blocked", "verification_mode": "real_model", "evidence_origin": "live",
                      "code": str(error) if isinstance(error, LiveFlowError) else "live_handoff_unreadable",
                      "no_real_calls_performed": True, "technical_completed": False, "reports": []}
    else:
        result = isolated_acceptance(out) if args.isolated_replay else acceptance()
    (out / "real-model-results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({key:value for key,value in result.items() if key!="reports"} | {"reports":[{key:value for key,value in report.items() if key not in ["tools","usage"]} for report in result["reports"]]}, ensure_ascii=False))
    return 0 if result["status"] == "pass" else 3 if result["status"] == "blocked" else 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
