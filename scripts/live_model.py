"""Qualify only a newly claimed real-provider attempt, never a cached result."""
import json
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
CATEGORIES = ("reverse_shell", "sensitive_file", "download_execute", "web_command")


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


def main():
    result = acceptance()
    out = Path(os.getenv("EVIDENCE_DIR", ROOT / ".local"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "real-model-results.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["status"] == "pass" else 3 if result["status"] == "blocked" else 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
