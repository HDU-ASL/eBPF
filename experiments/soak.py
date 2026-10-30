"""Timed fixture endurance checks against one disposable PostgreSQL database.

Each sample uses a fresh interpreter, so committed ingestion/queue/snapshot state
must survive process restarts. This is a low-rate correctness experiment, not a
Linux sensor test, real-model test, or production throughput benchmark.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def save(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporary.replace(path)


def validate_sample_database(state, database_url, token):
    """A manually invoked child must never fall back to the application DB."""
    from sqlalchemy.engine import make_url
    if not database_url or not token or len(token) < 16:
        raise ValueError("soak_parent_environment_required")
    routing = [key for key in ["PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR"] if os.getenv(key)]
    if routing:raise ValueError("soak_routing_environment_not_allowed:" + ",".join(routing))
    url = make_url(database_url)
    if url.drivername != "postgresql+psycopg" or url.query or url.host not in ["127.0.0.1", "localhost", "postgres"] or not re.fullmatch(r"hostsec_soak_[a-f0-9]{32}", url.database or ""):
        raise ValueError("soak_disposable_database_required")
    if state.get("database_name") and state["database_name"] != url.database:
        raise ValueError("soak_database_binding_mismatch")


def sample(state, iteration, crash_after_enqueue=False):
    started_utc = datetime.now(timezone.utc).isoformat()
    validate_sample_database(state, os.getenv("DATABASE_URL"), os.getenv("SOAK_USER_TOKEN"))
    from fastapi import HTTPException
    from fastapi.testclient import TestClient
    from sqlalchemy import func, select
    from backend.app.api.main import app
    from backend.app.analysis.jobs import analyzer_config, check, claim, create_job, cancel
    from backend.app.analysis.tools import execute
    from backend.app.db import Session
    from backend.app.domain.contracts import canonical
    from backend.app.domain.models import Alert, AnalysisJob, DetectionTask, EventRow, Snapshot, User, UserSession
    from backend.app.ingest import ingest
    from backend.app.security import digest
    from backend.app.workers.detector import drain
    from scripts.run import source_digest
    from tests.factory import Stream, batch

    started = time.monotonic()
    before = source_digest()
    space = state["space"]
    slot = iteration % len(state["hosts"])
    stream = Stream(host=state["hosts"][slot], boot=state["boots"][slot])
    stream.seq = iteration * 100
    when = iteration * 10 + 1
    proc = f"sample-{iteration}"
    stream.exec(proc=proc, exe="/usr/bin/cat", task=True, when=when)
    stream.io(proc=proc, file=f"positive-{iteration}", when=when + 1)
    stream.io(proc=proc, file=f"eof-{iteration}", rv=0, when=when + 2)
    for event in stream.events:
        seconds = int(event["event_time_mono_ns"]) / 10**9
        event["event_time_wall"] = datetime.fromtimestamp(1767225600 + seconds, timezone.utc).isoformat().replace("+00:00", "Z")
    payload = batch(stream.events, space=space, batch_id=str(uuid.uuid5(uuid.NAMESPACE_URL, space + str(iteration))))
    with Session.begin() as db:
        if iteration == 0 and not db.get(User, state["actor_id"]):
            db.add(User(id=state["actor_id"], username="soak-analyst", password_hash="login-disabled-fixture", role="analyst"))
            db.flush()
            db.add(UserSession(id=digest(os.environ["SOAK_USER_TOKEN"]), user_id=state["actor_id"], expires_at=time.time_ns() + 24 * 3600 * 10**9))
        ack = ingest(db, payload, space, replay=True)
        assert ack["rejected"] == 0 and len(ack["persisted_event_ids"]) == 3
    if crash_after_enqueue:
        # Deliberate abrupt exit after COMMIT, before the detector runs. No DB
        # URL or bearer credential is ever written into evidence or arguments.
        os._exit(70)
    with Session.begin() as db:
        assert ingest(db, payload, space, replay=True) == ack
        duplicate = {**payload, "batch_id": str(uuid.uuid5(uuid.NAMESPACE_OID, payload["batch_id"]))}
        duplicate_ack = ingest(db, duplicate, space, replay=True)
        assert duplicate_ack["accepted"] == 0 and duplicate_ack["duplicates"] == 3
    drain()
    with Session() as db:
        alert = db.scalar(select(Alert).where(Alert.space == space, Alert.category == "sensitive_file", Alert.payload["subject_ids"][0].as_string() == proc))
        assert alert and alert.payload["access_state"] == "read_confirmed"
        assert alert.payload.get("match_status", "matched") == "matched"
        assert stream.events[-1]["event_id"] not in alert.payload["seed_event_ids"]
        alert_id = alert.id
    headers = {"Authorization": "Bearer " + os.environ["SOAK_USER_TOKEN"]}
    with TestClient(app, base_url="https://testserver") as client:
        response = client.get("/api/v1/events", params={"space": space, "event_id": stream.events[-1]["event_id"]}, headers=headers)
        assert response.status_code == 200 and len(response.json()["items"]) == 1
        assert response.json()["items"][0]["object"]["bytes_count"] == 0
        if iteration % 10 == 0:
            reviewed = client.post(f"/api/v1/alerts/{alert_id}/feedback", headers=headers, json={"status": "confirmed", "reason": "fixture endurance review", "version": 1})
            assert reviewed.status_code == 200 and reviewed.json()["review_version"] == 2
    injected = []
    if iteration % 10 == 0:
        config = analyzer_config()
        # Intentionally no provider request: this checks frozen tools and the
        # durable lease/cancel protocol separately from model availability.
        config.update(provider_mode="fixture", model="soak-no-provider", provider_url="")
        with Session.begin() as db:
            created = create_job(db, alert_id, state["actor_id"], f"soak-{iteration}", config)
        with Session.begin() as db:
            first = claim(db, job_id=created["id"])
            assert first is not None
            db.get(AnalysisJob, created["id"]).lease_until = time.time_ns() - 1
        with Session.begin() as db:
            second = claim(db, job_id=created["id"])
            assert second["token"] == first["token"] + 1
        try:
            with Session.begin() as db:
                check(db, created["id"], first["token"])
        except HTTPException as exc:
            assert exc.status_code == 409
        else:
            raise AssertionError("stale lease was accepted")
        with Session.begin() as db:
            denied = execute(db, created["id"], second["token"], "exec_command", {"cmd": "fixture-denied"})
            assert denied["status"] == "denied" and denied["error_code"] == "tool_not_allowed"
            served = execute(db, created["id"], second["token"], "get_alert", {})
            assert served["status"] in ["ok", "partial"]
            cancel(db, created["id"])
        with Session.begin() as db:
            claim(db, now=time.time_ns() + 16 * 10**9, job_id=created["id"])
            assert db.get(AnalysisJob, created["id"]).status == "cancelled"
        injected.extend(["lease_expiry_and_reclaim", "stale_fence_rejection", "readonly_tool_boundary", "persisted_cancel"])
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(EventRow).where(EventRow.space == space)) == 3 * (iteration + 1)
        assert db.scalar(select(func.count()).select_from(Alert).where(Alert.space == space)) == iteration + 1
        assert not db.scalar(select(DetectionTask.id).where(DetectionTask.partition["space"].as_string() == space, DetectionTask.status != "succeeded"))
        snapshots = list(db.scalars(select(Snapshot)))
        for snapshot in snapshots:
            assert hashlib.sha256(canonical(snapshot.content)).hexdigest() == snapshot.digest
        reviewed_rows = list(db.scalars(select(Alert).where(Alert.space == space, Alert.status == "confirmed")))
        assert len(reviewed_rows) == iteration // 10 + 1 and all(row.review_version == 2 for row in reviewed_rows)
        counts = {"events": 3 * (iteration + 1), "alerts": iteration + 1, "snapshots": len(snapshots), "reviews": len(reviewed_rows)}
    return {"iteration": iteration, "status": "pass", "started_at_utc": started_utc, "finished_at_utc": datetime.now(timezone.utc).isoformat(), "duration_seconds": time.monotonic() - started, "duration_scope": "checks after module imports; parent reports whole experiment elapsed time", "source_sha256": before, "source_sha256_after": source_digest(), "counts": counts, "fault_checks": injected}


def run(args):
    from scripts.isolation import isolated_database
    from scripts.run import redact
    out = Path(os.getenv("EVIDENCE_DIR", ROOT / ".local" / ("soak-" + uuid.uuid4().hex)))
    out.mkdir(parents=True, exist_ok=True)
    state = {"space": "replay-soak-" + uuid.uuid4().hex, "hosts": [str(uuid.uuid4()) for _ in range(6)], "boots": [str(uuid.uuid4()) for _ in range(6)], "actor_id": str(uuid.uuid4())}
    state_path = out / "soak-state.json"
    save(state_path, state)
    report = {"verification_mode": "fixture", "source_origin": "synthetic", "status": "running", "scope": "Low-rate restart/deduplication/queue/snapshot correctness; in-process HTTP client and real PostgreSQL. No Linux sensor, provider HTTP, throughput or RSS claim.", "requested_duration_seconds": args.duration, "sample_interval_seconds": args.interval, "partition_count": 6, "partition_limit_events": 10000, "samples": 0, "injected_crashes": 0, "errors": [], "source_versions": [], "live": "blocked", "real_model": "blocked"}
    save(out / "soak.json", report)
    start = time.monotonic()
    cleanup = "not_confirmed"
    try:
        with isolated_database("hostsec_soak_") as database_name:
            state["database_name"] = database_name
            save(state_path, state)
            environment = os.environ.copy()
            environment["SOAK_USER_TOKEN"] = secrets.token_urlsafe(32)
            environment["PYTHONUTF8"] = "1"
            environment["PYTHONPATH"] = str(ROOT)
            iteration = 0
            while True:
                if (out / "STOP").exists():
                    report["errors"].append({"code": "stopped_by_file"})
                    break
                if iteration and time.monotonic() - start >= args.duration:
                    break
                cmd = [sys.executable, str(Path(__file__).resolve()), "--state", str(state_path), "--iteration", str(iteration)]
                if iteration % 20 == 0:
                    crash = subprocess.run(cmd + ["--crash-after-enqueue"], cwd=ROOT, env=environment, capture_output=True, text=True, timeout=45)
                    if crash.returncode != 70:
                        (out / "soak-error.log").write_text(redact(crash.stdout + crash.stderr).replace(environment["SOAK_USER_TOKEN"], "[REDACTED]"), encoding="utf-8")
                        raise AssertionError("crash injection did not reach committed boundary")
                    report["injected_crashes"] += 1
                step = subprocess.run(cmd, cwd=ROOT, env=environment, capture_output=True, text=True, timeout=60)
                if step.returncode != 0:
                    report["errors"].append({"iteration": iteration, "exit_code": step.returncode, "code": "sample_failed"})
                    # Redact again even though children report only error types.
                    (out / "soak-error.log").write_text(redact(step.stdout + step.stderr).replace(environment["SOAK_USER_TOKEN"], "[REDACTED]"), encoding="utf-8")
                    break
                result = json.loads(step.stdout.strip().splitlines()[-1])
                with (out / "soak-samples.jsonl").open("a", encoding="utf-8") as log:
                    log.write(json.dumps(result, ensure_ascii=False) + "\n")
                report["samples"] += 1
                report["last_counts"] = result["counts"]
                for version in [result["source_sha256"], result["source_sha256_after"]]:
                    if version not in report["source_versions"]:
                        report["source_versions"].append(version)
                report["elapsed_seconds"] = time.monotonic() - start
                save(out / "soak.json", report)
                if iteration % 6 == 0:
                    print(json.dumps({"soak_samples": report["samples"], "elapsed_seconds": report["elapsed_seconds"], "counts": result["counts"]}), flush=True)
                iteration += 1
                # Bound each wait and honour cancellation without a global
                # helper/service. Sampling continues throughout the duration.
                next_sample = start + iteration * args.interval
                while time.monotonic() < min(next_sample, start + args.duration):
                    if (out / "STOP").exists():
                        break
                    time.sleep(min(1, max(0, min(next_sample, start + args.duration) - time.monotonic())))
        cleanup = "completed"
    except (Exception, KeyboardInterrupt) as exc:
        report["errors"].append({"code": "soak_exception", "error_type": type(exc).__name__})
    report["elapsed_seconds"] = time.monotonic() - start
    report["mixed_source_review_run"] = len(report["source_versions"]) > 1
    report["status"] = "pass" if not report["errors"] and report["elapsed_seconds"] >= args.duration else "fail"
    report["database_cleanup"] = cleanup
    save(out / "soak.json", report)
    print(json.dumps(report, ensure_ascii=False), flush=True)
    return 0 if report["status"] == "pass" else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--duration", type=float, default=6000)
    parser.add_argument("--interval", type=float, default=10)
    parser.add_argument("--state", type=Path)
    parser.add_argument("--iteration", type=int, default=0)
    parser.add_argument("--crash-after-enqueue", action="store_true")
    args = parser.parse_args()
    if args.state:
        try:
            result = sample(json.loads(args.state.read_text(encoding="utf-8")), args.iteration, args.crash_after_enqueue)
            print(json.dumps(result))
            return 0
        except Exception as exc:
            import traceback
            frames = [{"file": Path(frame.filename).name, "line": frame.lineno, "function": frame.name} for frame in traceback.extract_tb(exc.__traceback__)]
            print(json.dumps({"status": "fail", "error_type": type(exc).__name__, "frames": frames}))
            return 1
    if not 1 <= args.duration <= 21600 or not 1 <= args.interval <= 60 or args.duration / args.interval > 10000:
        parser.error("duration 1..21600s, interval 1..60s, at most 10000 samples")
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
