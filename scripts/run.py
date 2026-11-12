"""Stable acceptance entry point with immutable per-run evidence and independent modes."""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
import re
import platform
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.archive_safety import source_files
from scripts.targets import LIVE_TARGETS, resolve, verification_modes

def redact(value):
    value=re.sub(r"Bearer [A-Za-z0-9._~+/-]+","Bearer [REDACTED]",value)
    value=re.sub(r"(postgres(?:ql)?(?:\+psycopg)?://[^:/\s]+:)[^@\s]+(@)",r"\1[REDACTED]\2",value)
    value=re.sub(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/?#\s]+@",r"\1[REDACTED]@",value)
    for key,secret in os.environ.items():
        if any(part in key for part in ["PASSWORD","API_KEY","TOKEN","SECRET","CREDENTIALS","VAULT_KEY"]) and len(secret)>7:value=value.replace(secret,"[REDACTED:"+key+"]")
    return value


def source_digest(root=None):
    root = ROOT if root is None else Path(root)
    paths = source_files(root, ["agent", "backend", "contracts", "rules", "web", "tests", "scripts", "deploy", "experiments", ".github"], {"bin", "results", "dist"})
    h = hashlib.sha256()
    for p in sorted(paths):
        relative = p.relative_to(root)
        if relative.parent.as_posix() == "agent/internal/collector" and (p.name.endswith("_bpfel.go") or p.name.endswith("_bpfel.o")):
            continue  # Linux bpf2go outputs have their own build.json hashes.
        h.update(relative.as_posix().encode())
        h.update(p.read_bytes())
    return h.hexdigest()


def update_progress(target, mode, status, run, manifest, result):
    from scripts.progress import update
    update(target, mode, status, run, manifest, result)


def record(target, mode, commands, status, run, duration, start_digest, failure=None, requested_mode=None):
    try:
        after_digest = source_digest()
    except (OSError, ValueError):
        after_digest = None
    if after_digest is None:
        status = "fail"
        failure = failure or {"phase": "source_inventory", "code": "post_run_source_inventory_unavailable"}
    manifest = {"run_id": run.name, "executed_at": datetime.now(timezone.utc).isoformat(), "environment_id": "windows-local-01" if os.name == "nt" else "linux-lab", "source_sha256": start_digest, "source_sha256_after": after_digest, "source_changed_during_run": start_digest != after_digest, "contract_version": 1, "agent_version": "0.1.0", "rule_version": "1.0.0", "algorithm_version": "1.0.0", "service_profile_version": "1.0.0", "model": os.getenv("MODEL_ID", "unconfigured"), "provider_mode": mode if mode == "real_model" else "no-real-model", "prompt_version": "2", "tool_version": "1", "dataset_version": "fixture-v1", "verification_mode": mode, "requested_verification_mode": requested_mode, "target": redact(target), "subprocess_started": any(c.get("executed") is True for c in commands)}
    manifest["environment_snapshot"]="environment.json"
    manifest["environment_sha256"]=hashlib.sha256((run/"environment.json").read_bytes()).hexdigest()
    result = {"status": status, "duration_seconds": duration, "commands": commands, "evidence": [str((run / "stdout.log").relative_to(ROOT)), str((run / "stderr.log").relative_to(ROOT))]}
    if failure:
        result["failure"] = failure
    (run / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (run / "results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        update_progress(target, mode, status, run, manifest, result)
    except (ImportError, OSError, ValueError) as error:
        result["status"] = "fail"
        result["progress_error"] = {"phase": "progress_record", "code": "progress_not_saved", "error_type": type(error).__name__}
        (run / "results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result["status"]


def main(arguments=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("--mode", choices=["fixture", "live", "real_model"], default=None)
    args, extra = parser.parse_known_args(arguments)
    allowed = verification_modes(args.target)
    mode = args.mode if args.mode in allowed else allowed[0]
    safe_target = re.sub(r"[^A-Za-z0-9_-]", "_", args.target)[:80] or "invalid-target"
    run = ROOT / "artifacts" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + safe_target + "-" + uuid.uuid4().hex[:6])
    run.mkdir(parents=True)
    child_environment = os.environ.copy()
    child_environment.update(EVIDENCE_DIR=str(run), PYTHONUTF8="1", PYTHONPATH=str(ROOT), PYTHONOPTIMIZE="0")
    lock_paths=["backend/requirements.lock","agent/go.sum","web/pnpm-lock.yaml"]
    environment={"system":platform.platform(),"architecture":platform.machine(),"python":sys.version,"python_executable":sys.executable,"dependency_lock_sha256":{p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in lock_paths if (ROOT/p).is_file()},"variables_present":[k for k in ["MODEL_PROTOCOL","MODEL_BASE_URL","MODEL_ID","MODEL_API_KEY","DATABASE_URL","TEST_DATABASE_URL","AGENT_CONFIG","LIVE_VIEW_TOKEN","LIVE_ADMIN_TOKEN","SSH_VAULT_KEY","SSH_VAULT_KEY_FILE"] if os.getenv(k)],"probe_reference":"docs/env.lock.json"}
    if (ROOT/"docs/env.lock.json").exists():
        try:
            environment["last_environment_probe"] = json.loads((ROOT/"docs/env.lock.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            environment["probe_error_type"] = type(error).__name__
    (run/"environment.json").write_text(json.dumps(environment,ensure_ascii=False,indent=2),encoding="utf-8")
    started = time.monotonic()
    results, outs, errs = [], [], []
    status, failure, start_digest = "pass", None, None
    try:
        start_digest = source_digest()
        if args.target in ["doctor", "doctor-live"]:
            commands = [[sys.executable, "scripts/doctor.py"] + (["--live"] if mode == "live" else [])]
        elif args.target in LIVE_TARGETS:
            commands = [[sys.executable, "scripts/live.py", args.target] + extra]
        else:
            commands = resolve(args.target, extra)
        if args.mode is not None and args.mode not in allowed:
            failure = {"phase": "mode_validation", "code": "target_mode_not_allowed", "allowed_modes": list(allowed)}
        elif "probe_error_type" in environment:
            failure = {"phase": "environment_snapshot", "code": "environment_probe_invalid", "error_type": environment["probe_error_type"]}
        elif args.target == "demo" and mode == "live":
            commands = [[sys.executable, "scripts/live.py", "demo"] + extra]
    except SystemExit:
        failure = {"phase": "target_resolution", "code": "unknown_target"}
    except (OSError, ValueError) as error:
        failure = {"phase": "source_inventory", "code": "source_inventory_unavailable", "error_type": type(error).__name__}
    if failure:
        status = "fail"
        errs.append(json.dumps(failure))
    else:
        for command in commands:
            safe_command = [redact(str(part)) for part in command]
            print("EXEC", json.dumps(safe_command, ensure_ascii=False), flush=True)
            try:
                p = subprocess.run(command, cwd=ROOT, env=child_environment, capture_output=True, text=True, encoding="utf-8", errors="replace")
            except OSError as error:
                failure = {"phase": "subprocess_start", "code": "command_not_started", "error_type": type(error).__name__}
                results.append({"command": safe_command, "executed": False, "exit_code": None, "error_type": type(error).__name__})
                errs.append(json.dumps(failure));status = "fail"
                break
            p.stdout = redact(p.stdout);p.stderr = redact(p.stderr)
            print(p.stdout, end="", flush=True)
            if p.stderr:
                print(p.stderr, end="", file=sys.stderr, flush=True)
            outs.append(p.stdout);errs.append(p.stderr)
            results.append({"command": safe_command, "executed": True, "exit_code": p.returncode})
            if p.returncode:
                status = "blocked" if p.returncode == 3 else "fail"
                break
    (run / "stdout.log").write_text("\n".join(outs), encoding="utf-8")
    (run / "stderr.log").write_text("\n".join(errs), encoding="utf-8")
    status = record(args.target, mode, results, status, run, time.monotonic() - started, start_digest, failure, args.mode)
    print(json.dumps({"status": status, "evidence": str(run.relative_to(ROOT))}, ensure_ascii=False))
    return {"pass": 0, "blocked": 3, "fail": 1}[status]


if __name__ == "__main__":
    raise SystemExit(main())
