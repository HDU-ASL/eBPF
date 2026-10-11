"""Stable acceptance entry point with immutable per-run evidence and independent modes."""
import argparse
import csv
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
sys.stdout.reconfigure(encoding="utf-8")
sys.path.insert(0, str(ROOT))
os.chdir(ROOT)
def redact(value):
    value=re.sub(r"Bearer [A-Za-z0-9._~+/-]+","Bearer [REDACTED]",value)
    value=re.sub(r"(postgres(?:ql)?(?:\+psycopg)?://[^:/\s]+:)[^@\s]+(@)",r"\1[REDACTED]\2",value)
    for key,secret in os.environ.items():
        if any(part in key for part in ["PASSWORD","API_KEY","TOKEN","SECRET","CREDENTIALS"]) and len(secret)>7:value=value.replace(secret,"[REDACTED:"+key+"]")
    return value


def source_digest():
    paths = []
    for folder in ["agent", "backend", "contracts", "rules", "web", "tests", "scripts", "deploy", "experiments", ".github"]:
        if not (ROOT / folder).exists():
            continue
        for p in (ROOT / folder).rglob("*"):
            if p.is_file() and not any(x in p.parts for x in ["__pycache__", "node_modules", "bin", "results", "dist"]):
                paths.append(p)
    h = hashlib.sha256()
    for p in sorted(paths):
        h.update(p.relative_to(ROOT).as_posix().encode())
        h.update(p.read_bytes())
    return h.hexdigest()


def record(target, mode, commands, status, run, duration, start_digest):
    manifest = {"run_id": run.name, "executed_at": datetime.now(timezone.utc).isoformat(), "environment_id": "windows-local-01" if os.name == "nt" else "linux-lab", "source_sha256": start_digest, "source_sha256_after": source_digest(), "source_changed_during_run": start_digest!=source_digest(), "contract_version": 1, "agent_version": "0.1.0", "rule_version": "1.0.0", "algorithm_version": "1.0.0", "service_profile_version": "1.0.0", "model": os.getenv("MODEL_ID", "unconfigured"), "provider_mode": mode if mode == "real_model" else "no-real-model", "prompt_version": "1", "tool_version": "1", "dataset_version": "fixture-v1", "verification_mode": mode, "target": target}
    manifest["environment_snapshot"]="environment.json"
    manifest["environment_sha256"]=hashlib.sha256((run/"environment.json").read_bytes()).hexdigest()
    result = {"status": status, "duration_seconds": duration, "commands": commands, "evidence": [str((run / "stdout.log").relative_to(ROOT)), str((run / "stderr.log").relative_to(ROOT))]}
    (run / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (run / "results.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        from scripts.progress import update
        update(target, mode, status, run, manifest, result)
    except ImportError:
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target")
    parser.add_argument("--mode", choices=["fixture", "live", "real_model"], default=None)
    args, extra = parser.parse_known_args()
    mode = args.mode or ("real_model" if args.target == "live-model" else "live" if args.target.startswith("live-") or args.target == "doctor-live" else "fixture")
    run = ROOT / "artifacts" / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + args.target + "-" + uuid.uuid4().hex[:6])
    run.mkdir(parents=True)
    os.environ["EVIDENCE_DIR"] = str(run)
    os.environ["PYTHONUTF8"] = "1"
    os.environ["PYTHONPATH"] = str(ROOT)
    lock_paths=["backend/requirements.lock","agent/go.sum","web/pnpm-lock.yaml"]
    environment={"system":platform.platform(),"architecture":platform.machine(),"python":sys.version,"python_executable":sys.executable,"dependency_lock_sha256":{p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in lock_paths if (ROOT/p).is_file()},"variables_present":[k for k in ["MODEL_BASE_URL","MODEL_ID","MODEL_API_KEY","DATABASE_URL","TEST_DATABASE_URL","AGENT_CONFIG","LIVE_VIEW_TOKEN","LIVE_ADMIN_TOKEN"] if os.getenv(k)],"probe_reference":"docs/env.lock.json"}
    if (ROOT/"docs/env.lock.json").exists():environment["last_environment_probe"]=json.loads((ROOT/"docs/env.lock.json").read_text(encoding="utf-8"))
    (run/"environment.json").write_text(json.dumps(environment,ensure_ascii=False,indent=2),encoding="utf-8")
    started = time.monotonic()
    start_digest=source_digest()
    if args.target in ["doctor", "doctor-live"]:
        commands = [[sys.executable, "scripts/doctor.py"] + (["--live"] if mode == "live" else [])]
    elif mode == "live":
        commands = [[sys.executable, "scripts/live.py", args.target] + extra]
    else:
        from scripts.targets import resolve
        commands = resolve(args.target, extra)
    results, outs, errs = [], [], []
    status = "pass"
    for command in commands:
        print("EXEC", json.dumps(command, ensure_ascii=False), flush=True)
        p = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace")
        p.stdout=redact(p.stdout);p.stderr=redact(p.stderr)
        print(p.stdout, end="", flush=True)
        if p.stderr:
            print(p.stderr, end="", file=sys.stderr, flush=True)
        outs.append(p.stdout)
        errs.append(p.stderr)
        results.append({"command": command, "exit_code": p.returncode})
        if p.returncode:
            status = "blocked" if p.returncode == 3 else "fail"
            break
    (run / "stdout.log").write_text("\n".join(outs), encoding="utf-8")
    (run / "stderr.log").write_text("\n".join(errs), encoding="utf-8")
    record(args.target, mode, results, status, run, time.monotonic() - started,start_digest)
    print(json.dumps({"status": status, "evidence": str(run.relative_to(ROOT))}, ensure_ascii=False))
    return {"pass": 0, "blocked": 3, "fail": 1}[status]


if __name__ == "__main__":
    raise SystemExit(main())
