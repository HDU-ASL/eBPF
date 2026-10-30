"""Probe actual environment; a non-Linux host never silently becomes a sensor."""
import hashlib
import importlib.metadata
import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def invoke(args):
    try:
        p = subprocess.run(args, capture_output=True, timeout=20)
        def decode(b):
            return b.decode("utf-16-le" if b"\0" in b else "utf-8", errors="replace").strip()
        return {"command": args, "exit_code": p.returncode, "stdout": decode(p.stdout), "stderr": decode(p.stderr)}
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"command": args, "exit_code": None, "error": str(e)}


def report(live=False):
    deps = {}
    for name in ["fastapi", "pydantic", "SQLAlchemy", "alembic", "psycopg", "httpx", "pytest", "jsonschema", "uvicorn", "PyYAML"]:
        try:
            deps[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            deps[name] = None
    out = {"environment_id": "windows-local-01" if sys.platform == "win32" else "linux-" + platform.node(), "system": platform.platform(), "architecture": platform.machine(), "python": sys.version, "dependencies": deps, "mode": "development", "live_status": "blocked" if live else "not_run", "btf_sha256": None, "probes": []}
    for tool, candidate in [("go", ROOT / ".tools/go/bin/go.exe"), ("postgres", ROOT / ".tools/pgsql/bin/postgres.exe")]:
        path = str(candidate) if candidate.exists() else shutil.which(tool)
        out[tool] = invoke([path, "version" if tool == "go" else "--version"]) if path else {"error": "not installed"}
    if sys.platform == "win32":
        out["probes"].append(invoke(["wsl", "--list", "--verbose"]))
        if live:
            out["probes"].append(invoke(["wsl", "-d", "Ubuntu", "--", "uname", "-a"]))
        out["blocker"] = {"code": "BLOCKED_KERNEL" if live else "LIVE_NOT_REQUESTED", "detail": "Windows inventory cannot qualify Linux eBPF. WSL launch is attempted only by explicit doctor-live; no virtualization settings are changed."}
    else:
        out["probes"].append(invoke(["uname", "-a"]))
        out["probes"].append(invoke(["id"]))
        for path in ["/etc/os-release", "/proc/sys/kernel/unprivileged_bpf_disabled"]:
            if Path(path).exists():
                out[path] = Path(path).read_text()
        btf = Path("/sys/kernel/btf/vmlinux")
        if btf.exists():
            out["btf_sha256"] = hashlib.sha256(btf.read_bytes()).hexdigest()
        out["tracefs"] = any(Path(path).exists() for path in ["/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events"])
        if live:
            out["probes"].append(invoke(["bpftool", "feature", "probe", "kernel"]))
            # Specific program load/attach, not helper inventory, is the live gate.
            probe = ROOT / "host-agent" if (ROOT/"host-agent").exists() else ROOT / "agent/bin/host-agent"
            obj = ROOT / "sensor_bpfel.o" if (ROOT/"sensor_bpfel.o").exists() else ROOT / ".local/sensor_bpfel.o"
            out["probes"].append(invoke([str(probe), "doctor", "--load","--object",str(obj)]))
            if out["btf_sha256"] and out["tracefs"] and out["probes"][-1]["exit_code"] == 0:
                out["live_status"] = "pass"
                out["mode"] = "live"
            else:
                out["blocker"] = {"code": "BLOCKED_KERNEL", "detail": "Required BTF, tracefs, signatures or specific load/attach probe failed; inspect probes."}
        else:
            out["blocker"] = {"code": "LIVE_NOT_REQUESTED", "detail": "Read-only inventory complete; specific load/attach requires explicit doctor-live."}
    out["model"] = {"provider_configured": bool(os.getenv("MODEL_BASE_URL") and os.getenv("MODEL_ID") and os.getenv("MODEL_API_KEY")), "mode": "real_model" if os.getenv("MODEL_ID") else "unconfigured"}
    return out


if __name__ == "__main__":
    live = "--live" in sys.argv
    out = report(live)
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/env.lock.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.exit(3 if live and out["live_status"] != "pass" else 0)
