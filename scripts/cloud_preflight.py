"""Read-only VM prerequisites; never equate inventory with live qualification."""
import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def command(args):
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=20)
        return {"command": args, "exit_code": p.returncode,
                "version": p.stdout.strip()[:1024] if p.returncode == 0 else None,
                "stdout": p.stdout[:32768], "stderr": p.stderr[:32768],
                "diagnostics_truncated": len(p.stdout) > 32768 or len(p.stderr) > 32768}
    except (OSError, subprocess.TimeoutExpired) as error:
        return {"command": args, "exit_code": None, "error_type": type(error).__name__}


def inspect(role="all", root=ROOT, load_probes=False):
    checks = []
    def check(name, passed, detail):
        checks.append({"name": name, "status": "pass" if passed else "blocked", "detail": detail})
    system, machine = platform.system(), platform.machine().lower()
    check("linux", system == "Linux", "Linux VM required; no virtualization or system settings are changed")
    check("architecture", machine in ["x86_64", "amd64"], "This release contains Linux amd64 binaries; ARM64 is unqualified")
    evidence = {"system": system, "machine": machine, "kernel": platform.release()}
    if role in ["agent", "all"]:
        btf = Path("/sys/kernel/btf/vmlinux")
        check("btf", system == "Linux" and btf.is_file(), "Readable target BTF at /sys/kernel/btf/vmlinux")
        if system == "Linux" and btf.is_file():
            try:
                evidence["btf_sha256"] = hashlib.sha256(btf.read_bytes()).hexdigest()
            except OSError:
                check("btf_read", False, "BTF exists but cannot be read")
        check("tracefs", system == "Linux" and any(Path(p).is_dir() for p in ["/sys/kernel/tracing/events", "/sys/kernel/debug/tracing/events"]), "Existing tracefs events required; this command does not mount tracefs")
        check("agent_privileges", system == "Linux" and hasattr(os, "geteuid") and os.geteuid() == 0, "Current reference route uses root on the monitored VM; no automatic capability changes")
        binary = root / "host-agent" if (root / "host-agent").is_file() else root / "agent/bin/host-agent"
        obj = root / "sensor_bpfel.o" if (root / "sensor_bpfel.o").is_file() else root / ".local/sensor_bpfel.o"
        check("agent_binary", binary.is_file(), "Packaged or locally built host-agent required")
        check("bpf_object", obj.is_file(), "Packaged or locally built sensor_bpfel.o required")
        if load_probes:
            if all(c["status"] == "pass" for c in checks):
                probe = command([str(binary), "doctor", "--load", "--object", str(obj)])
                evidence["specific_load_attach"] = probe
                check("specific_load_attach", probe["exit_code"] == 0, "Actual load/attach probe; syscall behavior still needs live-process/file/tcp/ingest/detection")
            else:
                check("specific_load_attach", False, "Not attempted because a required prerequisite failed")
    if role in ["manager", "all"]:
        docker = shutil.which("docker")
        check("docker_cli", bool(docker), "Existing Docker Engine and Compose required; this command installs nothing")
        # Avoid accidentally operating on a remote context inherited from a workstation.
        local_endpoint = not os.getenv("DOCKER_HOST") or os.environ["DOCKER_HOST"].startswith("unix://")
        check("local_docker_endpoint", local_endpoint and os.getenv("DOCKER_CONTEXT", "default") == "default", "Use the VM's local Docker context; inherited remote contexts are rejected")
        if docker and local_endpoint and os.getenv("DOCKER_CONTEXT", "default") == "default":
            context = command([docker, "context", "show"])
            local_context = context.get("version") == "default"
            check("docker_context", local_context, "The active context must be default before querying the local daemon")
            if local_context:
                server = command([docker, "version", "--format", "{{.Server.Version}}"])
                compose = command([docker, "compose", "version", "--short"])
                evidence.update(docker=server, compose=compose)
                check("docker_daemon", server["exit_code"] == 0, "Local Docker daemon must be usable")
                check("compose", compose["exit_code"] == 0, "Docker Compose plugin must be installed")
        check("openssl", bool(shutil.which("openssl")), "openssl is required to generate the localhost experiment certificate")
    return {"status": "pass" if all(c["status"] == "pass" for c in checks) else "blocked",
            "role": role, "checks": checks, "environment": evidence,
            "qualification": "prerequisites_only", "live_behavior": "not_run", "real_model": "not_run",
            "candidate_baseline": "x86_64 Ubuntu 24.04 / Linux 6.8; every target must pass exact BTF, load/attach and behavior checks",
            "network_scope": "loopback or operator-provided private SSH tunnel; no public deployment"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=["agent", "manager", "all"], default="all")
    parser.add_argument("--load-probes", action="store_true", help="Explicitly load/attach then detach the exact BPF programs; requires agent privileges")
    args = parser.parse_args()
    result = inspect(args.role, load_probes=args.load_probes)
    out = Path(os.environ.get("EVIDENCE_DIR", ROOT / ".local/cloud-preflight"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "cloud-preflight.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["status"] == "pass" else 3


if __name__ == "__main__":
    raise SystemExit(main())
