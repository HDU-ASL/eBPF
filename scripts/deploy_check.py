"""Executable configuration regression checks, with honest Docker runtime gates."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import httpx
from scripts import compose
from scripts.docker_scope import inspect_local_docker


def main():
    out = Path(os.getenv("EVIDENCE_DIR", ROOT / ".local"))
    out.mkdir(parents=True, exist_ok=True)
    checked = subprocess.run([sys.executable, "-m", "pytest", "tests/deployment", "-q"], cwd=ROOT)
    results = {"configuration_regression": "pass" if not checked.returncode else "fail", "TLS": "required, localhost certificate verified by up", "database": "internal, persistent volume", "images": "base manifest indexes locked; actual build image IDs/digests captured by build/up", "systemd": "configuration only, not installed", "fresh_docker_deployment": "not_run", "live_sensor": "not_qualified", "real_model": "not_qualified"}
    exit_code = checked.returncode
    if not exit_code:
        docker = shutil.which("docker")
        if not docker:
            results.update(status="blocked", code="BLOCKED_CONTAINER_RUNTIME", detail="docker executable not found; fresh Docker build/start unverified")
            exit_code = 3
        else:
            scope = inspect_local_docker(docker)
            if scope["status"] != "pass":
                results.update(scope)
                (out / "deployment-results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
                print(json.dumps(results))
                return 3
            project = compose.inspect_project(docker)
            if project["status"] != "pass":
                results.update(project)
                (out / "deployment-results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
                print(json.dumps(results))
                return 3
            # Checking an existing stack is read-only; creation belongs to up.
            if not all((ROOT / ".local/deploy" / name).is_file() for name in ["db_password", "admin_password", "model_key", "localhost.crt", "localhost.key"]):
                results.update(status="blocked", code="DEPLOYMENT_START_REQUIRED", detail="Deployment configuration/secrets are absent; run up in the authorized environment")
                exit_code = 3
            else:
                try:
                    configured = subprocess.run([*compose.compose_command(docker), "config", "--quiet"], cwd=ROOT, capture_output=True, text=True, timeout=30)
                    daemon = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
                except (OSError, subprocess.TimeoutExpired):
                    configured = daemon = None
                if configured is None:
                    results.update(status="blocked", code="BLOCKED_CONTAINER_RUNTIME", detail="Docker command unavailable or timed out")
                    exit_code = 3
                elif configured.returncode:
                    results.update(status="fail", code="COMPOSE_CONFIGURATION_INVALID")
                    exit_code = 1
                elif daemon.returncode:
                    results.update(status="blocked", code="BLOCKED_CONTAINER_RUNTIME", detail="Docker daemon unavailable")
                    exit_code = 3
                else:
                    results["docker_version"] = daemon.stdout.strip()
                    results["fresh_docker_deployment"] = "unverified; checking an existing stack does not prove first startup with an empty volume"
                    try:
                        inventory = compose.runtime_inventory(docker)
                        compose.validate_runtime_state(inventory)
                        results["probes"] = compose.probe_endpoint()
                        results.update(inventory, status="pass", scope="existing_management_stack_readonly_check", existing_management_stack="pass")
                        exit_code = 0
                    except (httpx.HTTPError, ValueError, RuntimeError, OSError, subprocess.SubprocessError) as error:
                        results.update(status="blocked", code="DEPLOYMENT_START_REQUIRED", existing_management_stack="not_ready", detail="Required service state or TLS/API/frontend/authentication probe did not pass", error_type=type(error).__name__)
                        exit_code = 3
    if not results.get("status"):
        results.update(status="fail", code="DEPLOYMENT_REGRESSION_FAILED")
    (out / "deployment-results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps(results))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
