"""Local-only Compose lifecycle; record actual runtime qualification separately."""
import json
import os
import shutil
import ssl
import subprocess
import sys
import time
from pathlib import Path

import httpx
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.docker_scope import inspect_local_docker


def write_result(result):
    out = Path(os.environ.get("EVIDENCE_DIR", ROOT / ".local"))
    out.mkdir(parents=True, exist_ok=True)
    (out / "deployment-runtime.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result))


def runtime_inventory(docker):
    command = [docker, "compose", "-f", "deploy/compose.yaml"]
    containers = subprocess.run([*command, "ps", "--all", "--format", "json"], cwd=ROOT, check=True, capture_output=True, text=True)
    rows = json.loads(containers.stdout) if containers.stdout.strip().startswith("[") else [json.loads(line) for line in containers.stdout.splitlines() if line.strip()]
    # Compose versions may change columns. Retain only known non-secret fields.
    rows = [{name: row.get(name) for name in ["Service", "State", "Health", "ExitCode", "Image"]} for row in rows]
    identifiers = subprocess.run([*command, "images", "--quiet"], cwd=ROOT, check=True, capture_output=True, text=True)
    return {"containers": rows, "images": image_inventory(docker, identifiers.stdout.split())}


def image_inventory(docker, identifiers):
    images = []
    for identifier in sorted(set(identifiers)):
        inspected = subprocess.run([docker, "image", "inspect", identifier, "--format", '{{json .Id}} {{json .RepoDigests}}'], check=True, capture_output=True, text=True)
        image_id, digests = inspected.stdout.strip().split(" ", 1)
        images.append({"id": json.loads(image_id), "repo_digests": json.loads(digests)})
    return images


def build_images(docker):
    config = yaml.safe_load((ROOT / "deploy/compose.yaml").read_text(encoding="utf-8"))
    specifications = set()
    for service in config["services"].values():
        if "build" not in service:
            continue
        build = service["build"]
        context = ((ROOT / "deploy") / build["context"]).resolve()
        dockerfile = (context / build["dockerfile"]).resolve()
        if not context.is_relative_to(ROOT.resolve()) or not dockerfile.is_relative_to(context):
            raise ValueError("deployment_build_context_outside_repository")
        specifications.add((str(context), str(dockerfile), service["image"]))
    # Docker build does not load Compose runtime secrets. Build each shared image once.
    for context, dockerfile, image in sorted(specifications):
        built = subprocess.run([docker, "build", "--file", dockerfile, "--tag", image, context], cwd=ROOT)
        if built.returncode:
            return built.returncode
    identifiers = [image for _, _, image in specifications]
    write_result({"status": "pass", "scope": "management_images_build_only", "containers_started": False, "credentials_prepared": False, "runtime_qualified": False, "images": image_inventory(docker, identifiers)})
    return 0


def validate_runtime_state(inventory):
    states = {row["Service"]: row for row in inventory["containers"]}
    if not {"postgres", "migrate", "api", "detector", "analyzer", "web"}.issubset(states):
        raise RuntimeError("deployment_container_missing")
    if states["migrate"].get("ExitCode") not in [0, "0"]:
        raise RuntimeError("deployment_migration_failed")
    if any(states[name].get("State") != "running" for name in ["postgres", "api", "detector", "analyzer", "web"]):
        raise RuntimeError("deployment_service_not_running")


def probe_endpoint():
    context = ssl.create_default_context(cafile=str(ROOT / ".local/deploy/localhost.crt"))
    # Do not inherit host proxy settings for this explicitly local endpoint.
    with httpx.Client(base_url="https://localhost:8443", verify=context, timeout=3, trust_env=False) as client:
        ready = client.get("/readyz")
        ready.raise_for_status()
        if ready.json().get("status") != "ready":
            raise RuntimeError("deployment_readiness_invalid")
        page = client.get("/")
        page.raise_for_status()
        if "text/html" not in page.headers.get("content-type", "") or "<html" not in page.text.lower():
            raise RuntimeError("deployment_frontend_missing")
        if client.get("/api/v1/hosts").status_code != 401:
            raise RuntimeError("deployment_authentication_boundary_invalid")
        return {"TLS": "certificate_verified", "API": ready.json(), "frontend": "html_served", "unauthenticated_hosts": "denied_401"}


def main(arguments=None):
    arguments = sys.argv[1:] if arguments is None else arguments
    if arguments not in [["up"], ["down"], ["build"]]:
        raise SystemExit("usage: compose.py build|up|down")
    docker = shutil.which("docker")
    if not docker:
        write_result({"status": "blocked", "code": "BLOCKED_CONTAINER_RUNTIME", "detail": "docker executable not found"})
        return 3
    scope = inspect_local_docker(docker)
    if scope["status"] != "pass":
        write_result(scope)
        return 3
    try:
        daemon = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        daemon = None
    if daemon is None or daemon.returncode:
        write_result({"status": "blocked", "code": "BLOCKED_CONTAINER_RUNTIME", "detail": "Docker daemon is unavailable"})
        return 3
    if arguments == ["build"]:
        return build_images(docker)
    command = [docker, "compose", "-f", "deploy/compose.yaml"]
    if arguments == ["down"]:
        # stop retains containers, credentials and the PostgreSQL data volume.
        return subprocess.run([*command, "stop"], cwd=ROOT).returncode
    prepared = subprocess.run([sys.executable, "scripts/prepare_deploy.py"], cwd=ROOT)
    if prepared.returncode:
        return prepared.returncode
    started = subprocess.run([*command, "up", "-d", "--build"], cwd=ROOT)
    if started.returncode:
        return started.returncode
    result = {"status": "fail", "scope": "local_management_stack_only", "fresh_volume": "not_assumed; existing data is retained", "url": "https://localhost:8443", "live_sensor": "not_qualified", "real_model": "not_qualified"}
    for _ in range(30):
        try:
            result["probes"] = probe_endpoint()
            result.update(runtime_inventory(docker))
            validate_runtime_state(result)
            result["status"] = "pass"
            write_result(result)
            return 0
        except (httpx.HTTPError, ValueError, RuntimeError, subprocess.SubprocessError):
            time.sleep(1)
    result.update(code="DEPLOYMENT_READINESS_FAILED", detail="TLS, frontend, authentication or required service state failed; inspect project-local containers")
    write_result(result)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
