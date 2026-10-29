"""Resolve only the reference VM's local Docker context before daemon operations."""
import json
import os
import subprocess


def local_endpoint(value):
    return isinstance(value, str) and (value.startswith("unix:///") or value.startswith("npipe:////./pipe/"))


def inspect_local_docker(docker, environment=None, run=None):
    environment = os.environ if environment is None else environment
    run = subprocess.run if run is None else run
    if environment.get("DOCKER_CONTEXT", "default") not in ["", "default"]:
        return {"status": "blocked", "code": "BLOCKED_NONLOCAL_DOCKER", "reason": "nondefault_context_environment"}
    endpoint = environment.get("DOCKER_HOST")
    if endpoint and not local_endpoint(endpoint):
        return {"status": "blocked", "code": "BLOCKED_NONLOCAL_DOCKER", "reason": "nonlocal_host_environment"}
    try:
        # context show/inspect read CLI configuration; neither contacts a daemon.
        selected = run([docker, "context", "show"], capture_output=True, text=True, timeout=20)
        if selected.returncode or selected.stdout.strip() != "default":
            return {"status": "blocked", "code": "BLOCKED_NONLOCAL_DOCKER", "reason": "active_context_not_default"}
        configured = run([docker, "context", "inspect", "default", "--format", "{{json .Endpoints.docker.Host}}"], capture_output=True, text=True, timeout=20)
        if configured.returncode or not local_endpoint(json.loads(configured.stdout)):
            return {"status": "blocked", "code": "BLOCKED_NONLOCAL_DOCKER", "reason": "context_endpoint_not_local"}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"status": "blocked", "code": "BLOCKED_CONTAINER_RUNTIME", "reason": "local_context_unverified"}
    return {"status": "pass", "context": "default", "endpoint_scope": "local_socket"}
