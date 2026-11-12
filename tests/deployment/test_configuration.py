"""Deployment regressions executable without Docker or a privileged host."""
import hashlib
import json
import os
import shutil
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from deploy import entry
from scripts import compose, deploy_check, prepare_deploy, docker_scope

ROOT = Path(__file__).resolve().parents[2]
CONFIG = yaml.safe_load((ROOT / "deploy/compose.yaml").read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def tls_material(tmp_path_factory):
    directory = tmp_path_factory.mktemp("deployment-tls")
    result = prepare_deploy.prepare(directory)
    if result["status"] == "blocked":
        pytest.skip("OpenSSL is unavailable; actual local TLS generation remains unverified")
    return directory / ".local/deploy"


def copy_tls(root, material):
    destination = root / ".local/deploy"
    destination.mkdir(parents=True, exist_ok=True)
    for name in ["localhost.crt", "localhost.key"]:
        shutil.copyfile(material / name, destination / name)
    return destination


def test_private_secrets_preserve_existing_credentials_and_validate_pair(tmp_path, tls_material, capsys):
    destination = copy_tls(tmp_path, tls_material)
    password = "existing-test-password-for-preservation"
    (destination / "db_password").write_text(password, encoding="utf-8")
    first = prepare_deploy.prepare(tmp_path)
    original = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in destination.iterdir()}
    assert prepare_deploy.prepare(tmp_path) == first
    assert original == {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in destination.iterdir()}
    assert password not in capsys.readouterr().out
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(destination / "localhost.crt", destination / "localhost.key")
    if os.name == "posix":
        assert (destination.stat().st_mode & 0o077) == 0
        assert ((tmp_path / ".local").stat().st_mode & 0o077) == 0
        assert all((path.stat().st_mode & 0o777) == 0o444 for path in destination.iterdir())


def test_partial_tls_is_not_overwritten(tmp_path):
    destination = tmp_path / ".local/deploy"
    destination.mkdir(parents=True)
    cert = destination / "localhost.crt"
    cert.write_text("existing-certificate", encoding="utf-8")
    with pytest.raises(ValueError, match="pair_incomplete"):
        prepare_deploy.prepare(tmp_path)
    assert cert.read_text(encoding="utf-8") == "existing-certificate"
    assert not (destination / "localhost.key").exists()


def test_saved_ssh_key_is_api_only_and_missing_key_is_not_regenerated(tmp_path, tls_material):
    destination = copy_tls(tmp_path, tls_material)
    assert prepare_deploy.prepare(tmp_path)["status"] == "pass"
    vault = destination / "ssh_vault_key"
    original = vault.read_bytes()
    assert prepare_deploy.prepare(tmp_path)["status"] == "pass"
    assert vault.read_bytes() == original
    vault.unlink()
    with pytest.raises(ValueError, match="restore_original_key"):
        prepare_deploy.prepare(tmp_path)
    assert not vault.exists()
    assert "ssh_vault_key" in CONFIG["services"]["api"]["secrets"]
    for name in ["analyzer", "detector", "web", "migrate", "postgres"]:
        assert "ssh_vault_key" not in CONFIG["services"][name].get("secrets", [])


def test_invalid_existing_ssh_key_is_preserved(tmp_path):
    destination = tmp_path / ".local/deploy"
    destination.mkdir(parents=True)
    vault = destination / "ssh_vault_key"
    vault.write_bytes(b"invalid-fixture-key")
    with pytest.raises(ValueError, match="ssh_vault_key_invalid"):
        prepare_deploy.prepare(tmp_path)
    assert vault.read_bytes() == b"invalid-fixture-key"


def test_empty_required_password_fails_without_replacement(tmp_path):
    destination = tmp_path / ".local/deploy"
    destination.mkdir(parents=True)
    password = destination / "db_password"
    password.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="required_secret_empty"):
        prepare_deploy.prepare(tmp_path)
    assert password.read_bytes() == b""


def test_entry_reads_mounted_files_before_database_import(tmp_path):
    password = "test-password @:/?#%"
    path = tmp_path / "password"
    path.write_text(password, encoding="utf-8")
    model = tmp_path / "model"
    model.write_text("", encoding="utf-8")
    environment = {"DB_PASSWORD_FILE": str(path), "MODEL_API_KEY_FILE": str(model)}
    entry.configure_environment(environment)
    from sqlalchemy.engine import make_url
    url = make_url(environment["DATABASE_URL"])
    assert url.password == password
    assert (url.host, url.database, url.username) == ("postgres", "hostsec", "hostsec")
    assert environment["MODEL_API_KEY"] == ""


def test_failed_migration_cannot_bootstrap_or_start_api(monkeypatch):
    executed = []
    monkeypatch.setattr(entry, "configure_environment", lambda environment: None)
    monkeypatch.setattr(entry.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=9))
    monkeypatch.setattr(entry.os, "execv", lambda *args: executed.append(args))
    monkeypatch.setattr(entry.os, "execvp", lambda *args: executed.append(args))
    assert entry.main(["bootstrap"]) == 9
    assert executed == []


def test_dependency_order_and_nonroot_readonly_management_services():
    services = CONFIG["services"]
    assert set(services) == {"postgres", "migrate", "api", "detector", "analyzer", "web"}
    assert services["migrate"]["depends_on"]["postgres"]["condition"] == "service_healthy"
    for name in ["api", "detector", "analyzer"]:
        assert services[name]["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    for name in ["api", "detector", "analyzer", "web"]:
        service = services[name]
        assert service["read_only"] and service["cap_drop"] == ["ALL"]
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert service["mem_limit"] and service["pids_limit"]
    assert services["web"]["user"] == "101:101"
    assert "USER 10001:10001" in (ROOT / "deploy/backend.Dockerfile").read_text()
    assert "USER 101:101" in (ROOT / "deploy/web.Dockerfile").read_text()


def test_no_public_database_docker_socket_or_privileged_containers():
    services = CONFIG["services"]
    assert services["web"]["ports"] == ["127.0.0.1:8443:8443"]
    assert all(not service.get("ports") for name, service in services.items() if name != "web")
    assert all(not service.get("privileged") and service.get("network_mode") != "host" for service in services.values())
    assert "docker.sock" not in json.dumps(CONFIG)
    assert services["postgres"]["volumes"] == ["pgdata:/var/lib/postgresql/data"]
    assert all(":latest" not in service["image"] for service in services.values())


def test_secrets_not_built_into_images_and_mounts_exist():
    ignored = (ROOT / ".dockerignore").read_text().splitlines()
    assert ".local" in ignored and ".git" in ignored
    for service in CONFIG["services"].values():
        for secret in service.get("secrets", []):
            assert secret in CONFIG["secrets"]
    for secret in CONFIG["secrets"].values():
        assert secret["file"].startswith("../.local/deploy/")
    backend = (ROOT / "deploy/backend.Dockerfile").read_text()
    for source in ["backend", "contracts", "rules", "tests/fixtures", "tests/truth"]:
        assert "COPY " + source + " " in backend
    assert "COPY . " not in backend
    assert "PASSWORD=" not in backend
    assert "libstdc++6" in backend
    assert "--only-binary=:all:" in backend
    assert "import greenlet, psycopg, pydantic_core" in backend


def test_nginx_nonroot_temp_paths_and_health_probe_match_compose():
    nginx = (ROOT / "deploy/nginx.conf").read_text()
    assert "listen 8443 ssl;" in nginx and "listen 443" not in nginx
    assert "pid /tmp/nginx.pid;" in nginx
    assert "proxy_temp_path /tmp/" in nginx and "client_body_temp_path /tmp/" in nginx
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in nginx
    assert "listen 127.0.0.1:8080;" in nginx
    health = CONFIG["services"]["web"]["healthcheck"]["test"]
    assert health[-1] == "http://127.0.0.1:8080/readyz"
    assert "--no-check-certificate" not in health


def test_runtime_probe_requires_tls_html_and_authentication(monkeypatch, tls_material):
    monkeypatch.setattr(compose, "ROOT", tls_material.parents[1])
    requested = []
    class Client:
        def __init__(self, **kwargs):
            assert kwargs["trust_env"] is False
            assert kwargs["verify"].verify_mode == ssl.CERT_REQUIRED
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def get(self, path):
            requested.append(path)
            return SimpleNamespace(status_code=401 if path.endswith("/hosts") else 200, headers={"content-type": "text/html"}, text="<html></html>", json=lambda: {"status": "ready"}, raise_for_status=lambda: None)
    monkeypatch.setattr(compose.httpx, "Client", Client)
    result = compose.probe_endpoint()
    assert requested == ["/readyz", "/", "/api/v1/hosts"]
    assert result["TLS"] == "certificate_verified"


def test_invalid_lifecycle_target_cannot_stop_containers():
    with pytest.raises(SystemExit, match="usage"):
        compose.main(["delete-everything"])


def test_actual_local_tls_handshake_with_generated_certificate(monkeypatch, tls_material):
    import httpx
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def do_GET(self):
            body = b'<html><body>local deployment probe</body></html>' if self.path == "/" else b'{"status":"ready"}'
            self.send_response(401 if self.path.endswith("/hosts") else 200)
            self.send_header("Content-Type", "text/html" if self.path == "/" else "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls_material / "localhost.crt", tls_material / "localhost.key")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client_type = httpx.Client
    def local_client(**kwargs):
        kwargs["base_url"] = "https://127.0.0.1:" + str(server.server_port)
        return client_type(**kwargs)
    monkeypatch.setattr(compose, "ROOT", tls_material.parents[1])
    monkeypatch.setattr(compose.httpx, "Client", local_client)
    try:
        assert compose.probe_endpoint()["TLS"] == "certificate_verified"
        # The generated certificate must not become trusted without the local CA.
        with pytest.raises(httpx.ConnectError):
            client_type(trust_env=False).get("https://127.0.0.1:" + str(server.server_port))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_base_images_use_the_recorded_official_registry_digests():
    lock = json.loads((ROOT / "deploy/images.lock.json").read_text())
    declarations = (ROOT / "deploy/backend.Dockerfile").read_text() + (ROOT / "deploy/web.Dockerfile").read_text() + (ROOT / "deploy/compose.yaml").read_text()
    for tag, metadata in lock["images"].items():
        assert tag + "@" + metadata["digest"] in declarations
        assert metadata["linux_amd64_manifest"]
    assert lock["runtime_build_and_start"] == "not_verified"


def test_build_only_never_prepares_credentials_or_starts_containers(monkeypatch):
    calls, evidence = [], []
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout='"sha256:test-image" []')
    monkeypatch.setattr(compose.subprocess, "run", run)
    monkeypatch.setattr(compose, "write_result", lambda result: evidence.append(result))
    assert compose.build_images("docker") == 0
    builds = [command for command in calls if command[1] == "build"]
    assert len(builds) == 2
    assert {command[command.index("--tag") + 1] for command in builds} == {"hostsec-backend:0.1.0", "hostsec-web:0.1.0"}
    assert all("compose" not in command for command in calls)
    assert all("up" not in command and "scripts/prepare_deploy.py" not in command for command in calls)
    assert len(evidence[0]["images"]) == 2
    assert evidence[0]["containers_started"] is False
    assert evidence[0]["credentials_prepared"] is False


def test_runtime_cannot_pass_with_missing_or_failed_migration():
    rows = [{"Service": name, "State": "running", "ExitCode": 0} for name in ["postgres", "api", "detector", "analyzer", "web"]]
    with pytest.raises(RuntimeError, match="container_missing"):
        compose.validate_runtime_state({"containers": rows})
    migration = {"Service": "migrate", "State": "exited", "ExitCode": 1}
    with pytest.raises(RuntimeError, match="migration_failed"):
        compose.validate_runtime_state({"containers": [*rows, migration]})
    migration["ExitCode"] = 0
    compose.validate_runtime_state({"containers": [*rows, migration]})


def test_existing_stack_check_can_pass_without_creating_secrets_or_claiming_fresh_start(tmp_path, monkeypatch):
    files = tmp_path / ".local/deploy"
    files.mkdir(parents=True)
    for name in ["db_password", "admin_password", "model_key", "localhost.crt", "localhost.key"]:
        (files / name).write_text("test-only", encoding="utf-8")
    output = tmp_path / "evidence"
    monkeypatch.setenv("EVIDENCE_DIR", str(output))
    monkeypatch.setattr(deploy_check, "ROOT", tmp_path)
    monkeypatch.setattr(deploy_check.shutil, "which", lambda name: "docker")
    monkeypatch.setattr(deploy_check, "inspect_local_docker", lambda docker: {"status": "pass"})
    monkeypatch.setattr(compose, "inspect_project", lambda docker: {"status": "pass"})
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="test-version")
    monkeypatch.setattr(deploy_check.subprocess, "run", run)
    rows = [{"Service": name, "State": "running", "ExitCode": 0} for name in ["postgres", "api", "detector", "analyzer", "web", "migrate"]]
    monkeypatch.setattr(compose, "runtime_inventory", lambda docker: {"containers": rows, "images": []})
    monkeypatch.setattr(compose, "probe_endpoint", lambda: {"TLS": "certificate_verified"})
    assert deploy_check.main() == 0
    result = json.loads((output / "deployment-results.json").read_text())
    assert result["existing_management_stack"] == "pass"
    assert result["fresh_docker_deployment"].startswith("unverified")
    assert all("scripts/prepare_deploy.py" not in command and "up" not in command for command in calls)


@pytest.mark.parametrize("environment", [
    {"DOCKER_HOST": "ssh://operator@private-manager"},
    {"DOCKER_HOST": "tcp://127.0.0.1:2375"},
    {"DOCKER_HOST": "npipe:////other-computer/pipe/docker_engine"},
    {"DOCKER_CONTEXT": "production"},
])
def test_docker_remote_environment_is_rejected_before_any_command(environment):
    result = docker_scope.inspect_local_docker("docker", environment=environment, run=lambda *a, **kw: pytest.fail("no Docker command is allowed"))
    assert result["code"] == "BLOCKED_NONLOCAL_DOCKER"
    assert "operator@" not in json.dumps(result)


def test_docker_active_context_endpoint_is_checked_before_daemon_access():
    responses = iter([SimpleNamespace(returncode=0, stdout="default\n"), SimpleNamespace(returncode=0, stdout='"tcp://private-manager:2376"')])
    commands = []
    def run(command, **kwargs):
        commands.append(command)
        return next(responses)
    result = docker_scope.inspect_local_docker("docker", environment={}, run=run)
    assert result["code"] == "BLOCKED_NONLOCAL_DOCKER"
    assert all(command[1] == "context" for command in commands)


@pytest.mark.parametrize("endpoint", ["unix:///var/run/docker.sock", "npipe:////./pipe/docker_engine"])
def test_docker_local_socket_can_pass_without_querying_daemon(endpoint):
    responses = iter([SimpleNamespace(returncode=0, stdout="default\n"), SimpleNamespace(returncode=0, stdout=json.dumps(endpoint))])
    result = docker_scope.inspect_local_docker("docker", environment={}, run=lambda *a, **kw: next(responses))
    assert result["status"] == "pass"


@pytest.mark.parametrize("action", ["up", "down", "build"])
def test_lifecycle_remote_context_never_reaches_daemon_or_changes_data(monkeypatch, action):
    monkeypatch.setenv("DOCKER_HOST", "ssh://operator@private-manager")
    monkeypatch.setattr(compose.shutil, "which", lambda name: "docker")
    monkeypatch.setattr(compose.subprocess, "run", lambda *a, **kw: pytest.fail("must not contact Docker or prepare files"))
    evidence = []
    monkeypatch.setattr(compose, "write_result", evidence.append)
    assert compose.main([action]) == 3
    assert evidence[0]["code"] == "BLOCKED_NONLOCAL_DOCKER"


def test_compose_project_is_explicit_and_not_inherited_from_another_application(monkeypatch):
    monkeypatch.setenv("COMPOSE_PROJECT_NAME", "unrelated-application")
    command = compose.compose_command("docker")
    assert command[command.index("--project-name") + 1] == "hostsec-lab"
    assert command[command.index("-f") + 1] == str((ROOT / "deploy/compose.yaml").resolve())


def project_root(tmp_path):
    root = tmp_path / "project"
    (root / "deploy").mkdir(parents=True)
    (root / "deploy/compose.yaml").write_text("name: hostsec-lab\nvolumes: {pgdata: {}}\n", encoding="utf-8")
    return root


def test_project_owned_by_another_checkout_is_never_mutated(tmp_path, monkeypatch):
    root = project_root(tmp_path)
    monkeypatch.setattr(compose, "ROOT", root)
    labels = {"com.docker.compose.project": "hostsec-lab", "com.docker.compose.project.working_dir": str(tmp_path / "other/deploy"), "com.docker.compose.project.config_files": str(tmp_path / "other/deploy/compose.yaml")}
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="abcdef123456\n" if command[1] == "ps" else json.dumps(labels) + "\n")
    monkeypatch.setattr(compose.subprocess, "run", run)
    assert compose.inspect_project("docker", for_start=True)["code"] == "BLOCKED_DEPLOYMENT_PROJECT_OWNERSHIP"
    assert all(command[1] in ["ps", "container"] for command in calls)
    assert not (root / ".local").exists()


def test_existing_postgres_volume_without_credentials_does_not_generate_replacements(tmp_path, monkeypatch):
    root = project_root(tmp_path)
    monkeypatch.setattr(compose, "ROOT", root)
    calls = []
    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="" if command[1] == "ps" else "hostsec-lab_pgdata\n")
    monkeypatch.setattr(compose.subprocess, "run", run)
    result = compose.inspect_project("docker", for_start=True)
    assert result["code"] == "BLOCKED_EXISTING_DATABASE_CREDENTIALS"
    assert result["missing_secret_files"] == ["db_password", "admin_password"]
    assert not (root / ".local").exists()
    assert all("rm" not in command and "up" not in command for command in calls)


def test_owned_project_with_retained_credentials_can_be_checked(tmp_path, monkeypatch):
    root = project_root(tmp_path)
    secrets = root / ".local/deploy"
    secrets.mkdir(parents=True)
    for name in ["db_password", "admin_password"]:
        (secrets / name).write_text("test-only-preserved-password", encoding="utf-8")
    before = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in secrets.iterdir()}
    monkeypatch.setattr(compose, "ROOT", root)
    labels = {"com.docker.compose.project": "hostsec-lab", "com.docker.compose.project.working_dir": str(root / "deploy"), "com.docker.compose.project.config_files": str(root / "deploy/compose.yaml")}
    def run(command, **kwargs):
        output = "abcdef123456\n" if command[1] == "ps" else json.dumps(labels) + "\n" if command[1] == "container" else "hostsec-lab_pgdata\n"
        return SimpleNamespace(returncode=0, stdout=output)
    monkeypatch.setattr(compose.subprocess, "run", run)
    result = compose.inspect_project("docker", for_start=True)
    assert result["status"] == "pass" and result["existing_data_volume"] is True
    assert before == {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in secrets.iterdir()}


@pytest.mark.parametrize("raw", [b" leading-and-trailing-spaces ", b"password-with-CR\r\n", b"password-with-LF\n\n"])
def test_postgres_file_secret_matches_official_entrypoint_password_bytes(tmp_path, raw):
    from sqlalchemy.engine import make_url
    path = tmp_path / "db_password"
    path.write_bytes(raw)
    environment = {"DB_PASSWORD_FILE": str(path)}
    entry.configure_environment(environment)
    assert make_url(environment["DATABASE_URL"]).password == raw.decode("utf-8").rstrip("\n")
