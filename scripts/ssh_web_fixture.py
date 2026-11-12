"""Start/stop an owned browser SSH fixture without touching the user's app."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
import uuid

import httpx
import paramiko
import psycopg
from cryptography.fernet import Fernet
from psycopg import sql

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.archive_safety import reject_links
from scripts.dev import process_identity, stop_record
from scripts.isolation import PG_ROUTING_ENV, validated_local_database_url
from scripts.prepare_deploy import private_directory

DIRECTORY = ROOT / ".local/ssh-web-fixture"
STATE = DIRECTORY / "state.json"
API_PORT, WEB_PORT = 18080, 15173


def write_private(path, value):
    reject_links(path, ROOT)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    with temporary.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2)
    temporary.chmod(0o600)
    temporary.replace(path)


def validated_state(value):
    if not re.fullmatch(r"[0-9a-f]{32}", value["run_id"]):
        raise ValueError("invalid_fixture_run_identity")
    url = validated_local_database_url(value["database_url"])
    if url.database != "hostsec_ssh_web_" + value["run_id"]:
        raise ValueError("fixture_database_identity_mismatch")
    if value["api_port"] != API_PORT or value["web_port"] != WEB_PORT:
        raise ValueError("fixture_port_identity_mismatch")
    return url


def free_port(port):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", port))
        return listener.getsockname()[1]


def stop():
    reject_links(STATE, ROOT)
    if not STATE.exists():
        return {"status": "pass", "fixture_processes": "none recorded"}
    state = json.loads(STATE.read_text(encoding="utf-8"))
    url = validated_state(state)
    remaining, outcomes = [], []
    for row in reversed(state["processes"]):
        outcome = stop_record(row)
        if outcome == "stop_requested":
            for _ in range(40):
                if process_identity(row["pid"]) != row["identity"]:
                    outcome = "stopped"
                    break
                time.sleep(.1)
            else:
                outcome = "identity_or_stop_unverified"
        if outcome in ["identity_missing", "identity_or_stop_unverified"]:
            remaining.append(row)
        outcomes.append({"name": row["name"], "outcome": outcome})
    if remaining:
        state["processes"] = list(reversed(remaining))
        write_private(STATE, state)
        return {"status": "blocked", "code": "FIXTURE_PROCESS_STOP_UNVERIFIED", "processes": outcomes}
    if state.get("database_created"):
        maintenance = url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False)
        with psycopg.connect(maintenance, autocommit=True) as connection:
            connection.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(url.database)))
    for name in ["state.json", "credentials.json", "server_key", "ssh-ready.json"]:
        path = DIRECTORY / name
        reject_links(path, ROOT)
        path.unlink(missing_ok=True)
    return {"status": "pass", "processes": outcomes, "database": "owned UUID fixture database dropped", "user_application": "untouched"}


def start():
    private_directory(ROOT / ".local")
    reject_links(DIRECTORY, ROOT)
    private_directory(DIRECTORY)
    reject_links(STATE, ROOT)
    if STATE.exists():
        return {"status": "blocked", "code": "FIXTURE_ALREADY_RECORDED", "action": "stop this owned fixture before starting another"}
    for port in [API_PORT, WEB_PORT]:
        free_port(port)  # Do not stop or reuse a listener owned by another task.
    source = os.getenv("TEST_DATABASE_URL") or json.loads((ROOT / ".local/runtime.json").read_text(encoding="utf-8"))["database_url"]
    url = validated_local_database_url(source)
    run_id = uuid.uuid4().hex
    name = "hostsec_ssh_web_" + run_id
    credentials = {"admin": {"username": "ssh-fixture-admin", "password": secrets.token_urlsafe(28)}, "ssh": {"username": "fixture-user", "password": secrets.token_urlsafe(28)}}
    state = {"run_id": run_id, "database_url": url.set(database=name).render_as_string(hide_password=False), "database_created": False, "ssh_port": free_port(0), "api_port": API_PORT, "web_port": WEB_PORT, "processes": []}
    write_private(STATE, state)
    handles = []
    try:
        maintenance = url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False)
        with psycopg.connect(maintenance, autocommit=True) as connection:
            connection.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        state["database_created"] = True
        write_private(STATE, state)
        key_path = DIRECTORY / "server_key"
        reject_links(key_path, ROOT)
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(str(key_path))
        key_path.chmod(0o600)
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        credentials["ssh"].update({"address": "ssh-fixture.test", "port": state["ssh_port"], "fingerprint": fingerprint})
        write_private(DIRECTORY / "credentials.json", credentials)
        env = {key: value for key, value in os.environ.items() if not key.startswith("MODEL_") and key not in ["DATABASE_URL", "TEST_DATABASE_URL", "AGENT_CONFIG", "LIVE_VIEW_TOKEN", "LIVE_ADMIN_TOKEN", "ADMIN_PASSWORD", "SSH_VAULT_KEY", "SSH_VAULT_KEY_FILE", *PG_ROUTING_ENV]}
        env["SSH_VAULT_KEY"] = Fernet.generate_key().decode("ascii")
        env.update(DATABASE_URL=state["database_url"], COOKIE_SECURE="false", PYTHONUTF8="1", PYTHONPATH=str(ROOT), PYTHONOPTIMIZE="0", SSH_ALLOWED_ORIGINS=f"http://127.0.0.1:{WEB_PORT}", HOSTSEC_API_PROXY=f"http://127.0.0.1:{API_PORT}", SSH_WEB_FIXTURE_STATE=str(STATE), ADMIN_USERNAME=credentials["admin"]["username"], ADMIN_PASSWORD=credentials["admin"]["password"])
        for args in [[sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "upgrade", "head"], [sys.executable, "-m", "backend.app.cli"]]:
            with (DIRECTORY / "bootstrap.log").open("ab") as log:
                result = subprocess.run(args, cwd=ROOT, env=env, stdout=log, stderr=log, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            if result.returncode:
                raise RuntimeError("fixture_bootstrap_failed")
        env.pop("ADMIN_PASSWORD", None)
        commands = [("ssh", [sys.executable, "-m", "tests.ssh_web_fixture_server"]), ("api", [sys.executable, "-m", "uvicorn", "tests.ssh_web_fixture_app:app", "--host", "127.0.0.1", "--port", str(API_PORT)]), ("web", [sys.executable, "scripts/tool.py", "web", "dev", "--host", "127.0.0.1", "--port", str(WEB_PORT)])]
        for label, args in commands:
            with (DIRECTORY / (label + ".log")).open("w", encoding="utf-8") as log:
                process = subprocess.Popen(args, cwd=ROOT, env=env, stdout=log, stderr=log, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0, start_new_session=os.name != "nt")
            handles.append(process)
            row = {"name": label, "pid": process.pid, "identity": None, "new_session": os.name != "nt"}
            state["processes"].append(row)
            write_private(STATE, state)
            row["identity"] = process_identity(process.pid)
            if row["identity"] is None:
                raise RuntimeError("fixture_process_exited_before_identity")
            write_private(STATE, state)
        for _ in range(100):
            if any(process.poll() is not None for process in handles):
                raise RuntimeError("fixture_owned_process_exited")
            try:
                ready_path = DIRECTORY / "ssh-ready.json"
                ready = json.loads(ready_path.read_text(encoding="utf-8")) if ready_path.is_file() else {}
                api = httpx.get(f"http://127.0.0.1:{API_PORT}/fixture-ready", timeout=1, trust_env=False)
                database = httpx.get(f"http://127.0.0.1:{API_PORT}/readyz", timeout=1, trust_env=False)
                web = httpx.get(f"http://127.0.0.1:{WEB_PORT}", timeout=1, trust_env=False)
                if ready.get("run_id") == run_id and api.status_code == 200 and api.json().get("run_id") == run_id and database.status_code == 200 and web.status_code == 200:
                    break
            except (httpx.HTTPError, ValueError, OSError):
                pass
            time.sleep(.2)
        else:
            raise RuntimeError("fixture_readiness_timeout")
        if any(process.poll() is not None for process in handles):
            raise RuntimeError("fixture_process_exited_after_readiness")
        return {"status": "pass", "verification_mode": "fixture", "url": f"http://127.0.0.1:{WEB_PORT}", "credentials_file": ".local/ssh-web-fixture/credentials.json", "ssh_address": "ssh-fixture.test", "ssh_port": state["ssh_port"], "fingerprint": credentials["ssh"]["fingerprint"], "qualification": "synthetic SSH shell, no OS commands; isolated PostgreSQL; user app untouched"}
    except BaseException:
        # Stop recorded process trees before their leaders exit; otherwise a
        # Node child could outlive the wrapper and evade ownership checks.
        cleanup = stop()
        if cleanup["status"] != "pass":
            raise RuntimeError("fixture_cleanup_unverified") from None
        raise


def main(arguments=None):
    action = (sys.argv[1:] if arguments is None else arguments)
    if len(action) != 1 or action[0] not in ["start", "stop"]:
        return 2
    try:
        result = start() if action[0] == "start" else stop()
    except Exception as error:
        # Error objects and private child logs can contain credential values.
        result = {"status": "fail", "code": "SSH_WEB_FIXTURE_LIFECYCLE_FAILED", "error_type": type(error).__name__}
    print(json.dumps(result))
    return 0 if result["status"] == "pass" else 3 if result["status"] == "blocked" else 1


if __name__ == "__main__":
    raise SystemExit(main())
