"""Explicit test-process ASGI entry; never used by production startup."""
import json
import os
from pathlib import Path
import re
import socket

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / ".local/ssh-web-fixture/state.json"
if Path(os.environ.get("SSH_WEB_FIXTURE_STATE", "")).absolute() != STATE.absolute():
    raise RuntimeError("explicit_ssh_web_fixture_state_required")
from scripts.archive_safety import reject_links
reject_links(STATE, ROOT)
state = json.loads(STATE.read_text(encoding="utf-8"))
if not re.fullmatch(r"[0-9a-f]{32}", state["run_id"]):
    raise RuntimeError("invalid_fixture_identity")
if not state["database_url"].endswith("/hostsec_ssh_web_" + state["run_id"]):
    raise RuntimeError("fixture_database_binding_invalid")
if os.environ.get("DATABASE_URL") != state["database_url"]:
    raise RuntimeError("fixture_database_environment_invalid")

from backend.app import ssh_connections
from backend.app.api.main import app


def fixture_endpoint(address, port):
    # This exception exists only in this separate test ASGI entrypoint. The
    # product resolver continues to reject loopback and arbitrary fixture names.
    if address != "ssh-fixture.test" or type(port) is not int or port != state["ssh_port"]:
        raise ssh_connections.SSHError("ssh_address_denied")
    return socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", port)


ssh_connections.resolve_endpoint = fixture_endpoint


@app.get("/fixture-ready")
def fixture_ready():
    return {"run_id": state["run_id"], "verification_mode": "fixture"}
