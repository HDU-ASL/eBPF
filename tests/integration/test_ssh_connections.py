"""Web SSH authenticates administrators separately from Linux Agent ingestion.

These tests use the disposable PostgreSQL database from conftest and an in-memory
SSH transport. No target host, user's password or real remote command is used.
"""
import asyncio
import base64
import hashlib
import json
import logging
import os
import secrets
import socket
import threading
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
from psycopg import sql
import subprocess
import sys

import pytest
from cryptography.fernet import Fernet
from sqlalchemy import func, select
from starlette.websockets import WebSocketDisconnect

from backend.app.db import Session, engine
from backend.app.domain.models import AuditLog, Host, User, UserSession
from backend.app.security import digest, hash_password


PREFIX = "/api/v1/admin/ssh"
ORIGIN = "http://127.0.0.1:5173"
FINGERPRINT = "SHA256:" + base64.b64encode(hashlib.sha256(b"fixture-server-key").digest()).decode().rstrip("=")
PASSWORD = "fixture-only-ssh-passphrase"


class FakeTransport:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True

    def is_active(self):
        return not self.closed


class FakeKey:
    def asbytes(self):
        return b"fixture-server-key"

    def get_name(self):
        return "ssh-ed25519"


class FakeChannel:
    def __init__(self):
        self.closed = False
        self.output = deque([b"fixture-shell-ready\r\n"])
        self.sent = []
        self.resizes = []

    def close(self):
        self.closed = True

    def settimeout(self, timeout):
        pass

    def recv_ready(self):
        return bool(self.output)

    def recv(self, maximum):
        if self.output:
            data = self.output.popleft()
            if len(data) > maximum:
                self.output.appendleft(data[maximum:])
            return data[:maximum]
        return b""

    def send(self, data):
        self.sent.append(data)
        self.output.append(b"fixture-input-accepted\r\n")
        return len(data)

    def sendall(self, data):
        self.send(data)

    def resize_pty(self, width=80, height=24, **kwargs):
        self.resizes.append((width, height))

    def exit_status_ready(self):
        return self.closed


@pytest.fixture
def fake_ssh(monkeypatch):
    from backend.app import ssh_connections as ssh

    manager = ssh.SSHSessionManager()
    monkeypatch.setattr(ssh, "manager", manager)
    calls = []
    handles = []

    def open_shell(address, port, username, password, fingerprint):
        calls.append({"address": address, "port": port, "username": username,
                      "password": password, "fingerprint": fingerprint})
        handle = ssh.SSHHandle(FakeTransport(), FakeChannel(), FINGERPRINT, "ssh-ed25519")
        handles.append(handle)
        return handle

    monkeypatch.setattr(ssh, "probe_host_key", lambda address, port: {"fingerprint": FINGERPRINT, "key_type": "ssh-ed25519"})
    monkeypatch.setattr(ssh, "open_shell", open_shell)
    yield ssh, manager, calls, handles
    manager.close_all()


def connection_body(**changes):
    body = {"name": "ssh-fixture-" + uuid.uuid4().hex[:12], "address": "192.168.5.23",
            "port": 2222, "username": "fixture-user", "password": PASSWORD,
            "fingerprint": FINGERPRINT}
    body.update(changes)
    return body


def connect(client, actors, **changes):
    return client.post(PREFIX + "/connections", json=connection_body(**changes), headers=actors["admin"])


def host_row(client, headers, host_id):
    cursor = None
    for _ in range(100):
        params = {"limit": 100}
        if cursor:
            params["cursor"] = cursor
        response = client.get("/api/v1/hosts", params=params, headers=headers)
        assert response.status_code == 200
        page = response.json()
        found = next((h for h in page["items"] if h["id"] == host_id), None)
        if found:
            return found
        cursor = page["next_cursor"]
        if not cursor:
            break
    raise AssertionError("Fixture host was not present in paginated host inventory")


def extra_admin(user_id=None):
    raw = secrets.token_urlsafe(24)
    with Session.begin() as s:
        if user_id is None:
            actor = User(username="ssh-other-admin-" + uuid.uuid4().hex,
                         role="admin", password_hash=hash_password("fixture-only-admin-password"))
            s.add(actor)
            s.flush()
            user_id = actor.id
        s.add(UserSession(id=digest(raw), user_id=user_id, expires_at=time.time_ns() + 3600 * 10**9))
    return {"Authorization": "Bearer " + raw}


@pytest.mark.parametrize("role", [None, "viewer", "analyst"])
@pytest.mark.parametrize("method,path,body", [
    ("POST", "/host-key", {"address": "192.168.5.23", "port": 2222}),
    ("POST", "/connections", connection_body()),
    ("DELETE", "/sessions/" + str(uuid.uuid4()), None),
])
def test_ssh_administration_requires_admin_before_network(client, actors, fake_ssh, role, method, path, body):
    headers = actors[role] if role else {}
    response = client.request(method, PREFIX + path, headers=headers, json=body)
    assert response.status_code == (401 if role is None else 403)
    assert fake_ssh[2] == []


def test_host_key_probe_returns_fingerprint_without_authentication(client, actors, fake_ssh):
    response = client.post(PREFIX + "/host-key", headers=actors["admin"],
                           json={"address": "192.168.5.23", "port": 2222})
    assert response.status_code == 200
    assert response.json() == {"fingerprint": FINGERPRINT, "key_type": "ssh-ed25519"}
    assert fake_ssh[2] == []


def test_successful_ssh_does_not_claim_agent_health_or_store_password(client, actors, fake_ssh, caplog):
    body = connection_body()
    response = client.post(PREFIX + "/connections", headers=actors["admin"], json=body)
    assert response.status_code == 200
    record = response.json()
    assert record["host_id"] and record["session_id"] and record["expires_at"]
    assert PASSWORD not in response.text and PASSWORD not in caplog.text
    assert fake_ssh[2][0]["password"] == PASSWORD
    with Session() as s:
        host = s.get(Host, record["host_id"])
        assert host.name == body["name"] and host.heartbeat == {} and int(host.last_seen) == 0
    row = host_row(client, actors["viewer"], record["host_id"])
    assert row["mode"] == "not_reported" and row["status"] != "collecting"
    assert row["ssh"]["address"] == body["address"] and row["ssh"]["port"] == 2222
    assert row["ssh"]["fingerprint"] == FINGERPRINT
    assert PASSWORD not in json.dumps(row)
    # Stored profile columns must not gain password/private-key fields.
    from backend.app.domain.models import SSHHost
    assert not any("password" in c.name or "private_key" in c.name for c in SSHHost.__table__.columns)
    with Session() as s:
        saved = s.scalar(select(SSHHost).where(SSHHost.host_id == record["host_id"]))
        assert saved is not None and PASSWORD not in repr(vars(saved))
        assert PASSWORD not in json.dumps(list(s.scalars(select(AuditLog.payload))))
    assert PASSWORD not in repr(vars(fake_ssh[1]))
    closed = client.delete(PREFIX + "/sessions/" + record["session_id"], headers=actors["admin"])
    assert closed.status_code == 200
    assert fake_ssh[3][0].transport.closed and fake_ssh[3][0].channel.closed


def test_reconnecting_existing_host_preserves_identity_and_pinned_key(client, actors, fake_ssh):
    body = connection_body()
    first = client.post(PREFIX + "/connections", headers=actors["admin"], json=body).json()
    client.delete(PREFIX + "/sessions/" + first["session_id"], headers=actors["admin"])
    body.update(host_id=first["host_id"], name="must-not-rename-existing-host")
    second = client.post(PREFIX + "/connections", headers=actors["admin"], json=body)
    assert second.status_code == 200 and second.json()["host_id"] == first["host_id"]
    with Session() as s:
        assert s.get(Host, first["host_id"]).name != body["name"]


@pytest.mark.parametrize("change", [
    {"address": "192.168.5.24"}, {"port": 22}, {"username": "another-user"},
    {"fingerprint": "SHA256:" + "A" * 43},
])
def test_existing_profile_cannot_override_pinned_endpoint(client, actors, fake_ssh, change):
    body = connection_body()
    first = client.post(PREFIX + "/connections", headers=actors["admin"], json=body).json()
    client.delete(PREFIX + "/sessions/" + first["session_id"], headers=actors["admin"])
    calls_before = len(fake_ssh[2])
    body.update(host_id=first["host_id"], **change)
    response = client.post(PREFIX + "/connections", headers=actors["admin"], json=body)
    assert response.status_code in [409, 422]
    assert len(fake_ssh[2]) == calls_before


def test_ssh_connection_limit_is_enforced_before_opening_another_transport(client, actors, fake_ssh):
    assert connect(client, actors).status_code == 200
    assert connect(client, actors).status_code == 200
    limited = connect(client, actors)
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "ssh_connection_limit"
    assert len(fake_ssh[2]) == 2


@pytest.mark.parametrize("other_session", ["different_admin", "same_admin_new_login"])
def test_session_id_does_not_grant_ssh_access_to_another_login(client, actors, fake_ssh, other_session):
    record = connect(client, actors).json()
    headers = extra_admin(actors["admin_id"] if other_session == "same_admin_new_login" else None)
    forbidden = client.delete(PREFIX + "/sessions/" + record["session_id"], headers=headers)
    assert forbidden.status_code in [403, 404]
    assert not fake_ssh[3][0].transport.closed
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(PREFIX + "/sessions/" + record["session_id"] + "/terminal",
                                      headers={**headers, "Origin": ORIGIN}):
            pass
    assert not fake_ssh[3][0].transport.closed
    assert client.delete(PREFIX + "/sessions/" + record["session_id"], headers=actors["admin"]).status_code == 200


@pytest.mark.parametrize("origin", [None, "https://evil.invalid", "null", "http://127.0.0.1:5173.evil.invalid"])
def test_websocket_requires_allowed_origin_before_attaching(client, actors, fake_ssh, origin):
    record = connect(client, actors).json()
    headers = {**actors["admin"]}
    if origin is not None:
        headers["Origin"] = origin
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(PREFIX + "/sessions/" + record["session_id"] + "/terminal", headers=headers):
            pass
    assert not fake_ssh[3][0].transport.closed


def test_web_terminal_transfers_input_output_and_closes_transport_on_disconnect(client, actors, fake_ssh):
    record = connect(client, actors).json()
    handle = fake_ssh[3][0]
    with client.websocket_connect(PREFIX + "/sessions/" + record["session_id"] + "/terminal",
                                  headers={**actors["admin"], "Origin": ORIGIN}) as ws:
        frame = ws.receive_json()
        assert frame["type"] == "output" and "fixture-shell-ready" in frame["data"]
        ws.send_json({"type": "resize", "cols": 100, "rows": 28})
        ws.send_json({"type": "input", "data": "echo fixture-only\r"})
        # This acknowledgement is produced by the fake channel only after the
        # input really reaches it; arbitrary sleeps could mask lost input.
        assert "fixture-input-accepted" in ws.receive_json()["data"]
    assert handle.channel.closed and handle.transport.closed
    assert any("echo fixture-only" in (x.decode() if isinstance(x, bytes) else x) for x in handle.channel.sent)
    assert (100, 28) in handle.channel.resizes


def test_agent_credentials_are_separate_from_ssh_password(client, actors, fake_ssh):
    record = connect(client, actors).json()
    url = "/api/v1/admin/hosts/" + record["host_id"] + "/credentials"
    assert client.post(url, headers=actors["viewer"], json={"confirm": True}).status_code == 403
    first = client.post(url, headers=actors["admin"], json={"confirm": True})
    assert first.status_code == 200
    credential = first.json()["credential"]
    assert credential and credential != PASSWORD and first.json()["shown_once"] is True
    heartbeat = {"mode": "live", "agent_version": "fixture", "capabilities": [], "missing_intervals": []}
    assert client.post("/api/v1/agent/heartbeat", headers={"Authorization": "Bearer " + PASSWORD}, json=heartbeat).status_code == 401
    assert client.post("/api/v1/agent/heartbeat", headers={"Authorization": "Bearer " + credential}, json=heartbeat).status_code == 200
    replacement = client.post(url, headers=actors["admin"], json={"confirm": True}).json()["credential"]
    assert replacement != credential
    assert client.post("/api/v1/agent/heartbeat", headers={"Authorization": "Bearer " + credential}, json=heartbeat).status_code == 401
    assert client.post("/api/v1/agent/heartbeat", headers={"Authorization": "Bearer " + replacement}, json=heartbeat).status_code == 200


@pytest.mark.parametrize("path,body", [("/host-key", {"address": "192.168.5.23", "port": 2222}), ("/connections", connection_body())])
def test_ssh_post_rejects_cross_origin_and_simple_content_types(client, actors, fake_ssh, path, body):
    plain = client.post(PREFIX + path, headers={**actors["admin"], "Content-Type": "text/plain"}, content=json.dumps(body))
    assert plain.status_code == 415
    cross_site = client.post(PREFIX + path, headers={**actors["admin"], "Origin": "https://evil.invalid"}, json=body)
    assert cross_site.status_code == 403
    assert fake_ssh[2] == []


@pytest.mark.parametrize("confirm", [None, False, 1, "true"])
def test_rotating_agent_credentials_requires_explicit_boolean_confirmation(client, actors, fake_ssh, confirm):
    record = connect(client, actors).json()
    response = client.post("/api/v1/admin/hosts/" + record["host_id"] + "/credentials", headers=actors["admin"], json={"confirm": confirm})
    assert response.status_code == 422


def test_failed_authentication_creates_no_host_and_returns_no_secret(client, actors, fake_ssh, monkeypatch, caplog):
    ssh, manager, _, _ = fake_ssh

    def fail(*args):
        raise ssh.SSHError("ssh_auth_failed", 401)

    monkeypatch.setattr(ssh, "open_shell", fail)
    with Session() as s:
        before = s.scalar(select(func.count()).select_from(Host))
    response = connect(client, actors)
    assert response.status_code == 401 and response.json()["error"]["code"] == "ssh_auth_failed"
    assert PASSWORD not in response.text and PASSWORD not in caplog.text
    assert manager.sessions == {} and manager.reservations == {}
    with Session() as s:
        assert s.scalar(select(func.count()).select_from(Host)) == before


@pytest.mark.parametrize("port", [0, 65536, True, "2222", None, []])
def test_invalid_ports_are_rejected_before_network(client, actors, fake_ssh, port):
    response = connect(client, actors, port=port)
    assert response.status_code == 422
    assert fake_ssh[2] == []


@pytest.mark.parametrize("address", ["", " host.invalid", "-oProxyCommand=command", "host;command", "host\nother", "user@host", "https://host", "host/path", "host?option", "host%scope"])
def test_malformed_endpoint_cannot_become_a_command(client, actors, fake_ssh, address):
    response = connect(client, actors, address=address)
    assert response.status_code == 422
    assert fake_ssh[2] == []


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "100.100.100.200", "fd00:ec2::254", "::ffff:127.0.0.1", "255.255.255.255"])
def test_resolver_refuses_loopback_metadata_and_reserved_targets(monkeypatch, address):
    from backend.app import ssh_connections as ssh
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sockaddr = (address, 2222, 0, 0) if family == socket.AF_INET6 else (address, 2222)
    monkeypatch.setattr(ssh.socket, "getaddrinfo", lambda *a, **kw: [(family, socket.SOCK_STREAM, 6, "", sockaddr)])
    with pytest.raises(ssh.SSHError) as error:
        ssh.resolve_endpoint("fixture.example", 2222)
    assert error.value.code == "ssh_address_denied"


def test_mixed_dns_answers_cannot_hide_a_forbidden_destination(monkeypatch):
    from backend.app import ssh_connections as ssh
    choices = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, 2222)) for address in ["192.168.5.23", "127.0.0.1"]]
    monkeypatch.setattr(ssh.socket, "getaddrinfo", lambda *a, **kw: choices)
    with pytest.raises(ssh.SSHError):
        ssh.resolve_endpoint("fixture.example", 2222)


def test_socket_connects_only_the_numeric_address_from_one_dns_resolution(monkeypatch):
    from backend.app import ssh_connections as ssh
    queries, connected = [], []

    def resolve(address, port, **kwargs):
        queries.append((address, port))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.5.23", port))]

    class Socket:
        def settimeout(self, value):
            pass

        def connect(self, value):
            connected.append(value)

        def close(self):
            pass

    class Transport(FakeTransport):
        def __init__(self, sock, **kwargs):
            super().__init__()
            self.initial_kex_done = True
            self.session_id = b"fixture-kex-session"
            self.logger = logging.getLogger("fixture.ssh.transport")

        def start_client(self, event=None, timeout=None):
            if event is not None:
                event.set()

        def get_exception(self):
            return None

        def get_remote_server_key(self):
            return FakeKey()

        def set_log_channel(self, channel):
            self.logger = logging.getLogger(channel)

    monkeypatch.setattr(ssh.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(ssh.socket, "socket", lambda *a, **kw: Socket())
    monkeypatch.setattr(ssh.paramiko, "Transport", Transport)
    transport = ssh.open_transport("fixture.example", 2222)
    assert queries == [("fixture.example", 2222)]
    assert connected == [("192.168.5.23", 2222)]
    transport.close()


@pytest.mark.parametrize("failure", ["timeout_active", "inactive", "exception", "no_kex", "no_session_id", "no_host_key"])
def test_incomplete_ssh_negotiation_never_becomes_an_authenticated_connection(monkeypatch, failure):
    from backend.app import ssh_connections as ssh
    transports = []

    class Socket:
        def settimeout(self, value):
            pass

        def connect(self, value):
            pass

        def close(self):
            pass

    class Transport(FakeTransport):
        def __init__(self, sock, **kwargs):
            super().__init__()
            self.initial_kex_done = failure != "no_kex"
            self.session_id = None if failure == "no_session_id" else b"fixture-kex-session"
            self.logger = logging.getLogger("fixture.ssh.transport")
            transports.append(self)

        def start_client(self, event=None, timeout=None):
            # Paramiko may leave is_active() true after a negotiation timeout.
            # Simulate that without sleeping for the real ten-second deadline.
            assert event is not None
            if failure == "timeout_active":
                event.wait = lambda timeout: False
            else:
                event.set()

        def get_exception(self):
            return ssh.paramiko.SSHException("untrusted server text " + PASSWORD) if failure == "exception" else None

        def is_active(self):
            return failure != "inactive" and super().is_active()

        def get_remote_server_key(self):
            return None if failure == "no_host_key" else FakeKey()

        def set_log_channel(self, channel):
            self.logger = logging.getLogger(channel)

    monkeypatch.setattr(ssh, "resolve_endpoint", lambda *args: (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.5.23", 2222)))
    monkeypatch.setattr(ssh.socket, "socket", lambda *args: Socket())
    monkeypatch.setattr(ssh.paramiko, "Transport", Transport)
    with pytest.raises(ssh.SSHError) as error:
        ssh.open_transport("fixture.example", 2222)
    assert error.value.code == ("ssh_timeout" if failure == "timeout_active" else "ssh_connect_failed")
    assert error.value.status == (504 if failure == "timeout_active" else 502)
    assert PASSWORD not in repr(error.value)
    assert len(transports) == 1 and transports[0].closed


def test_untrusted_paramiko_transport_logs_do_not_reach_application_logs(monkeypatch, caplog):
    from backend.app import ssh_connections as ssh

    class Socket:
        def settimeout(self, value):
            pass

        def connect(self, value):
            pass

        def close(self):
            pass

    class Transport(FakeTransport):
        def __init__(self, sock, **kwargs):
            super().__init__()
            self.initial_kex_done = True
            self.session_id = b"fixture-kex-session"
            self.logger = logging.getLogger("fixture.ssh.transport")

        def start_client(self, event=None, timeout=None):
            self.logger.error("untrusted negotiation exception " + PASSWORD)
            event.set()

        def get_exception(self):
            return None

        def get_remote_server_key(self):
            return FakeKey()

        def set_log_channel(self, channel):
            self.logger = logging.getLogger(channel)

    monkeypatch.setattr(ssh, "resolve_endpoint", lambda *args: (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.5.23", 2222)))
    monkeypatch.setattr(ssh.socket, "socket", lambda *args: Socket())
    monkeypatch.setattr(ssh.paramiko, "Transport", Transport)
    transport = ssh.open_transport("fixture.example", 2222)
    assert PASSWORD not in caplog.text and "untrusted negotiation exception" not in caplog.text
    transport.close()


def test_server_key_is_checked_before_sending_any_password(monkeypatch):
    from backend.app import ssh_connections as ssh
    authenticated = []

    class Key:
        def asbytes(self):
            return b"fixture-server-key"

        def get_name(self):
            return "ssh-ed25519"

    transport = FakeTransport()
    transport.get_remote_server_key = lambda: Key()
    transport.auth_password = lambda *a, **kw: authenticated.append(a)
    monkeypatch.setattr(ssh, "open_transport", lambda *a: transport)
    with pytest.raises(ssh.SSHError) as error:
        ssh.open_shell("192.168.5.23", 2222, "fixture-user", PASSWORD, "SHA256:" + "A" * 43)
    assert error.value.code == "ssh_host_key_changed"
    assert authenticated == [] and transport.closed


def test_remote_auth_exception_is_converted_to_an_enum_without_password(monkeypatch):
    from backend.app import ssh_connections as ssh

    class Key:
        def asbytes(self):
            return b"fixture-server-key"

        def get_name(self):
            return "ssh-ed25519"

    def refuse(*args, **kwargs):
        raise ssh.paramiko.AuthenticationException("untrusted-server-error: " + PASSWORD)

    transport = FakeTransport()
    transport.get_remote_server_key = lambda: Key()
    transport.auth_password = refuse
    monkeypatch.setattr(ssh, "open_transport", lambda *args: transport)
    with pytest.raises(ssh.SSHError) as error:
        ssh.open_shell("192.168.5.23", 2222, "fixture-user", PASSWORD, FINGERPRINT)
    assert error.value.code == "ssh_auth_failed" and error.value.status == 401
    assert PASSWORD not in str(error.value) and PASSWORD not in repr(error.value)
    assert transport.closed


def test_cancelled_connection_discards_late_shell_without_releasing_an_occupied_slot(monkeypatch):
    from backend.app import ssh_connections as ssh
    entered, finish = threading.Event(), threading.Event()
    slots = threading.BoundedSemaphore(1)
    handle = ssh.SSHHandle(FakeTransport(), FakeChannel(), FINGERPRINT, "ssh-ed25519")

    def delayed_shell():
        entered.set()
        assert finish.wait(3), "fixture network operation was not released"
        return handle

    async def scenario():
        task = asyncio.create_task(ssh.network_operation(delayed_shell))
        deadline = time.monotonic() + 2
        while not entered.is_set():
            assert time.monotonic() < deadline
            await asyncio.sleep(0.005)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert not slots.acquire(blocking=False)
        finish.set()
        while not handle.transport.closed:
            assert time.monotonic() < deadline
            await asyncio.sleep(0.005)
        assert handle.channel.closed
        assert slots.acquire(blocking=False)
        slots.release()

    with ThreadPoolExecutor(max_workers=1) as pool:
        monkeypatch.setattr(ssh, "_operations", pool)
        monkeypatch.setattr(ssh, "_operation_slots", slots)
        try:
            asyncio.run(scenario())
        finally:
            finish.set()


@pytest.mark.parametrize("expired_by", ["idle", "maximum_age"])
def test_expired_sessions_release_shell_and_capacity(fake_ssh, expired_by):
    ssh, manager, _, _ = fake_ssh
    reservation = manager.reserve("fixture-owner")
    handle = ssh.SSHHandle(FakeTransport(), FakeChannel(), FINGERPRINT, "ssh-ed25519")
    session = manager.commit(reservation, handle, "fixture-host", "fixture-auth-digest")
    if expired_by == "idle":
        session.touched = time.monotonic() - manager.IDLE_SECONDS - 1
    else:
        session.created = time.monotonic() - manager.MAX_SECONDS - 1
    manager.reap()
    assert manager.sessions == {} and handle.channel.closed and handle.transport.closed
    assert manager.reserve("fixture-owner")


def test_global_reservations_are_bounded_and_release_restores_capacity(fake_ssh):
    _, manager, _, _ = fake_ssh
    reservations = [manager.reserve("owner-" + str(index // 2)) for index in range(8)]
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as error:
        manager.reserve("another-owner")
    assert error.value.status_code == 429
    manager.release(reservations.pop())
    assert manager.reserve("another-owner")
    for reservation in reservations:
        manager.release(reservation)


def test_terminal_session_has_one_attachment_and_logout_closes_it(client, actors, fake_ssh):
    ssh, manager, _, handles = fake_ssh
    record = connect(client, actors).json()
    auth = digest(actors["admin"]["Authorization"].removeprefix("Bearer "))
    manager.attach(record["session_id"], actors["admin_id"], auth)
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as error:
        manager.attach(record["session_id"], actors["admin_id"], auth)
    assert error.value.status_code == 409
    # Application logout must close even a created-but-unattached terminal.
    assert client.delete("/api/v1/auth/session", headers=actors["admin"]).status_code == 200
    assert handles[0].transport.closed and handles[0].channel.closed
    assert record["session_id"] not in manager.sessions


@pytest.mark.parametrize("frame", [
    {"type": "input", "data": {}}, {"type": "input", "data": "x" * 8193},
    {"type": "resize", "cols": True, "rows": 24}, {"type": "resize", "cols": 100, "rows": 0},
    {"type": "unknown"}, {"type": "input", "data": "fixture", "command": "not-permitted-field"},
])
def test_invalid_terminal_frames_close_only_their_session(client, actors, fake_ssh, frame):
    record = connect(client, actors).json()
    handle = fake_ssh[3][0]
    with client.websocket_connect(PREFIX + "/sessions/" + record["session_id"] + "/terminal",
                                  headers={**actors["admin"], "Origin": ORIGIN}) as ws:
        assert ws.receive_json()["type"] == "output"
        ws.send_json(frame)
        closed = ws.receive_json()
        assert closed["type"] == "closed" and closed["reason"] in ["ssh_protocol_invalid", "ssh_input_rate_exceeded"]
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    assert handle.channel.closed and handle.transport.closed


@pytest.fixture(autouse=True)
def vault_environment(monkeypatch, tmp_path):
    from backend.app import ssh_vault
    monkeypatch.setattr(ssh_vault, "ROOT", tmp_path)
    monkeypatch.setattr(ssh_vault, "DEFAULT_KEY_FILE", tmp_path / ".local/ssh-vault.key")
    monkeypatch.delenv("SSH_VAULT_KEY_FILE", raising=False)
    key = Fernet.generate_key()
    monkeypatch.setenv("SSH_VAULT_KEY", key.decode())
    return ssh_vault, key, tmp_path


def saved_body(original, host_id):
    return {**{k: v for k, v in original.items() if k not in ["password", "remember"]},
            "host_id": host_id, "use_saved_credential": True}


def saved_ciphertext(host_id, owner_id):
    from backend.app.domain.models import SSHSavedCredential
    with Session() as s:
        row = s.get(SSHSavedCredential, (host_id, owner_id))
        return row.ciphertext if row else None


def test_remembered_password_is_encrypted_and_reconnects_without_browser_password(client, actors, fake_ssh, vault_environment, caplog):
    original = connection_body(remember=True)
    response = client.post(PREFIX + "/connections", headers=actors["admin"], json=original)
    assert response.status_code == 200 and response.json()["credential_saved"] is True
    record = response.json()
    ciphertext = saved_ciphertext(record["host_id"], actors["admin_id"])
    assert isinstance(ciphertext, str) and len(ciphertext) > 80 and PASSWORD not in ciphertext
    assert PASSWORD not in response.text and ciphertext not in response.text
    row = host_row(client, actors["admin"], record["host_id"])
    assert row["ssh"]["credential_saved"] is True and row["mode"] == "not_reported"
    assert PASSWORD not in json.dumps(row) and ciphertext not in json.dumps(row)
    with Session() as s:
        host = s.get(Host, record["host_id"])
        assert host.heartbeat == {} and int(host.last_seen) == 0
        audits = list(s.scalars(select(AuditLog.payload)))
    assert PASSWORD not in json.dumps(audits) and ciphertext not in json.dumps(audits)
    client.delete(PREFIX + "/sessions/" + record["session_id"], headers=actors["admin"])
    # Saved ownership is per account, allowing a new authenticated login to use
    # it; terminal access remains bound to that specific new login session.
    new_login = extra_admin(actors["admin_id"])
    reconnected = client.post(PREFIX + "/connections", headers=new_login, json=saved_body(original, record["host_id"]))
    assert reconnected.status_code == 200 and reconnected.json()["host_id"] == record["host_id"]
    assert fake_ssh[2][-1]["password"] == PASSWORD
    assert PASSWORD not in reconnected.text and PASSWORD not in caplog.text and ciphertext not in caplog.text


def test_saved_credential_is_not_exposed_used_or_deleted_by_another_account(client, actors, fake_ssh, vault_environment):
    original = connection_body(remember=True)
    record = client.post(PREFIX + "/connections", headers=actors["admin"], json=original).json()
    ciphertext = saved_ciphertext(record["host_id"], actors["admin_id"])
    client.delete(PREFIX + "/sessions/" + record["session_id"], headers=actors["admin"])
    other = extra_admin()
    assert not host_row(client, other, record["host_id"])["ssh"]["credential_saved"]
    assert not host_row(client, actors["viewer"], record["host_id"])["ssh"].get("credential_saved", False)
    calls = len(fake_ssh[2])
    attempted = client.post(PREFIX + "/connections", headers=other, json=saved_body(original, record["host_id"]))
    assert attempted.status_code == 409 and attempted.json()["error"]["code"] == "ssh_saved_credential_missing"
    assert len(fake_ssh[2]) == calls and PASSWORD not in attempted.text and ciphertext not in attempted.text
    # Forgetting is intentionally idempotent and targets only the caller's row.
    deleted = client.delete(PREFIX + "/hosts/" + record["host_id"] + "/credential", headers=other)
    assert deleted.status_code == 200
    assert saved_ciphertext(record["host_id"], actors["admin_id"]) == ciphertext


def test_forgetting_saved_password_closes_owned_shells_and_requires_password_again(client, actors, fake_ssh, vault_environment):
    original = connection_body(remember=True)
    record = client.post(PREFIX + "/connections", headers=actors["admin"], json=original).json()
    url = PREFIX + "/hosts/" + record["host_id"] + "/credential"
    assert client.delete(url, headers=actors["viewer"]).status_code == 403
    assert saved_ciphertext(record["host_id"], actors["admin_id"])
    assert client.delete(url, headers=actors["admin"]).status_code == 200
    assert client.delete(url, headers=actors["admin"]).status_code == 200
    assert saved_ciphertext(record["host_id"], actors["admin_id"]) is None
    assert fake_ssh[3][0].transport.closed and fake_ssh[3][0].channel.closed
    assert not host_row(client, actors["admin"], record["host_id"])["ssh"]["credential_saved"]
    calls = len(fake_ssh[2])
    response = client.post(PREFIX + "/connections", headers=actors["admin"], json=saved_body(original, record["host_id"]))
    assert response.status_code == 409 and response.json()["error"]["code"] == "ssh_saved_credential_missing"
    assert len(fake_ssh[2]) == calls
    manual = client.post(PREFIX + "/connections", headers=actors["admin"], json={**original, "host_id": record["host_id"], "remember": False})
    assert manual.status_code == 200 and saved_ciphertext(record["host_id"], actors["admin_id"]) is None


def test_failed_remember_auth_does_not_overwrite_previous_ciphertext(client, actors, fake_ssh, vault_environment, monkeypatch):
    original = connection_body(remember=True)
    record = client.post(PREFIX + "/connections", headers=actors["admin"], json=original).json()
    client.delete(PREFIX + "/sessions/" + record["session_id"], headers=actors["admin"])
    previous = saved_ciphertext(record["host_id"], actors["admin_id"])
    ssh = fake_ssh[0]

    def fail(*args):
        raise ssh.SSHError("ssh_auth_failed", 401)

    monkeypatch.setattr(ssh, "open_shell", fail)
    attempted = client.post(PREFIX + "/connections", headers=actors["admin"], json={**original, "host_id": record["host_id"], "password": "fixture-only-wrong-new-password"})
    assert attempted.status_code == 401
    assert saved_ciphertext(record["host_id"], actors["admin_id"]) == previous


def test_saved_password_rejected_by_server_is_reported_without_overwriting_it(client, actors, fake_ssh, vault_environment, monkeypatch):
    original = connection_body(remember=True)
    record = client.post(PREFIX + "/connections", headers=actors["admin"], json=original).json()
    client.delete(PREFIX + "/sessions/" + record["session_id"], headers=actors["admin"])
    previous = saved_ciphertext(record["host_id"], actors["admin_id"])
    ssh = fake_ssh[0]

    def fail(*args):
        raise ssh.SSHError("ssh_auth_failed", 401)

    monkeypatch.setattr(ssh, "open_shell", fail)
    response = client.post(PREFIX + "/connections", headers=actors["admin"], json=saved_body(original, record["host_id"]))
    assert response.status_code == 401 and response.json()["error"]["code"] == "ssh_saved_auth_failed"
    assert PASSWORD not in response.text and previous not in response.text
    assert saved_ciphertext(record["host_id"], actors["admin_id"]) == previous


def test_forgetting_password_during_saved_login_cannot_resurrect_a_terminal(client, actors, fake_ssh, vault_environment, monkeypatch):
    original = connection_body(remember=True)
    record = client.post(PREFIX + "/connections", headers=actors["admin"], json=original).json()
    client.delete(PREFIX + "/sessions/" + record["session_id"], headers=actors["admin"])
    ssh = fake_ssh[0]
    entered, finish = threading.Event(), threading.Event()
    late_handle = ssh.SSHHandle(FakeTransport(), FakeChannel(), FINGERPRINT, "ssh-ed25519")

    def delayed_auth(*args):
        entered.set()
        assert finish.wait(10), "Fixture authentication was not released"
        return late_handle

    monkeypatch.setattr(ssh, "open_shell", delayed_auth)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(client.post, PREFIX + "/connections", headers=actors["admin"], json=saved_body(original, record["host_id"]))
        try:
            assert entered.wait(5), "Fixture saved authentication was not started"
            assert client.delete(PREFIX + "/hosts/" + record["host_id"] + "/credential", headers=actors["admin"]).status_code == 200
        finally:
            finish.set()
        response = future.result(timeout=5)
    assert response.status_code == 409 and response.json()["error"]["code"] == "ssh_saved_credential_changed"
    assert saved_ciphertext(record["host_id"], actors["admin_id"]) is None
    assert late_handle.transport.closed and late_handle.channel.closed
    assert not any(s.host_id == record["host_id"] for s in fake_ssh[1].sessions.values())


@pytest.mark.parametrize("damage", ["changed_key", "missing_key", "ciphertext_tamper", "row_swap", "changed_profile"])
def test_invalid_saved_credential_fails_before_network_without_repair_or_plaintext(client, actors, fake_ssh, vault_environment, monkeypatch, damage):
    from backend.app.domain.models import SSHHost, SSHSavedCredential
    original = connection_body(remember=True)
    record = client.post(PREFIX + "/connections", headers=actors["admin"], json=original).json()
    client.delete(PREFIX + "/sessions/" + record["session_id"], headers=actors["admin"])
    previous = saved_ciphertext(record["host_id"], actors["admin_id"])
    request_body = saved_body(original, record["host_id"])
    if damage == "changed_key":
        monkeypatch.setenv("SSH_VAULT_KEY", Fernet.generate_key().decode())
    elif damage == "missing_key":
        monkeypatch.delenv("SSH_VAULT_KEY")
    else:
        with Session.begin() as s:
            stored = s.get(SSHSavedCredential, (record["host_id"], actors["admin_id"]))
            if damage == "ciphertext_tamper":
                stored.ciphertext = previous[:-10] + "tampered"
            elif damage == "row_swap":
                other_host = Host(name="vault-row-swap-fixture")
                s.add(other_host)
                s.flush()
                s.add(SSHHost(host_id=other_host.id, address=original["address"], port=original["port"], username=original["username"], fingerprint=FINGERPRINT))
                s.add(SSHSavedCredential(host_id=other_host.id, owner_id=actors["admin_id"], ciphertext=previous))
                request_body["host_id"] = other_host.id
            else:
                s.get(SSHHost, record["host_id"]).port = 22
                request_body["port"] = 22
    calls = len(fake_ssh[2])
    response = client.post(PREFIX + "/connections", headers=actors["admin"], json=request_body)
    assert response.status_code == (503 if damage == "missing_key" else 409)
    expected = "ssh_vault_unavailable" if damage == "missing_key" else "ssh_saved_credential_invalid"
    assert response.json()["error"]["code"] == expected
    assert len(fake_ssh[2]) == calls
    assert PASSWORD not in response.text and previous not in response.text
    assert not (vault_environment[2] / ".local/ssh-vault.key").exists()
    if damage in ["changed_key", "missing_key", "row_swap", "changed_profile"]:
        assert saved_ciphertext(record["host_id"], actors["admin_id"]) == previous


def test_missing_key_blocks_remember_without_host_or_key_creation(client, actors, fake_ssh, vault_environment, monkeypatch):
    monkeypatch.delenv("SSH_VAULT_KEY")
    with Session() as s:
        before = s.scalar(select(func.count()).select_from(Host))
    response = connect(client, actors, remember=True)
    assert response.status_code == 503 and response.json()["error"]["code"] == "ssh_vault_unavailable"
    assert fake_ssh[2] == [] and fake_ssh[1].sessions == {}
    assert not (vault_environment[2] / ".local").exists()
    with Session() as s:
        assert s.scalar(select(func.count()).select_from(Host)) == before


def test_manual_password_without_remember_does_not_load_the_vault(client, actors, fake_ssh, vault_environment, monkeypatch):
    vault = vault_environment[0]

    def unexpected_key_read():
        pytest.fail("Manual password login unexpectedly loaded a vault key")

    monkeypatch.setattr(vault, "load_cipher", unexpected_key_read)
    assert connect(client, actors).status_code == 200


@pytest.mark.parametrize("field,value", [("remember", "true"), ("remember", 1), ("use_saved_credential", "true"), ("use_saved_credential", 1)])
def test_saved_credential_flags_require_boolean_values(client, actors, fake_ssh, field, value):
    response = connect(client, actors, **{field: value})
    assert response.status_code == 422 and fake_ssh[2] == []


def test_upgrade_0003_preserves_ssh_profiles_and_adds_empty_saved_credential_table():
    """Migrate a separate disposable database containing an existing SSH host."""
    root = Path(__file__).resolve().parents[2]
    url = engine.url
    database = "hostsec_vault_upgrade_" + uuid.uuid4().hex
    maintenance = url.set(drivername="postgresql", database="postgres").render_as_string(hide_password=False)
    source = url.set(drivername="postgresql", database=database).render_as_string(hide_password=False)
    env = {**os.environ, "DATABASE_URL": url.set(database=database).render_as_string(hide_password=False)}
    commands = []
    host_id, owner_id = str(uuid.uuid4()), str(uuid.uuid4())

    def migrate(revision):
        command = [sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "upgrade", revision]
        result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
        commands.append({"command": command, "exit_code": result.returncode, "environment_variable_names": ["DATABASE_URL"]})
        assert result.returncode == 0, "Isolated vault migration failed; connection credentials omitted"

    with psycopg.connect(maintenance, autocommit=True) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database)))
    try:
        migrate("0003")
        with psycopg.connect(source) as c:
            c.execute("INSERT INTO hosts(id,name,heartbeat,last_seen) VALUES (%s,'existing-ssh-fixture','{}',0)", (host_id,))
            c.execute("INSERT INTO users(id,username,password_hash,role,disabled) VALUES (%s,'existing-vault-owner','fixture-hash','admin',false)", (owner_id,))
            c.execute("INSERT INTO ssh_hosts(host_id,address,port,username,fingerprint,created_at) VALUES (%s,'192.168.5.23',2222,'fixture-user',%s,1)", (host_id, FINGERPRINT))
        migrate("0004")
        with psycopg.connect(source) as c:
            assert c.execute("SELECT version_num FROM alembic_version").fetchone()[0] == "0004"
            assert c.execute("SELECT address,port,username,fingerprint,created_at FROM ssh_hosts WHERE host_id=%s", (host_id,)).fetchone() == ("192.168.5.23", 2222, "fixture-user", FINGERPRINT, 1)
            assert c.execute("SELECT heartbeat,last_seen FROM hosts WHERE id=%s", (host_id,)).fetchone() == ({}, 0)
            assert c.execute("SELECT count(*) FROM ssh_saved_credentials").fetchone()[0] == 0
            assert c.execute("SELECT id FROM users WHERE id=%s", (owner_id,)).fetchone()[0] == owner_id
        if os.getenv("EVIDENCE_DIR"):
            (Path(os.environ["EVIDENCE_DIR"]) / "ssh-vault-migration.json").write_text(json.dumps({"database": "separate disposable UUID database", "path": "0003 -> 0004", "commands": commands, "preserved": ["ssh_endpoint", "fingerprint", "host_identity", "empty_heartbeat", "owner_account"], "saved_credentials": "empty; no inferred or plaintext credentials"}, indent=2), encoding="utf-8")
    finally:
        with psycopg.connect(maintenance, autocommit=True) as c:
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(database)))

