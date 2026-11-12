"""Bounded reverse-link fixtures; never load real saved credentials or hosts."""
import json
from pathlib import Path
import socket
import sys
import threading
import time
from types import SimpleNamespace
import uuid

import paramiko
import pytest

from scripts import cloud_link as link


def config(tmp_path):
    return link.Config(str(uuid.uuid4()), str(uuid.uuid4()), "127.0.0.1", 18443, 18443, tmp_path / "state.json")


def credentials(cfg):
    return link.Credentials(cfg.host_id, cfg.owner_id, "192.168.5.23", 2222,
                            "fixture-user", "SHA256:fixture-key", "fixture-private-password", "fixture-revision")


def eventually(predicate):
    deadline = time.monotonic() + 2
    while not predicate():
        assert time.monotonic() < deadline, "fixture worker did not finish"
        time.sleep(0.005)


@pytest.fixture
def private_config(tmp_path, monkeypatch):
    root = tmp_path / "repo"
    private = root / ".local"
    private.mkdir(parents=True)
    monkeypatch.setattr(link, "ROOT", root)
    body = {"host_id": str(uuid.uuid4()), "owner_id": str(uuid.uuid4()),
            "local_tls_host": "127.0.0.1", "local_tls_port": 18443, "remote_bind_port": 18443}
    path = private / "cloud-link.json"
    return path, body


def test_private_config_accepts_loopback_and_does_not_need_any_secret(private_config):
    path, body = private_config
    path.write_text(json.dumps(body), encoding="utf-8")
    cfg = link.read_config(path)
    assert cfg.local_tls_host == "127.0.0.1"
    assert cfg.state_file == path.with_name("cloud-link.state.json")


@pytest.mark.parametrize("change", [
    {"local_tls_host": "0.0.0.0"}, {"local_tls_host": "192.168.5.23"},
    {"local_tls_host": "localhost"}, {"local_tls_port": True}, {"remote_bind_port": 0},
    {"remote_bind_host": "0.0.0.0"}, {"password": "fixture-must-not-be-configured"},
])
def test_rejects_public_destinations_dynamic_binds_and_config_secrets(private_config, change):
    path, body = private_config
    body.update(change)
    path.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(link.LinkError):
        link.read_config(path)


def test_private_path_cannot_escape_with_parent_segments(private_config):
    path, _ = private_config
    with pytest.raises(link.LinkError):
        link.private_path(path.parent / ".." / "public-state.json")


def test_private_path_rejects_external_state(private_config):
    path, body = private_config
    body["state_file"] = str(path.parent.parent / "state.json")
    path.write_text(json.dumps(body), encoding="utf-8")
    with pytest.raises(link.LinkError):
        link.read_config(path)


class FakeTransport:
    def __init__(self):
        self.closed = False
        self.auth_calls = []
        self.binds = []
        self.active = True
        self.auth_handler = SimpleNamespace(password="fixture-private-password")

    def close(self):
        self.closed = True

    def is_active(self):
        return self.active and not self.closed

    def is_authenticated(self):
        return True

    def get_remote_server_key(self):
        return "fixture-key"

    def auth_password(self, username, password, fallback):
        self.auth_calls.append((username, password, fallback))

    def set_keepalive(self, seconds):
        self.keepalive = seconds

    def request_port_forward(self, host, port, handler):
        self.binds.append((host, port))
        self.handler = handler
        return port


@pytest.fixture
def fake_connection(monkeypatch):
    class SSHError(Exception):
        def __init__(self, code):
            self.code = code
    transport = FakeTransport()
    module = SimpleNamespace(open_transport=lambda *a: transport, fingerprint=lambda key: "SHA256:" + key,
                             SSHError=SSHError, close_transport=link.quiet_close)
    monkeypatch.setitem(sys.modules, "backend.app.ssh_connections", module)
    return transport


def test_remote_forward_is_pinned_authenticated_and_loopback_only(tmp_path, fake_connection):
    cfg = config(tmp_path)
    cred = credentials(cfg)
    handler = lambda *a: None
    result = link.connect_forward(cred, cfg, handler)
    assert result is fake_connection
    assert fake_connection.binds == [("127.0.0.1", 18443)]
    assert fake_connection.keepalive == 20 and fake_connection.handler is handler
    assert fake_connection.auth_calls == [("fixture-user", "fixture-private-password", False)]
    assert fake_connection.auth_handler.password is None and cred.password == ""
    assert "fixture-private-password" not in repr(cred)


def test_changed_key_never_receives_saved_password(tmp_path, fake_connection):
    cfg = config(tmp_path)
    cred = credentials(cfg)
    cred.fingerprint = "SHA256:different-key"
    with pytest.raises(link.LinkError) as error:
        link.connect_forward(cred, cfg, lambda *a: None)
    assert error.value.code == "ssh_host_key_changed" and not error.value.retryable
    assert fake_connection.auth_calls == [] and fake_connection.closed and cred.password == ""


def test_invalid_saved_password_is_fatal_and_closes_transport(tmp_path, fake_connection):
    cfg = config(tmp_path)
    def fail(*a, **kw):
        raise paramiko.AuthenticationException("fixture-private-password")
    fake_connection.auth_password = fail
    with pytest.raises(link.LinkError) as error:
        link.connect_forward(credentials(cfg), cfg, lambda *a: None)
    assert error.value.code == "ssh_saved_auth_failed" and not error.value.retryable
    assert "fixture-private-password" not in repr(error.value) and fake_connection.closed


def test_forward_denial_closes_connection_without_retrying_password(tmp_path, fake_connection):
    cfg = config(tmp_path)
    def deny(*a, **kw):
        raise paramiko.SSHException("fixture-private-password")
    fake_connection.request_port_forward = deny
    with pytest.raises(link.LinkError) as error:
        link.connect_forward(credentials(cfg), cfg, lambda *a: None)
    assert error.value.code == "ssh_forward_denied" and not error.value.retryable
    assert fake_connection.closed


class FastStop:
    def __init__(self):
        self.flag = False
    def is_set(self):
        return self.flag
    def set(self):
        self.flag = True
    def wait(self, timeout):
        return self.flag


def test_network_retries_are_bounded_and_each_failed_transport_is_closed(tmp_path):
    cfg = config(tmp_path)
    transports, reports = [], []
    def connect(*a):
        t = FakeTransport()
        t.active = False
        transports.append(t)
        return t
    runner = link.Runner(cfg, loader=lambda cfg: credentials(cfg), checker=lambda c: None,
                         connector=connect, reporter=lambda *args: reports.append(args))
    runner.stop = FastStop()
    assert runner.run() == 3
    assert len(transports) == link.MAX_ATTEMPTS and all(t.closed for t in transports)
    assert reports[-1][0:2] == ("blocked", "ssh_disconnected")


@pytest.mark.parametrize("reason", ["ssh_host_key_changed", "ssh_saved_auth_failed", "ssh_saved_credential_missing"])
def test_identity_failure_never_enters_retry_loop(tmp_path, reason):
    cfg = config(tmp_path)
    calls, reports = [], []
    def fail(*a):
        calls.append(True)
        raise link.LinkError(reason)
    runner = link.Runner(cfg, loader=lambda cfg: credentials(cfg), checker=lambda c: None,
                         connector=fail, reporter=lambda *args: reports.append(args))
    runner.stop = FastStop()
    assert runner.run() == 3 and len(calls) == 1
    assert reports[-1][0:2] == ("blocked", reason)


def test_setup_timeout_closes_late_transport_instead_of_starting_more_workers(tmp_path, monkeypatch):
    cfg, finished, transport = config(tmp_path), threading.Event(), FakeTransport()
    def connect(*a):
        assert finished.wait(2)
        return transport
    monkeypatch.setattr(link, "SETUP_SECONDS", 0.01)
    runner = link.Runner(cfg, connector=connect, reporter=lambda *a: None)
    bridge = link.Bridge(cfg)
    try:
        with pytest.raises(link.LinkError) as error:
            runner.setup(credentials(cfg), bridge)
        assert error.value.code == "cloud_link_setup_timeout" and not error.value.retryable
    finally:
        finished.set()
        bridge.close()
    eventually(lambda: transport.closed)


def test_stopping_runner_closes_transport_and_marks_stopped(tmp_path):
    cfg, transport, reports = config(tmp_path), FakeTransport(), []
    def report(*args):
        reports.append(args)
        if args[0] == "forwarding":
            runner.stop.set()
    runner = link.Runner(cfg, loader=lambda cfg: credentials(cfg), checker=lambda c: None,
                         connector=lambda *a: transport, reporter=report)
    assert runner.run() == 0 and transport.closed
    assert reports[-1][0] == "stopped"


class SocketChannel:
    def __init__(self, connection):
        self.connection = connection
        self.closed = False
    def fileno(self):
        return self.connection.fileno()
    def recv(self, count):
        return self.connection.recv(count)
    def send(self, data):
        return self.connection.send(data)
    def send_ready(self):
        return True
    def settimeout(self, timeout):
        self.connection.settimeout(timeout)
    def shutdown_write(self):
        self.connection.shutdown(socket.SHUT_WR)
    def close(self):
        self.closed = True
        self.connection.close()


def test_bridge_preserves_bidirectional_bytes_and_half_close(tmp_path):
    cfg = config(tmp_path)
    channel_socket, remote_peer = socket.socketpair()
    local_socket, local_peer = socket.socketpair()
    remote_peer.settimeout(2)
    local_peer.settimeout(2)
    channel = SocketChannel(channel_socket)
    bridge = link.Bridge(cfg, socket_factory=lambda *a, **k: local_socket)
    try:
        bridge.offer(channel, ("127.0.0.1", 33000), ("127.0.0.1", 18443))
        remote_peer.sendall(b"fixture-TLS-request")
        assert local_peer.recv(4096) == b"fixture-TLS-request"
        remote_peer.shutdown(socket.SHUT_WR)
        assert local_peer.recv(1) == b""
        local_peer.sendall(b"fixture-TLS-response")
        local_peer.shutdown(socket.SHUT_WR)
        assert remote_peer.recv(4096) == b"fixture-TLS-response"
        assert remote_peer.recv(1) == b""
        eventually(lambda: not bridge.workers)
        assert bridge.snapshot()["bytes_to_local"] == len(b"fixture-TLS-request")
        assert bridge.snapshot()["bytes_to_remote"] == len(b"fixture-TLS-response")
    finally:
        bridge.close()
        remote_peer.close()
        local_peer.close()
    assert channel.closed


@pytest.mark.parametrize("origin,destination", [
    (("192.168.5.23", 3333), ("127.0.0.1", 18443)),
    (("127.0.0.1", 3333), ("0.0.0.0", 18443)),
    (("127.0.0.1", 3333), ("127.0.0.1", 8443)),
])
def test_non_loopback_or_unexpected_forwarded_channels_are_rejected(tmp_path, origin, destination):
    channel = SimpleNamespace(close=lambda: closed.append(True))
    closed = []
    bridge = link.Bridge(config(tmp_path))
    bridge.offer(channel, origin, destination)
    assert closed == [True] and bridge.snapshot()["rejected_channels"] == 1
    assert not bridge.workers


def test_local_connection_failure_releases_worker_channel_and_capacity(tmp_path):
    def fail(*a, **kw):
        raise OSError("fixture-must-not-be-logged")
    channel = SocketChannel(socket.socket())
    bridge = link.Bridge(config(tmp_path), socket_factory=fail)
    bridge.offer(channel, ("127.0.0.1", 3333), ("127.0.0.1", 18443))
    eventually(lambda: not bridge.workers)
    assert channel.closed and not bridge.resources and bridge.snapshot()["failed_channels"] == 1
    bridge.close()


def test_channel_limit_does_not_queue_unbounded_workers(tmp_path, monkeypatch):
    monkeypatch.setattr(link, "MAX_CHANNELS", 1)
    gate = threading.Event()
    bridge = link.Bridge(config(tmp_path))
    bridge.pump = lambda c: gate.wait(2)
    first, second = SocketChannel(socket.socket()), SocketChannel(socket.socket())
    try:
        bridge.offer(first, ("127.0.0.1", 3333), ("127.0.0.1", 18443))
        bridge.offer(second, ("127.0.0.1", 3334), ("127.0.0.1", 18443))
        assert len(bridge.workers) == 1 and second.closed
    finally:
        gate.set()
        bridge.close()


def test_reporter_writes_only_safe_health_fields(private_config, capsys):
    path, body = private_config
    path.write_text(json.dumps(body), encoding="utf-8")
    cfg = link.read_config(path)
    link.Reporter(cfg)("blocked", "ssh_saved_auth_failed", 1)
    saved = cfg.state_file.read_text(encoding="utf-8")
    assert json.loads(saved)["remote_bind_host"] == "127.0.0.1"
    assert "password" not in saved and "ciphertext" not in saved
    assert "fixture-private-password" not in capsys.readouterr().out
