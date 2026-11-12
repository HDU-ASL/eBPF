import json
import os
import signal
import subprocess
import sys
from types import SimpleNamespace

import pytest

from scripts import dev


def runtime(root, url):
    (root / ".local").mkdir()
    (root / ".local/runtime.json").write_text(json.dumps({"database_url": url}), encoding="utf-8")


@pytest.mark.parametrize("url", [
    "postgresql+psycopg://hostsec:test-only@remote-manager:55432/hostsec",
    "postgresql+psycopg://hostsec:test-only@127.0.0.1:5432/hostsec",
    "postgresql+psycopg://hostsec:test-only@127.0.0.1:55432/production",
    "postgresql+psycopg://hostsec:test-only@127.0.0.1:55432/hostsec?host=remote-manager",
    "postgresql+psycopg://hostsec:test-only@127.0.0.1:55432/hostsec?port=5432",
    "postgresql+psycopg://hostsec:test-only@127.0.0.1:55432/hostsec?dbname=production",
    "postgresql+psycopg://hostsec:test-only@127.0.0.1:55432/hostsec?user=other-owner",
    "postgresql://hostsec:test-only@127.0.0.1:55432/hostsec",
])
def test_dev_rejects_runtime_configuration_pointing_to_unowned_database(tmp_path, url):
    runtime(tmp_path, url)
    with pytest.raises(ValueError, match="project_local"):
        dev.local_database_url(tmp_path)


@pytest.mark.parametrize("child_exited", [False, True])
def test_dev_uses_explicit_local_url_and_owned_process_readiness(tmp_path, monkeypatch, child_exited):
    url = "postgresql+psycopg://hostsec:test-only@127.0.0.1:55432/hostsec"
    runtime(tmp_path, url)
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://user:unrelated-placeholder@remote-manager/production")
    for name in dev.PG_ROUTING_ENV:
        monkeypatch.setenv(name, "fixture-routing-override")
    class Connection:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def connect_ex(self, endpoint): return 1
    monkeypatch.setattr(dev.socket, "socket", Connection)
    checked = []
    def run(command, **kwargs):
        binding = kwargs["env"].get("DATABASE_URL")
        checked.append(binding is None if command[-1] == "scripts/localdb.py" else binding == url)
        checked.append(not any(name in kwargs["env"] for name in dev.PG_ROUTING_ENV))
        return type("Result", (), {"returncode": 0})()
    monkeypatch.setattr(dev.subprocess, "run", run)
    children = iter(range(10001, 10005))
    monkeypatch.setattr(dev.subprocess, "Popen", lambda *a, **kw: type("Child", (), {"pid": next(children), "poll": lambda self: 1 if child_exited else None})())
    monkeypatch.setattr(dev, "process_identity", lambda pid: {"kind": "test_creation", "value": str(pid)})
    monkeypatch.setattr(dev.httpx, "get", lambda *a, **kw: type("Response", (), {"status_code": 200})())
    if child_exited:
        with pytest.raises(RuntimeError, match="process exited"):
            dev.start(tmp_path)
    else:
        assert dev.start(tmp_path)["status"] == "pass"
    assert checked and all(checked)
    assert "remote-manager" in os.environ["DATABASE_URL"]
    assert all(os.environ[name] == "fixture-routing-override" for name in dev.PG_ROUTING_ENV)
    rows = json.loads((tmp_path / ".local/dev/pids.json").read_text(encoding="utf-8"))
    assert len(rows) == 4 and all(row["identity"] for row in rows)


def test_pid_reuse_never_terminates_a_different_process():
    stopped = []
    row = {"pid": 12345, "identity": {"kind": "test_creation", "value": "first"}}
    outcome = dev.stop_record(row, identify=lambda pid: {"kind": "test_creation", "value": "second"}, terminate=stopped.append)
    assert outcome == "pid_reused_original_exited" and stopped == []


def test_legacy_pid_record_is_preserved_for_manual_verification(tmp_path, monkeypatch):
    folder = tmp_path / ".local/dev"
    folder.mkdir(parents=True)
    state = folder / "pids.json"
    original = [{"name": "legacy-worker", "pid": 12345}]
    state.write_text(json.dumps(original), encoding="utf-8")
    monkeypatch.setattr(dev, "process_identity", lambda pid: {"kind": "test_creation", "value": "unknown-original"})
    monkeypatch.setattr(dev, "terminate_process", lambda row: pytest.fail("legacy identity cannot authorize a stop"))
    result = dev.stop(tmp_path)
    assert result["status"] == "blocked"
    assert "verify those processes manually" in result["recovery"]
    assert json.loads(state.read_text(encoding="utf-8")) == original


def test_only_matching_creation_identity_authorizes_stop():
    stopped = []
    identity = {"kind": "test_creation", "value": "original"}
    row = {"pid": 12345, "identity": identity}
    assert dev.stop_record(row, identify=lambda pid: identity, terminate=stopped.append) == "stop_requested"
    assert stopped == [row]


def test_temporary_child_has_a_stable_creation_identity_and_is_not_stopped_for_stale_record():
    child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    try:
        actual = dev.process_identity(child.pid)
        assert actual and dev.process_identity(child.pid) == actual
        stale = {"pid": child.pid, "identity": actual | {"value": "a-different-creation-instance"}}
        assert dev.stop_record(stale, terminate=lambda row: pytest.fail("a stale record must not stop the child")) == "pid_reused_original_exited"
        assert child.poll() is None
    finally:
        child.terminate()
        child.wait(timeout=5)
    assert dev.process_identity(child.pid) is None


def test_unix_stop_uses_pidfds_and_closes_them_without_signalling_reused_session(monkeypatch):
    root_identity = {"kind": "linux_boot_start_ticks", "value": "fixture:10"}
    row = {"pid": 12345, "identity": root_identity, "new_session": True}
    opened, closed, signals = [], [], []
    def open_fd(pid):
        opened.append(pid)
        return 100 + len(opened)
    class Poll:
        def register(self, *args): pass
        def poll(self, timeout): return [(101, 1)]
    monkeypatch.setattr(dev, "os", SimpleNamespace(pidfd_open=open_fd, getsid=lambda pid: pid, close=closed.append))
    monkeypatch.setattr(dev, "signal", SimpleNamespace(pidfd_send_signal=lambda *args: signals.append(args), SIGTERM=signal.SIGTERM))
    monkeypatch.setattr(dev, "select", SimpleNamespace(poll=Poll, POLLIN=1))
    monkeypatch.setattr(dev, "process_identity", lambda pid: root_identity)
    monkeypatch.setattr(dev, "session_members", lambda row: [(12346, root_identity)])
    dev.terminate_unix_process(row)
    assert opened == [12345, 12346] and closed == [101, 102] and signals == []


@pytest.mark.parametrize("child_reused", [False, True])
def test_unix_stop_signals_only_open_descriptors_with_matching_process_identity(monkeypatch, child_reused):
    root_identity = {"kind": "linux_boot_start_ticks", "value": "fixture:10"}
    child_identity = {"kind": "linux_boot_start_ticks", "value": "fixture:20"}
    row = {"pid": 12345, "identity": root_identity, "new_session": True}
    closed, signals = [], []
    class Poll:
        def register(self, *args): pass
        def poll(self, timeout): return []
    monkeypatch.setattr(dev, "os", SimpleNamespace(pidfd_open=lambda pid: 101 if pid == 12345 else 102, getsid=lambda pid: pid, close=closed.append))
    monkeypatch.setattr(dev, "signal", SimpleNamespace(pidfd_send_signal=lambda descriptor, sig: signals.append(descriptor), SIGTERM=signal.SIGTERM))
    monkeypatch.setattr(dev, "select", SimpleNamespace(poll=Poll, POLLIN=1))
    monkeypatch.setattr(dev, "session_members", lambda row: [(12346, child_identity)])
    monkeypatch.setattr(dev, "process_identity", lambda pid: root_identity if pid == 12345 else child_identity | {"value": "fixture:30"} if child_reused else child_identity)
    dev.terminate_unix_process(row)
    assert signals == ([101] if child_reused else [102, 101])
    assert sorted(closed) == [101, 102]


@pytest.fixture
def status_journal(tmp_path, monkeypatch):
    folder = tmp_path / ".local/dev"
    folder.mkdir(parents=True)
    rows = [{"name": name, "pid": 20001 + i, "identity": {"kind": "test_creation", "value": str(i)}, "new_session": False}
            for i, name in enumerate(["api", "detector", "analyzer", "web"])]
    path = folder / "pids.json"
    path.write_text(json.dumps(rows), encoding="utf-8")
    identities = {row["pid"]: row["identity"] for row in rows}
    monkeypatch.setattr(dev, "process_identity", lambda pid: identities[pid])
    monkeypatch.setattr(dev.httpx, "get", lambda *args, **kwargs: SimpleNamespace(status_code=200))
    monkeypatch.setattr(dev, "start", lambda *args: pytest.fail("status must not start any process"))
    monkeypatch.setattr(dev, "stop", lambda *args: pytest.fail("status must not stop any process"))
    return tmp_path, path, rows, identities


def test_status_requires_each_owned_component_and_never_changes_journal(status_journal, monkeypatch):
    root, path, rows, identities = status_journal
    original = path.read_bytes()
    monkeypatch.setenv("MODEL_API_KEY", "fixture-secret-that-must-not-be-returned")
    result = dev.status(root)
    assert result["status"] == "pass" and result["journal"] == "valid"
    assert result["ready"] == 200 and result["web_ready"] == 200
    assert [row["name"] for row in result["processes"]] == ["api", "detector", "analyzer", "web"]
    assert all(row["alive"] is True and row["identity_status"] == "verified" for row in result["processes"])
    assert path.read_bytes() == original
    assert os.environ["MODEL_API_KEY"] not in json.dumps(result)


@pytest.mark.parametrize("condition,expected_status,identity_status,alive", [
    ("exited", "fail", "process_exited", False),
    ("reused", "fail", "mismatch", False),
    ("missing_identity", "blocked", "missing", None),
    ("unverifiable", "blocked", "unverifiable", None),
])
def test_api_200_cannot_hide_dead_reused_or_unverified_worker(status_journal, monkeypatch, condition, expected_status, identity_status, alive):
    root, path, rows, identities = status_journal
    detector = rows[1]
    if condition == "exited":
        identities[detector["pid"]] = None
    elif condition == "reused":
        identities[detector["pid"]] = {"kind": "test_creation", "value": "another-instance"}
    elif condition == "missing_identity":
        detector.pop("identity")
        path.write_text(json.dumps(rows), encoding="utf-8")
    else:
        def identify(pid):
            if pid == detector["pid"]:
                raise PermissionError("fixture secret must not appear in output")
            return identities[pid]
        monkeypatch.setattr(dev, "process_identity", identify)
    original = path.read_bytes()
    result = dev.status(root)
    worker = next(row for row in result["processes"] if row["name"] == "detector")
    assert result["ready"] == 200 and result["status"] == expected_status
    assert worker["identity_status"] == identity_status and worker["alive"] is alive
    assert path.read_bytes() == original
    assert "fixture secret" not in json.dumps(result)


@pytest.mark.parametrize("endpoint,condition", [("api", "503"), ("api", "connection_error"), ("web", "503")])
def test_status_reports_http_failure_even_with_matching_worker_identities(status_journal, monkeypatch, endpoint, condition):
    root, path, rows, identities = status_journal
    def get(url, **kwargs):
        assert kwargs == {"timeout": 2, "trust_env": False}
        if ("8000" in url) == (endpoint == "api"):
            if condition == "connection_error":
                raise dev.httpx.ConnectError("fixture credential must not be exposed")
            return SimpleNamespace(status_code=503)
        return SimpleNamespace(status_code=200)
    monkeypatch.setattr(dev.httpx, "get", get)
    result = dev.status(root)
    assert result["status"] == "fail"
    assert result["ready" if endpoint == "api" else "web_ready"] == (False if condition == "connection_error" else 503)
    assert all(row["identity_status"] == "verified" for row in result["processes"])
    assert "fixture credential" not in json.dumps(result)


@pytest.mark.parametrize("journal_case", ["missing", "malformed", "wrong_shape", "incomplete", "duplicate", "invalid_pid"])
def test_status_never_passes_without_complete_unambiguous_journal(status_journal, journal_case):
    root, path, rows, identities = status_journal
    if journal_case == "missing":
        path.unlink()
    elif journal_case == "malformed":
        path.write_text("{bad json", encoding="utf-8")
    elif journal_case == "wrong_shape":
        path.write_text(json.dumps({"name": "api"}), encoding="utf-8")
    else:
        if journal_case == "incomplete":
            rows.pop(1)
        elif journal_case == "duplicate":
            rows.append(rows[1])
        else:
            rows[1]["pid"] = True
        path.write_text(json.dumps(rows), encoding="utf-8")
    original = path.read_bytes() if path.exists() else None
    result = dev.status(root)
    assert result["ready"] == 200 and result["status"] == "blocked"
    assert len(result["processes"]) == 4
    assert (path.read_bytes() if path.exists() else None) == original


@pytest.mark.parametrize("outcome,exit_code", [("pass", 0), ("blocked", 3), ("fail", 1)])
def test_status_cli_exit_matches_unhealthy_or_unverified_result(monkeypatch, capsys, outcome, exit_code):
    monkeypatch.setattr(dev, "status", lambda root: {"status": outcome})
    assert dev.main(["status"]) == exit_code
    assert json.loads(capsys.readouterr().out)["status"] == outcome
