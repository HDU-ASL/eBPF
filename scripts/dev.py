"""Project-local demo processes with explicit database and process ownership."""
import json
from contextlib import contextmanager
import os
import secrets
import select
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.archive_safety import reject_links
from scripts.prepare_deploy import private_directory
from scripts.isolation import PG_ROUTING_ENV


def local_database_url(root):
    from sqlalchemy.engine import make_url
    path = root / ".local/runtime.json"
    reject_links(path, root)
    value = json.loads(path.read_text(encoding="utf-8"))["database_url"]
    url = make_url(value)
    if url.drivername != "postgresql+psycopg" or url.query or url.host not in ["127.0.0.1", "localhost"] or url.port != 55432 or url.database != "hostsec" or url.username != "hostsec":
        raise ValueError("development_database_must_be_project_local")
    return value


@contextmanager
def windows_process(pid):
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE, *([ctypes.POINTER(wintypes.FILETIME)] * 4)]
    kernel.GetProcessTimes.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        if ctypes.get_last_error() == 87:
            yield None
            return
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        created, exited, system, user = (wintypes.FILETIME() for _ in range(4))
        if not kernel.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(exited), ctypes.byref(system), ctypes.byref(user)):
            raise ctypes.WinError(ctypes.get_last_error())
        identity = None if exited.dwHighDateTime or exited.dwLowDateTime else {"kind": "windows_creation_filetime", "value": str((created.dwHighDateTime << 32) | created.dwLowDateTime)}
        yield identity
    finally:
        kernel.CloseHandle(handle)


def process_identity(pid):
    """Return a process creation identity; an unavailable identity cannot authorize stop."""
    pid = int(pid)
    if not 0 < pid <= 4294967295:
        raise ValueError("invalid_process_id")
    if os.name == "nt":
        with windows_process(pid) as identity:
            return identity
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        fields = stat.rsplit(")", 1)[1].split()
        if fields[0] in ["Z", "X"]:
            return None
        start_ticks = fields[19]
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        return {"kind": "linux_boot_start_ticks", "value": boot + ":" + start_ticks}
    except FileNotFoundError:
        return None


def terminate_process(row):
    if os.name == "nt":
        # Holding the process object prevents Windows from recycling its PID
        # between the creation-time check and the tree-stop operation.
        with windows_process(row["pid"]) as current:
            if current is None:
                return
            if current != row["identity"]:
                raise OSError("owned_process_identity_changed")
            result = subprocess.run(["taskkill", "/PID", str(row["pid"]), "/T", "/F"], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
            if result.returncode and process_identity(row["pid"]) is not None:
                raise OSError("owned_process_stop_failed")
    else:
        terminate_unix_process(row)


def session_members(row):
    if not row.get("new_session"):
        return []
    members = []
    for directory in Path("/proc").iterdir():
        if not directory.name.isdecimal() or int(directory.name) == row["pid"]:
            continue
        try:
            fields = (directory / "stat").read_text(encoding="utf-8").rsplit(")", 1)[1].split()
            if int(fields[3]) == row["pid"]:
                identity = process_identity(int(directory.name))
                if identity:
                    members.append((int(directory.name), identity))
        except (FileNotFoundError, ProcessLookupError):
            pass
    return members


def terminate_unix_process(row):
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise OSError("safe_process_stop_requires_pidfd")
    root_fd = os.pidfd_open(row["pid"])
    opened = [root_fd]
    try:
        poller = select.poll()
        poller.register(root_fd, select.POLLIN)
        if process_identity(row["pid"]) != row["identity"]:
            raise OSError("owned_process_identity_changed")
        if row.get("new_session") and os.getsid(row["pid"]) != row["pid"]:
            raise OSError("owned_process_session_changed")
        for pid, identity in session_members(row):
            try:
                descriptor = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            opened.append(descriptor)
            if process_identity(pid) != identity:
                os.close(opened.pop())
        # If the original leader died while collecting members, a recycled
        # numeric session ID cannot authorize any signal.
        if poller.poll(0):
            return
        for descriptor in [*opened[1:], root_fd]:
            try:
                signal.pidfd_send_signal(descriptor, signal.SIGTERM)
            except ProcessLookupError:
                pass
    finally:
        for descriptor in opened:
            os.close(descriptor)


def stop_record(row, identify=None, terminate=None):
    identify = process_identity if identify is None else identify
    terminate = terminate_process if terminate is None else terminate
    try:
        current = identify(row["pid"])
        if current is None:
            return "already_exited"
        if not row.get("identity"):
            return "identity_missing"
        if current != row["identity"]:
            return "pid_reused_original_exited"
        terminate(row)
        return "stop_requested"
    except (OSError, ValueError, KeyError):
        return "identity_or_stop_unverified"


def stop(root):
    state = root / ".local/dev/pids.json"
    reject_links(state, root)
    if not state.exists():
        return {"status": "pass", "development_processes": "none recorded; database retained"}
    remaining, outcomes = [], []
    for row in json.loads(state.read_text(encoding="utf-8")):
        outcome = stop_record(row)
        if outcome == "stop_requested":
            for _ in range(20):
                try:
                    current = process_identity(row["pid"])
                except OSError:
                    current = row["identity"]
                if current != row["identity"]:
                    outcome = "stopped"
                    break
                time.sleep(.1)
            else:
                outcome = "identity_or_stop_unverified"
        outcomes.append({"name": row.get("name"), "pid": row.get("pid"), "outcome": outcome})
        if outcome in ["identity_missing", "identity_or_stop_unverified"]:
            remaining.append(row)
    if remaining:
        state.write_text(json.dumps(remaining, indent=2), encoding="utf-8")
    else:
        state.unlink()
    return {"status": "blocked" if remaining else "pass", "processes": outcomes, "database": "retained", "recovery": "Legacy/unverified PID records were not stopped. Inspect .local/dev/pids.json and verify those processes manually before removing stale records." if remaining else None}


def start(root):
    for path in [root / ".local", root / ".local/dev"]:
        private_directory(path)
    out, state = root / ".local/dev", root / ".local/dev/pids.json"
    for path in [state, root / ".local/dev-admin.json"]:
        reject_links(path, root)
    if state.exists():
        for row in json.loads(state.read_text(encoding="utf-8")):
            current = process_identity(row["pid"])
            if current is not None and (not row.get("identity") or current == row["identity"]):
                return {"status": "blocked", "code": "DEV_PROCESSES_ALREADY_RECORDED", "detail": "Inspect dev-status and stop verified existing processes before starting again"}
    for port in [8000, 5173]:
        with socket.socket() as connection:
            if connection.connect_ex(("127.0.0.1", port)) == 0:
                return {"status": "blocked", "code": "DEV_PORT_IN_USE", "port": port}
    if (root / ".local/runtime.json").is_file():
        local_database_url(root)  # Reject invalid existing bindings before bootstrap.
    environment = os.environ.copy()
    environment.pop("DATABASE_URL", None)
    environment.pop("TEST_DATABASE_URL", None)
    for name in PG_ROUTING_ENV:
        environment.pop(name, None)
    environment["PYTHONUTF8"] = "1"
    if os.name == "nt":
        initialized = subprocess.run([sys.executable, "scripts/localdb.py"], cwd=root, env=environment, capture_output=True)
        if initialized.returncode:
            raise RuntimeError("local database bootstrap failed; secret-bearing output omitted")
    elif not (root / ".local/runtime.json").is_file():
        return {"status": "blocked", "code": "PROJECT_LOCAL_DATABASE_REQUIRED", "detail": "Provide the project-local loopback PostgreSQL instance; no database service is installed automatically"}
    environment["DATABASE_URL"] = local_database_url(root)
    credential = root / ".local/dev-admin.json"
    if not credential.exists():
        with credential.open("x", encoding="utf-8") as stream:
            json.dump({"username": "local-operator-" + secrets.token_hex(3), "password": secrets.token_urlsafe(24)}, stream)
        credential.chmod(0o600)
    account = json.loads(credential.read_text(encoding="utf-8"))
    environment.update(ADMIN_USERNAME=account["username"], ADMIN_PASSWORD=account["password"], COOKIE_SECURE="false")
    for command in [[sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "upgrade", "head"], [sys.executable, "-m", "backend.app.cli"]]:
        result = subprocess.run(command, cwd=root, env=environment, capture_output=True)
        if result.returncode:
            raise RuntimeError("local bootstrap failed; secret-bearing output omitted")
    environment.pop("ADMIN_PASSWORD", None)
    processes, handles = [], []
    for name, arguments in [("api", ["-m", "uvicorn", "backend.app.api.main:app", "--host", "127.0.0.1", "--port", "8000"]), ("detector", ["-m", "backend.app.workers.detector"]), ("analyzer", ["-m", "backend.app.workers.analyzer"]), ("web", ["scripts/tool.py", "web", "dev"])]:
        with (out / (name + ".log")).open("a", encoding="utf-8") as log:
            process = subprocess.Popen([sys.executable, *arguments], cwd=root, env=environment, stdout=log, stderr=log, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0, start_new_session=os.name != "nt")
        handles.append(process)
        row = {"name": name, "pid": process.pid, "identity": None, "new_session": os.name != "nt"}
        processes.append(row)
        try:
            # Journal even before identity lookup; a failed lookup/write must
            # not leave a successfully spawned child unaccounted for.
            state.write_text(json.dumps(processes, indent=2), encoding="utf-8")
            state.chmod(0o600)
            row["identity"] = process_identity(process.pid)
            state.write_text(json.dumps(processes, indent=2), encoding="utf-8")
        except (OSError, ValueError):
            process.terminate()
            process.wait(timeout=5)
            raise
    for url in ["http://127.0.0.1:8000/readyz", "http://127.0.0.1:5173"]:
        for _ in range(50):
            if any(process.poll() is not None for process in handles):
                raise RuntimeError("owned development process exited; another listener cannot prove readiness")
            try:
                if httpx.get(url, timeout=1, trust_env=False).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(.2)
        else:
            raise RuntimeError("development readiness failed; inspect .local/dev logs and stop recorded processes")
    if any(process.poll() is not None for process in handles):
        raise RuntimeError("owned development process exited before readiness completed")
    return {"status": "pass", "url": "http://127.0.0.1:5173", "credentials_file": ".local/dev-admin.json", "processes": processes, "binding": "loopback only"}


def status(root):
    """Read-only snapshot: HTTP readiness cannot stand in for owned workers."""
    required = ("api", "detector", "analyzer", "web")
    endpoints = {"api": "http://127.0.0.1:8000/readyz", "web": "http://127.0.0.1:5173"}
    checks = []
    for name, url in endpoints.items():
        try:
            response = httpx.get(url, timeout=2, trust_env=False)
            checks.append({"name": name, "status_code": response.status_code, "ready": response.status_code == 200})
        except httpx.HTTPError as error:
            checks.append({"name": name, "status_code": None, "ready": False, "error_type": type(error).__name__})

    state = root / ".local/dev/pids.json"
    rows, journal = [], "valid"
    try:
        reject_links(state, root)
        if not state.exists():
            journal = "missing"
        elif state.stat().st_size > 65536:
            journal = "invalid"
        else:
            rows = json.loads(state.read_text(encoding="utf-8"))
            if not isinstance(rows, list) or len(rows) > 32:
                rows, journal = [], "invalid"
    except (OSError, ValueError):
        rows, journal = [], "unreadable_or_invalid"

    grouped = {name: [] for name in required}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str) or row["name"] not in grouped:
            journal = "invalid"
            continue
        grouped[row["name"]].append(row)
    processes = []
    for name in required:
        records = grouped[name]
        component = {"name": name, "pid": None, "alive": None, "identity_status": "not_recorded", "status": "blocked"}
        if not records:
            if journal == "valid":
                journal = "incomplete"
        elif len(records) != 1:
            component["identity_status"] = "duplicate_records"
            journal = "ambiguous"
        else:
            row = records[0]
            pid, expected = row.get("pid"), row.get("identity")
            if type(pid) is not int or not 0 < pid <= 4294967295:
                component["identity_status"] = "invalid_pid"
                journal = "invalid"
            else:
                component["pid"] = pid
                try:
                    current = process_identity(pid)
                    if current is None:
                        component.update(alive=False, identity_status="process_exited", status="fail")
                    elif not isinstance(current, dict) or not current:
                        component["identity_status"] = "unverifiable"
                    elif not expected:
                        component.update(pid_alive=True, identity_status="missing")
                    elif (not isinstance(expected, dict) or set(expected) != {"kind", "value"}
                          or any(not isinstance(expected.get(key), str) or not expected[key] for key in ["kind", "value"])):
                        component.update(pid_alive=True, identity_status="invalid")
                        journal = "invalid"
                    elif current != expected:
                        # The numeric PID exists, but this component's original
                        # process has exited. Do not report the new owner alive.
                        component.update(alive=False, pid_alive=True, identity_status="mismatch", status="fail")
                    else:
                        component.update(alive=True, identity_status="verified", status="pass")
                except (OSError, ValueError, KeyError, TypeError):
                    component["identity_status"] = "unverifiable"
        processes.append(component)

    statuses = [row["status"] for row in processes]
    if any(not row["ready"] for row in checks):
        statuses.append("fail")
    if journal != "valid":
        statuses.append("blocked")
    outcome = "fail" if "fail" in statuses else "blocked" if "blocked" in statuses else "pass"
    return {
        "status": outcome,
        "code": "DEV_COMPONENT_UNHEALTHY" if outcome == "fail" else "DEV_STATUS_UNVERIFIED" if outcome == "blocked" else None,
        "ready": checks[0]["status_code"] if checks[0]["status_code"] is not None else False,
        "web_ready": checks[1]["status_code"] if checks[1]["status_code"] is not None else False,
        "journal": journal,
        "processes": processes,
        "http": checks,
    }


def main(arguments=None):
    arguments = sys.argv[1:] if arguments is None else arguments
    action = arguments[0] if arguments else "status"
    try:
        if action == "stop":
            result = stop(ROOT)
        elif action == "start":
            result = start(ROOT)
        elif action == "status":
            result = status(ROOT)
        else:
            return 2
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        print(json.dumps({"status": "fail", "code": "DEV_LIFECYCLE_FAILED", "error_type": type(error).__name__}))
        return 1
    print(json.dumps(result))
    return {"pass": 0, "blocked": 3, "fail": 1}[result["status"]]


if __name__ == "__main__":
    raise SystemExit(main())
