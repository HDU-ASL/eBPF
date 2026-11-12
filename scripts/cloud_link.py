"""Project-local, loopback-only reverse SSH link for a cloud Agent's HTTPS API.

This helper forwards opaque TLS bytes. It does not install services, open a
public listener, execute host commands, or claim Agent/live qualification.
"""
import argparse
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import select
import signal
import socket
import sys
import threading
import time
import uuid

import paramiko

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
MAX_CHANNELS = 8
BUFFER_BYTES = 65536
MAX_ATTEMPTS = 5
SETUP_SECONDS = 35
AUTH_CHECK_SECONDS = 10


class LinkError(Exception):
    def __init__(self, code, retryable=False):
        self.code, self.retryable = code, retryable


def private_path(value):
    original = Path(value).absolute()
    if any(p.is_symlink() or (hasattr(p, "is_junction") and p.is_junction()) for p in [original, *original.parents]):
        raise LinkError("cloud_link_linked_path_rejected")
    path = Path(os.path.abspath(original))
    private = Path(os.path.abspath(ROOT / ".local"))
    if not path.is_relative_to(private) or path == private:
        raise LinkError("cloud_link_private_path_required")
    if any(p.is_symlink() or (hasattr(p, "is_junction") and p.is_junction()) for p in [path, *path.parents]):
        raise LinkError("cloud_link_linked_path_rejected")
    return path


@dataclass(frozen=True)
class Config:
    host_id: str
    owner_id: str
    local_tls_host: str
    local_tls_port: int
    remote_bind_port: int
    state_file: Path


def read_config(path):
    path = private_path(path)
    try:
        if path.stat().st_size > 4096:
            raise ValueError()
        body = json.loads(path.read_text(encoding="utf-8"))
        required = {"host_id", "owner_id", "local_tls_host", "local_tls_port", "remote_bind_port"}
        if not isinstance(body, dict) or not required <= set(body) or set(body) - required - {"state_file"}:
            raise ValueError()
        for name in ["host_id", "owner_id"]:
            if not isinstance(body[name], str) or str(uuid.UUID(body[name])) != body[name]:
                raise ValueError()
        if not isinstance(body["local_tls_host"], str) or not ipaddress.ip_address(body["local_tls_host"]).is_loopback:
            raise ValueError()
        for name in ["local_tls_port", "remote_bind_port"]:
            if type(body[name]) is not int or not 1 <= body[name] <= 65535:
                raise ValueError()
        state = private_path(body.get("state_file", path.with_name(path.stem + ".state.json")))
        if state == path:
            raise ValueError()
        return Config(**{k: body[k] for k in required}, state_file=state)
    except LinkError:
        raise
    except Exception:
        raise LinkError("cloud_link_config_invalid") from None


@dataclass
class Credentials:
    host_id: str
    owner_id: str
    address: str
    port: int
    username: str
    fingerprint: str
    password: str = field(repr=False)
    revision: str = field(repr=False)


def load_credentials(config):
    """Only called when explicitly running the helper, never when importing it."""
    from backend.app.db import Session
    from backend.app.domain.models import SSHHost, SSHSavedCredential, User
    from backend.app import ssh_vault
    from sqlalchemy.exc import SQLAlchemyError
    try:
        with Session() as s:
            owner = s.get(User, config.owner_id)
            profile = s.get(SSHHost, config.host_id)
            saved = s.get(SSHSavedCredential, (config.host_id, config.owner_id))
            if not owner or owner.disabled or owner.role != "admin":
                raise LinkError("ssh_owner_unavailable")
            if profile is None or saved is None:
                raise LinkError("ssh_saved_credential_missing")
            binding = {"host_id": config.host_id, "owner_id": config.owner_id, "address": profile.address,
                       "port": profile.port, "username": profile.username, "fingerprint": profile.fingerprint}
            password = ssh_vault.decrypt_password(ssh_vault.load_cipher(), saved.ciphertext, binding)
            return Credentials(**binding, password=password, revision=hashlib.sha256(saved.ciphertext.encode()).hexdigest())
    except ssh_vault.VaultError as error:
        raise LinkError(error.code) from None
    except SQLAlchemyError:
        raise LinkError("cloud_link_database_unavailable", retryable=True) from None


def check_credentials(credentials):
    from backend.app.db import Session
    from backend.app.domain.models import SSHHost, SSHSavedCredential, User
    from sqlalchemy.exc import SQLAlchemyError
    try:
        with Session() as s:
            owner = s.get(User, credentials.owner_id)
            profile = s.get(SSHHost, credentials.host_id)
            saved = s.get(SSHSavedCredential, (credentials.host_id, credentials.owner_id))
            if not owner or owner.disabled or owner.role != "admin":
                raise LinkError("ssh_owner_unavailable")
            if profile is None or saved is None:
                raise LinkError("ssh_saved_credential_missing")
            if (profile.address, profile.port, profile.username, profile.fingerprint) != (
                    credentials.address, credentials.port, credentials.username, credentials.fingerprint):
                raise LinkError("ssh_host_key_changed")
            if hashlib.sha256(saved.ciphertext.encode()).hexdigest() != credentials.revision:
                raise LinkError("ssh_saved_credential_changed")
    except SQLAlchemyError:
        raise LinkError("cloud_link_database_unavailable", retryable=True) from None


def quiet_close(resource):
    if resource is not None:
        try:
            resource.close()
        except Exception:
            try:
                resource.sock.close()
            except Exception:
                pass


def connect_forward(credentials, config, handler):
    from backend.app.ssh_connections import open_transport, fingerprint, SSHError, close_transport
    transport = None
    try:
        transport = open_transport(credentials.address, credentials.port)
        if fingerprint(transport.get_remote_server_key()) != credentials.fingerprint:
            raise LinkError("ssh_host_key_changed")
        try:
            transport.auth_password(credentials.username, credentials.password, fallback=False)
        except paramiko.AuthenticationException:
            raise LinkError("ssh_saved_auth_failed") from None
        if not transport.is_authenticated():
            raise LinkError("ssh_saved_auth_failed")
        auth = getattr(transport, "auth_handler", None)
        if auth is not None and hasattr(auth, "password"):
            auth.password = None
        transport.set_keepalive(20)
        try:
            port = transport.request_port_forward("127.0.0.1", config.remote_bind_port, handler=handler)
        except paramiko.SSHException:
            if not transport.is_active():
                raise LinkError("ssh_disconnected", retryable=True) from None
            raise LinkError("ssh_forward_denied") from None
        if port != config.remote_bind_port:
            raise LinkError("ssh_forward_port_mismatch")
        return transport
    except SSHError as error:
        raise LinkError(error.code, retryable=error.code in {"ssh_connect_failed", "ssh_timeout"}) from None
    except LinkError:
        raise
    except (OSError, EOFError, paramiko.SSHException):
        raise LinkError("ssh_connect_failed", retryable=True) from None
    finally:
        credentials.password = ""
        if sys.exc_info()[0] is not None and transport is not None:
            close_transport(transport)


class Bridge:
    """At most eight workers; no default unbounded Paramiko accept queue."""
    def __init__(self, config, socket_factory=socket.create_connection):
        self.config, self.socket_factory = config, socket_factory
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.workers = set()
        self.resources = set()
        self.accepted = self.rejected = self.failures = 0
        self.to_local_bytes = self.to_remote_bytes = 0

    def offer(self, channel, origin, destination):
        try:
            valid = (ipaddress.ip_address(origin[0]).is_loopback and ipaddress.ip_address(destination[0]).is_loopback
                     and destination[1] == self.config.remote_bind_port)
        except (ValueError, TypeError, IndexError):
            valid = False
        with self.lock:
            if not valid or self.stop.is_set() or len(self.workers) >= MAX_CHANNELS:
                self.rejected += 1
                rejected = True
            else:
                rejected = False
                worker = threading.Thread(target=self.pump, args=(channel,), daemon=True, name="cloud-link-pump")
                self.workers.add(worker)
                self.resources.add(channel)
                self.accepted += 1
                try:
                    worker.start()
                except Exception:
                    self.workers.discard(worker)
                    self.resources.discard(channel)
                    self.failures += 1
                    rejected = True
        if rejected:
            quiet_close(channel)

    def pump(self, channel):
        local = None
        try:
            local = self.socket_factory((self.config.local_tls_host, self.config.local_tls_port), timeout=5)
            with self.lock:
                if self.stop.is_set():
                    return
                self.resources.add(local)
            local.setblocking(False)
            channel.settimeout(0.0)
            to_local, to_remote = bytearray(), bytearray()
            remote_read = local_read = True
            local_shutdown = remote_shutdown = False
            started = touched = time.monotonic()
            while not self.stop.is_set():
                now = time.monotonic()
                if now - touched > 120 or now - started > 3600:
                    break
                if to_remote and channel.send_ready():
                    try:
                        sent = channel.send(bytes(to_remote))
                        if sent <= 0:
                            break
                        del to_remote[:sent]
                        with self.lock:
                            self.to_remote_bytes += sent
                        touched = now
                    except (BlockingIOError, socket.timeout):
                        pass
                if not remote_read and not to_local and not local_shutdown:
                    local.shutdown(socket.SHUT_WR)
                    local_shutdown = True
                if not local_read and not to_remote and not remote_shutdown:
                    channel.shutdown_write()
                    remote_shutdown = True
                if not remote_read and not local_read and not to_local and not to_remote:
                    break
                readers = ([channel] if remote_read and len(to_local) < BUFFER_BYTES else []) + ([local] if local_read and len(to_remote) < BUFFER_BYTES else [])
                writers = [local] if to_local else []
                if not readers and not writers:
                    self.stop.wait(0.02)
                    continue
                readable, writable, _ = select.select(readers, writers, [], 0.2)
                if channel in readable:
                    chunk = channel.recv(BUFFER_BYTES - len(to_local))
                    if chunk:
                        to_local.extend(chunk)
                        touched = now
                    else:
                        remote_read = False
                if local in readable:
                    chunk = local.recv(BUFFER_BYTES - len(to_remote))
                    if chunk:
                        to_remote.extend(chunk)
                        touched = now
                    else:
                        local_read = False
                if local in writable:
                    sent = local.send(to_local)
                    if sent <= 0:
                        break
                    del to_local[:sent]
                    with self.lock:
                        self.to_local_bytes += sent
                    touched = now
        except (OSError, EOFError, paramiko.SSHException, ValueError):
            with self.lock:
                self.failures += 1
        finally:
            quiet_close(local)
            quiet_close(channel)
            with self.lock:
                self.resources.discard(local)
                self.resources.discard(channel)
                self.workers.discard(threading.current_thread())

    def snapshot(self):
        with self.lock:
            return {"active_channels": len(self.workers), "accepted_channels": self.accepted,
                    "rejected_channels": self.rejected, "failed_channels": self.failures,
                    "bytes_to_local": self.to_local_bytes, "bytes_to_remote": self.to_remote_bytes}

    def close(self):
        self.stop.set()
        with self.lock:
            resources, workers = list(self.resources), list(self.workers)
        for resource in resources:
            quiet_close(resource)
        deadline = time.monotonic() + 6
        for worker in workers:
            worker.join(max(0, deadline - time.monotonic()))


class Reporter:
    def __init__(self, config):
        self.config = config

    def __call__(self, status, code, attempt, stats=None):
        state = {"updated_at": datetime.now(timezone.utc).isoformat(), "pid": os.getpid(), "status": status,
                 "code": code, "attempt": attempt, "host_id": self.config.host_id,
                 "remote_bind_host": "127.0.0.1", "remote_bind_port": self.config.remote_bind_port,
                 "local_tls_host": self.config.local_tls_host, "local_tls_port": self.config.local_tls_port,
                 "scope": "SSH loopback TLS transport only; Agent/live acceptance separate", **(stats or {})}
        path = private_path(self.config.state_file)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        temporary = private_path(path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp"))
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
                json.dump(state, stream, ensure_ascii=False)
                stream.write("\n")
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)
        print(json.dumps(state, ensure_ascii=False), flush=True)


class Runner:
    def __init__(self, config, loader=load_credentials, checker=check_credentials, connector=connect_forward, reporter=None):
        self.config, self.loader, self.checker, self.connector = config, loader, checker, connector
        self.report = reporter or Reporter(config)
        self.stop = threading.Event()

    def setup(self, credentials, bridge):
        results = queue.Queue(maxsize=1)
        abandoned = threading.Event()
        lock = threading.Lock()
        def work():
            transport = None
            try:
                transport = self.connector(credentials, self.config, bridge.offer)
                result = (transport, None)
            except LinkError as error:
                result = (None, error)
            except Exception:
                result = (None, LinkError("cloud_link_setup_failed"))
            with lock:
                if abandoned.is_set():
                    quiet_close(transport)
                else:
                    results.put_nowait(result)
        worker = threading.Thread(target=work, daemon=True, name="cloud-link-setup")
        worker.start()
        deadline = time.monotonic() + SETUP_SECONDS
        while not self.stop.is_set() and time.monotonic() < deadline:
            try:
                transport, error = results.get(timeout=0.1)
                if error:
                    raise error
                return transport
            except queue.Empty:
                pass
        with lock:
            abandoned.set()
            try:
                transport, _ = results.get_nowait()
                quiet_close(transport)
            except queue.Empty:
                pass
        # An OS resolver may remain occupied: stop, never create further retry
        # workers while that uncancellable daemon operation is still pending.
        raise LinkError("cloud_link_stopped" if self.stop.is_set() else "cloud_link_setup_timeout")

    def run(self):
        for attempt in range(1, MAX_ATTEMPTS + 1):
            transport, bridge = None, Bridge(self.config)
            try:
                if self.stop.is_set():
                    return 0
                self.report("connecting", "ssh_connecting", attempt)
                credentials = self.loader(self.config)
                transport = self.setup(credentials, bridge)
                self.checker(credentials)
                last_auth = last_report = time.monotonic()
                self.report("forwarding", "ssh_loopback_forward_ready", attempt, bridge.snapshot())
                while not self.stop.wait(0.2):
                    if not transport.is_active() or not transport.is_authenticated():
                        raise LinkError("ssh_disconnected", retryable=True)
                    now = time.monotonic()
                    if now - last_auth >= AUTH_CHECK_SECONDS:
                        self.checker(credentials)
                        last_auth = now
                    if now - last_report >= 20:
                        self.report("forwarding", "ssh_loopback_forward_ready", attempt, bridge.snapshot())
                        last_report = now
                self.report("stopped", "cloud_link_stopped", attempt, bridge.snapshot())
                return 0
            except LinkError as error:
                if self.stop.is_set():
                    self.report("stopped", "cloud_link_stopped", attempt)
                    return 0
                if not error.retryable or attempt == MAX_ATTEMPTS:
                    self.report("blocked", error.code, attempt, bridge.snapshot())
                    return 3
                self.report("retry_wait", error.code, attempt, bridge.snapshot())
            except Exception:
                self.report("blocked", "cloud_link_failed", attempt)
                return 3
            finally:
                # Closing transport removes its server-side listener as well as
                # unblocking any channel sends stalled by key renegotiation.
                quiet_close(transport)
                bridge.close()
            if self.stop.wait(min(2 ** attempt, 30)):
                self.report("stopped", "cloud_link_stopped", attempt)
                return 0
        return 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    try:
        runner = Runner(read_config(args.config))
        for event in [signal.SIGINT, signal.SIGTERM]:
            signal.signal(event, lambda signum, frame: runner.stop.set())
        return runner.run()
    except LinkError as error:
        print(json.dumps({"status": "blocked", "code": error.code}), flush=True)
        return 3
    except Exception:
        print(json.dumps({"status": "blocked", "code": "cloud_link_failed"}), flush=True)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
