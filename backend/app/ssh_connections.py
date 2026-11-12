"""Administrator-owned SSH terminals, independent of sensor/model data planes.

Endpoint identity and explicitly remembered, encrypted per-admin credentials
are stored separately in PostgreSQL. Plaintext passwords and terminal traffic
are never persisted or audited. All remote commands come from the logged-in
administrator's terminal; the analyzer has no reference to this module.
"""
import asyncio
import base64
import codecs
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import hashlib
import ipaddress
import logging
import os
import re
import socket
import threading
import time
import uuid
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
import paramiko
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from backend.app.db import Session
from backend.app.domain.models import AuditLog, Host, HostCredential, SSHHost, SSHSavedCredential
from backend.app.json_bounds import loads as bounded_json
from backend.app.security import digest, lock, token, user
from backend.app import ssh_vault

router = APIRouter()

# Paramiko's transport exception logs may contain peer-controlled text. This
# private logger never propagates those messages or tracebacks to API logs;
# callers receive only the bounded SSHError code produced below.
_transport_log_name = "hostsec.ssh.transport"
_transport_logger = logging.getLogger(_transport_log_name)
_transport_logger.addHandler(logging.NullHandler())
_transport_logger.propagate = False
_transport_logger.setLevel(logging.CRITICAL + 1)


class SSHError(Exception):
    def __init__(self, code, status=422):
        self.code, self.status = code, status


def validate_endpoint(address, port):
    if not isinstance(address, str) or not address or address != address.strip() or len(address) > 253:
        raise SSHError("ssh_address_invalid")
    if any(ord(c) < 33 or ord(c) > 126 for c in address) or any(c in address for c in "/\\@?#%[]"):
        raise SSHError("ssh_address_invalid")
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        if not re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", address):
            raise SSHError("ssh_address_invalid")
        if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in address.split(".")):
            raise SSHError("ssh_address_invalid")
        address = address.lower()
    if type(port) is not int or not 1 <= port <= 65535:
        raise SSHError("ssh_port_invalid")
    return address, port


def allowed_ip(value):
    ip = ipaddress.ip_address(value)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                or ip.is_reserved or str(ip) in {"100.100.100.200", "fd00:ec2::254"})


def resolve_endpoint(address, port):
    """Resolve once and connect the validated numeric sockaddr, never re-resolve."""
    address, port = validate_endpoint(address, port)
    try:
        choices = socket.getaddrinfo(address, port, type=socket.SOCK_STREAM)
    except OSError:
        raise SSHError("ssh_connect_failed", 502) from None
    if not choices or any(not allowed_ip(info[4][0]) for info in choices):
        raise SSHError("ssh_address_denied")
    return choices[0]


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def close_transport(transport):
    try:
        transport.close()
    except Exception:
        # Cleanup must not surface a transport exception or its untrusted text.
        try:
            transport.sock.close()
        except Exception:
            pass


def open_transport(address, port):
    family, kind, protocol, _, sockaddr = resolve_endpoint(address, port)
    sock, transport = None, None
    try:
        sock = socket.socket(family, kind, protocol)
        sock.settimeout(10)
        sock.connect(sockaddr)
        transport = paramiko.Transport(sock, default_window_size=1024 * 1024)
        transport.set_log_channel(_transport_log_name)
        transport.banner_timeout = 10
        transport.auth_timeout = 10
        transport.channel_timeout = 10
        # Paramiko 5.1's synchronous start_client(timeout=...) may return at
        # its deadline while is_active() is still True and KEX is incomplete.
        # Require an actual completion signal, then validate negotiated state.
        completed = threading.Event()
        transport.start_client(event=completed)
        if not completed.wait(10):
            raise SSHError("ssh_timeout", 504)
        failure = transport.get_exception()
        if failure is not None:
            raise _network_error(failure)
        if not transport.is_active() or not transport.initial_kex_done or not transport.session_id:
            raise SSHError("ssh_connect_failed", 502)
        if transport.get_remote_server_key() is None:
            raise SSHError("ssh_connect_failed", 502)
        return transport
    except Exception:
        if transport is not None:
            close_transport(transport)
        elif sock is not None:
            sock.close()
        raise


def _network_error(error):
    if isinstance(error, SSHError):
        return error
    if isinstance(error, paramiko.AuthenticationException):
        return SSHError("ssh_auth_failed", 401)
    if isinstance(error, (TimeoutError, socket.timeout)):
        return SSHError("ssh_timeout", 504)
    return SSHError("ssh_connect_failed", 502)


def probe_host_key(address, port):
    transport = None
    try:
        transport = open_transport(address, port)
        key = transport.get_remote_server_key()
        return {"fingerprint": fingerprint(key), "key_type": key.get_name()}
    except Exception as error:
        raise _network_error(error) from None
    finally:
        if transport is not None:
            close_transport(transport)


@dataclass
class SSHHandle:
    transport: object
    channel: object
    fingerprint: str
    key_type: str

    def close(self):
        # Stop transport first so channel.close cannot wait on rekeying.
        close_transport(self.transport)
        try:
            self.channel.close()
        except Exception:
            pass


def open_shell(address, port, username, password, expected_fingerprint):
    transport, channel = None, None
    try:
        transport = open_transport(address, port)
        key = transport.get_remote_server_key()
        observed = fingerprint(key)
        if observed != expected_fingerprint:
            raise SSHError("ssh_host_key_changed", 409)
        transport.auth_password(username, password, fallback=False)
        if not transport.is_authenticated():
            raise SSHError("ssh_auth_failed", 401)
        # Paramiko keeps authentication handler state; clear the password after
        # authentication rather than retaining it through the terminal lifetime.
        handler = getattr(transport, "auth_handler", None)
        if handler is not None and hasattr(handler, "password"):
            handler.password = None
        channel = transport.open_session(timeout=10)
        channel.settimeout(10)
        channel.get_pty(term="xterm-256color", width=100, height=30)
        channel.invoke_shell()
        channel.settimeout(0.0)
        return SSHHandle(transport, channel, observed, key.get_name())
    except Exception as error:
        if channel is not None:
            try:
                channel.close()
            except Exception:
                pass
        if transport is not None:
            close_transport(transport)
        raise _network_error(error) from None


# A hanging OS resolver can consume at most one of four slots, with no queue.
# Cancelling an HTTP request does not pretend to cancel OS DNS; its eventual
# handle is closed before the bounded operation slot is released.
_operations = ThreadPoolExecutor(max_workers=4, thread_name_prefix="ssh-connect")
_operation_slots = threading.BoundedSemaphore(4)


async def network_operation(function, *args):
    if not _operation_slots.acquire(blocking=False):
        raise HTTPException(429, "ssh_busy")
    operation = _operations.submit(function, *args)
    future = asyncio.wrap_future(operation)
    deferred = False
    try:
        return await asyncio.wait_for(asyncio.shield(future), timeout=30)
    except (asyncio.CancelledError, asyncio.TimeoutError) as error:
        deferred = True
        def discard(done):
            try:
                result = done.result()
                if isinstance(result, SSHHandle):
                    result.close()
            except BaseException:
                pass
            finally:
                _operation_slots.release()
        # Attach cleanup to the worker future, not the event loop wrapper: it
        # must still execute when a request's event loop has already shut down.
        operation.add_done_callback(discard)
        if isinstance(error, asyncio.TimeoutError):
            raise HTTPException(504, "ssh_timeout") from None
        raise
    except SSHError as error:
        raise HTTPException(error.status, error.code) from None
    finally:
        if not deferred:
            _operation_slots.release()


@dataclass
class TerminalSession:
    id: str
    owner_id: str
    auth_digest: str
    host_id: str
    handle: SSHHandle
    created: float = field(default_factory=time.monotonic)
    touched: float = field(default_factory=time.monotonic)
    attached: bool = False


class SSHSessionManager:
    IDLE_SECONDS, MAX_SECONDS, ATTACH_SECONDS, MAX_TOTAL, MAX_PER_USER = 600, 3600, 30, 8, 2

    def __init__(self):
        self.sessions = {}
        self.reservations = {}
        self._lock = threading.RLock()
        self._reaper = None

    def expired(self, session):
        now = time.monotonic()
        return (now - session.created >= self.MAX_SECONDS or now - session.touched >= self.IDLE_SECONDS
                or (not session.attached and now - session.created >= self.ATTACH_SECONDS))

    def reap(self):
        with self._lock:
            stale = [sid for sid, session in self.sessions.items() if self.expired(session)]
        for sid in stale:
            self.close(sid)

    def _reap_loop(self):
        while True:
            time.sleep(5)
            self.reap()
            with self._lock:
                if not self.sessions:
                    self._reaper = None
                    return

    def reserve(self, owner_id):
        self.reap()
        with self._lock:
            owners = list(self.reservations.values()) + [s.owner_id for s in self.sessions.values()]
            if len(owners) >= self.MAX_TOTAL or owners.count(owner_id) >= self.MAX_PER_USER:
                raise HTTPException(429, "ssh_connection_limit")
            reservation = str(uuid.uuid4())
            self.reservations[reservation] = owner_id
            return reservation

    def release(self, reservation):
        with self._lock:
            self.reservations.pop(reservation, None)

    def commit(self, reservation, handle, host_id, auth_digest):
        with self._lock:
            owner = self.reservations.pop(reservation)
            session = TerminalSession(str(uuid.uuid4()), owner, auth_digest, host_id, handle)
            self.sessions[session.id] = session
            if self._reaper is None:
                self._reaper = threading.Thread(target=self._reap_loop, daemon=True, name="ssh-expiry")
                self._reaper.start()
            return session

    def get(self, session_id, owner_id, auth_digest):
        with self._lock:
            session = self.sessions.get(session_id)
            if not session or session.owner_id != owner_id or session.auth_digest != auth_digest:
                raise HTTPException(404, "ssh_session_not_found")
            if self.expired(session):
                self.close(session_id)
                raise HTTPException(404, "ssh_session_not_found")
            return session

    def attach(self, session_id, owner_id, auth_digest):
        with self._lock:
            session = self.get(session_id, owner_id, auth_digest)
            if session.attached:
                raise HTTPException(409, "ssh_session_in_use")
            session.attached = True
            session.touched = time.monotonic()
            return session

    def close(self, session_id, owner_id=None, auth_digest=None):
        with self._lock:
            session = self.sessions.get(session_id)
            if not session:
                return
            if owner_id is not None and (session.owner_id != owner_id or session.auth_digest != auth_digest):
                raise HTTPException(404, "ssh_session_not_found")
            self.sessions.pop(session_id, None)
        session.handle.close()

    def close_auth(self, auth_digest):
        with self._lock:
            ids = [sid for sid, s in self.sessions.items() if s.auth_digest == auth_digest]
        for sid in ids:
            self.close(sid)

    def close_owner_host(self, owner_id, host_id):
        with self._lock:
            ids = [sid for sid, s in self.sessions.items() if s.owner_id == owner_id and s.host_id == host_id]
        for sid in ids:
            self.close(sid)

    def close_all(self):
        with self._lock:
            ids = list(self.sessions)
        for sid in ids:
            self.close(sid)

    def connected_host_ids(self, owner_id=None, auth_digest=None):
        self.reap()
        with self._lock:
            return {s.host_id for s in self.sessions.values()
                    if (owner_id is None or s.owner_id == owner_id)
                    and (auth_digest is None or s.auth_digest == auth_digest)
                    and s.handle.transport.is_active() and not s.handle.channel.closed}


manager = SSHSessionManager()


def origin_allowed(origin):
    defaults = {
        f"{scheme}://{host}:{port}"
        for host in ["127.0.0.1", "localhost"]
        for scheme, port in [("http", 5173), ("http", 8000), ("http", 8443), ("https", 8443)]
    }
    extra = {value.strip() for value in os.getenv("SSH_ALLOWED_ORIGINS", "").split(",") if value.strip()}
    if not isinstance(origin, str) or origin not in defaults | extra:
        return False
    try:
        parsed = urlsplit(origin)
        return parsed.scheme in ["http", "https"] and parsed.hostname and not parsed.username and not parsed.password and not parsed.path and not parsed.query and not parsed.fragment
    except ValueError:
        return False


def administrator(connection):
    if connection.headers.get("origin") and not origin_allowed(connection.headers["origin"]):
        raise HTTPException(403, "ssh_origin_denied")
    with Session() as s:
        actor = user(connection, s, "admin")
        return actor.id, digest(token(connection))


def json_request(request):
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json":
        raise HTTPException(415, "json_content_type_required")


def connection_parameters(body):
    permitted = {"name", "address", "port", "username", "password", "fingerprint", "host_id", "remember", "use_saved_credential"}
    required = {"name", "address", "port", "username", "fingerprint"}
    if set(body) - permitted or not required <= set(body):
        raise HTTPException(422, "ssh_parameters_invalid")
    for option in ["remember", "use_saved_credential"]:
        if type(body.get(option, False)) is not bool:
            raise HTTPException(422, "ssh_parameters_invalid")
    saved = body.get("use_saved_credential", False)
    try:
        address, port = validate_endpoint(body["address"], body["port"])
    except SSHError as error:
        raise HTTPException(error.status, error.code) from None
    for key, limit in [("name", 120), ("username", 128)]:
        value = body[key]
        if not isinstance(value, str) or not 1 <= len(value) <= limit or (key != "password" and (not value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value))):
            raise HTTPException(422, "ssh_parameters_invalid")
    if saved:
        if "password" in body and body["password"] != "":
            raise HTTPException(422, "ssh_parameters_invalid")
    elif not isinstance(body.get("password"), str) or not 1 <= len(body["password"]) <= 4096:
        raise HTTPException(422, "ssh_parameters_invalid")
    if not isinstance(body["fingerprint"], str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", body["fingerprint"]):
        raise HTTPException(422, "ssh_parameters_invalid")
    host_id = body.get("host_id")
    if saved and host_id is None:
        raise HTTPException(422, "ssh_parameters_invalid")
    if host_id is not None:
        try:
            if not isinstance(host_id, str) or str(uuid.UUID(host_id)) != host_id:
                raise ValueError()
        except ValueError:
            raise HTTPException(422, "ssh_parameters_invalid") from None
    return address, port


def match_profile(profile, body, address, port):
    if profile and (profile.address != address or profile.port != port or profile.username != body["username"] or profile.fingerprint != body["fingerprint"]):
        raise HTTPException(409, "ssh_host_key_changed")


def saved_binding(host_id, owner_id, body, address, port):
    return {"host_id": host_id, "owner_id": owner_id, "address": address, "port": port,
            "username": body["username"], "fingerprint": body["fingerprint"]}


def vault_operation(function, *args):
    try:
        return function(*args)
    except ssh_vault.VaultError as error:
        raise HTTPException(error.status, error.code) from None


@router.post("/api/v1/admin/ssh/host-key")
async def ssh_host_key(request: Request):
    administrator(request)
    json_request(request)
    body = await request.json()
    if set(body) != {"address", "port"}:
        raise HTTPException(422, "ssh_parameters_invalid")
    try:
        address, port = validate_endpoint(body["address"], body["port"])
    except SSHError as error:
        raise HTTPException(error.status, error.code) from None
    return await network_operation(probe_host_key, address, port)


@router.post("/api/v1/admin/ssh/connections")
async def ssh_connect(request: Request):
    actor_id, auth = administrator(request)
    json_request(request)
    body = await request.json()
    address, port = connection_parameters(body)
    host_id = body.get("host_id")
    use_saved = body.get("use_saved_credential", False)
    remember = body.get("remember", False) and not use_saved
    cipher = None
    password = body.get("password", "")
    saved_snapshot = None
    with Session() as s:
        if host_id:
            if not s.get(Host, host_id):
                raise HTTPException(404, "host_not_found")
            profile = s.get(SSHHost, host_id)
            match_profile(profile, body, address, port)
            if use_saved:
                stored = s.get(SSHSavedCredential, (host_id, actor_id))
                if profile is None or stored is None:
                    raise HTTPException(409, "ssh_saved_credential_missing")
                saved_snapshot = stored.ciphertext
    if remember or use_saved:
        cipher = vault_operation(ssh_vault.load_cipher)
    if use_saved:
        password = vault_operation(ssh_vault.decrypt_password, cipher, saved_snapshot,
                                   saved_binding(host_id, actor_id, body, address, port))
    reservation = manager.reserve(actor_id)
    handle, registered, committed = None, None, False
    try:
        try:
            handle = await network_operation(open_shell, address, port, body["username"], password, body["fingerprint"])
        except HTTPException as error:
            if use_saved and error.detail == "ssh_auth_failed":
                raise HTTPException(401, "ssh_saved_auth_failed") from None
            raise
        if await request.is_disconnected():
            raise HTTPException(408, "ssh_request_cancelled")
        with Session.begin() as s:
            # Revalidate authorization after network work; a logout/revocation
            # during authentication must not create a usable remote session.
            user(request, s, "admin")
            if host_id:
                lock(s, "ssh-host:" + host_id)
                row = s.get(Host, host_id)
                if row is None:
                    raise HTTPException(404, "host_not_found")
                profile = s.get(SSHHost, host_id)
                match_profile(profile, body, address, port)
            else:
                row = Host(name=body["name"].strip())
                s.add(row)
                s.flush()
                host_id, profile = row.id, None
            if profile is None:
                s.add(SSHHost(host_id=host_id, address=address, port=port, username=body["username"], fingerprint=body["fingerprint"]))
            # Forget/update and an in-flight saved login serialize on this same
            # owner+host key. Do not resurrect a credential/session forgotten
            # while the remote password exchange was in progress.
            lock(s, "ssh-saved:" + host_id + ":" + actor_id)
            stored = s.get(SSHSavedCredential, (host_id, actor_id))
            if use_saved and (stored is None or stored.ciphertext != saved_snapshot):
                raise HTTPException(409, "ssh_saved_credential_changed")
            if remember:
                encrypted = vault_operation(ssh_vault.encrypt_password, cipher, password,
                                            saved_binding(host_id, actor_id, body, address, port))
                if stored is None:
                    stored = SSHSavedCredential(host_id=host_id, owner_id=actor_id, ciphertext=encrypted)
                    s.add(stored)
                else:
                    stored.ciphertext, stored.updated_at = encrypted, time.time_ns()
                s.add(AuditLog(user_id=actor_id, action="save_ssh_credential", payload={"host_id": host_id}))
            s.add(AuditLog(user_id=actor_id, action="ssh_connect", payload={"host_id": host_id}))
            # Register before releasing the DB lock so a later forget also
            # closes this session; failed DB commits clean it up below.
            registered = manager.commit(reservation, handle, host_id, auth)
            credential_saved = stored is not None
        committed = True
        return {"host_id": host_id, "session_id": registered.id, "expires_at": time.time() + manager.MAX_SECONDS,
                "credential_saved": credential_saved}
    finally:
        manager.release(reservation)
        # Neither request body nor authentication secret enters a result/audit.
        body["password"] = ""
        password = ""
        if registered is not None and not committed:
            manager.close(registered.id)
        elif handle is not None and registered is None:
            handle.close()


@router.delete("/api/v1/admin/ssh/hosts/{host_id}/credential")
async def forget_ssh_credential(host_id: str, request: Request):
    owner_id, _ = administrator(request)
    with Session.begin() as s:
        user(request, s, "admin")
        if not s.get(Host, host_id):
            raise HTTPException(404, "host_not_found")
        lock(s, "ssh-saved:" + host_id + ":" + owner_id)
        stored = s.get(SSHSavedCredential, (host_id, owner_id))
        if stored is not None:
            s.delete(stored)
        await asyncio.to_thread(manager.close_owner_host, owner_id, host_id)
        s.add(AuditLog(user_id=owner_id, action="forget_ssh_credential", payload={"host_id": host_id}))
    return {"status": "forgotten"}


@router.delete("/api/v1/admin/ssh/sessions/{session_id}")
async def ssh_disconnect(session_id: str, request: Request):
    owner, auth = administrator(request)
    manager.get(session_id, owner, auth)
    await asyncio.to_thread(manager.close, session_id, owner, auth)
    return {"status": "closed"}


@router.post("/api/v1/admin/hosts/{host_id}/credentials")
async def agent_credential(host_id: str, request: Request):
    import secrets
    administrator(request)
    json_request(request)
    body = await request.json()
    if set(body) != {"confirm"} or body["confirm"] is not True:
        raise HTTPException(422, "credential_confirmation_required")
    with Session.begin() as s:
        actor = user(request, s, "admin")
        lock(s, "host-credentials:" + host_id)
        if not s.get(Host, host_id):
            raise HTTPException(404, "host_not_found")
        for old in s.scalars(select(HostCredential).where(HostCredential.host_id == host_id)):
            old.revoked = True
        raw = secrets.token_urlsafe(48)
        s.add(HostCredential(id=digest(raw), host_id=host_id))
        s.add(AuditLog(user_id=actor.id, action="rotate_host_credential", payload={"host_id": host_id}))
        return {"host_id": host_id, "credential": raw, "shown_once": True}


@router.websocket("/api/v1/admin/ssh/sessions/{session_id}/terminal")
async def ssh_terminal(websocket: WebSocket, session_id: str):
    session, receiver = None, None
    reason = "ssh_disconnected"
    try:
        if not origin_allowed(websocket.headers.get("origin")):
            await websocket.close(code=1008, reason="ssh_origin_denied")
            return
        owner, auth = administrator(websocket)
        session = manager.attach(session_id, owner, auth)
        await websocket.accept()
        channel = session.handle.channel
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        receiver = asyncio.create_task(websocket.receive())
        window, input_bytes, output_bytes, frames, last_auth = time.monotonic(), 0, 0, 0, 0.0
        while True:
            now = time.monotonic()
            if now - window >= 1:
                window, input_bytes, output_bytes, frames = now, 0, 0, 0
            if manager.expired(session):
                reason = "ssh_session_expired"
                break
            if now - last_auth >= 5:
                try:
                    administrator(websocket)
                    manager.get(session_id, owner, auth)
                except HTTPException:
                    reason = "ssh_auth_revoked"
                    break
                last_auth = now
            if channel.closed or not session.handle.transport.is_active():
                break
            # Apply output backpressure, never collect an unbounded Python queue.
            if output_bytes < 256 * 1024 and channel.recv_ready():
                chunk = channel.recv(min(16384, 256 * 1024 - output_bytes))
                if not chunk:
                    break
                output_bytes += len(chunk)
                text = decoder.decode(chunk)
                if text:
                    await asyncio.wait_for(websocket.send_json({"type": "output", "data": text}), timeout=5)
            done, _ = await asyncio.wait({receiver}, timeout=0.02)
            if receiver not in done:
                continue
            event = receiver.result()
            if event["type"] == "websocket.disconnect":
                break
            raw = event.get("text")
            if not isinstance(raw, str) or len(raw.encode("utf-8")) > 16384:
                reason = "ssh_protocol_invalid"
                break
            try:
                message = bounded_json(raw)
            except (ValueError, RecursionError):
                reason = "ssh_protocol_invalid"
                break
            frames += 1
            if frames > 100:
                reason = "ssh_input_rate_exceeded"
                break
            if not isinstance(message, dict):
                reason = "ssh_protocol_invalid"
                break
            if message.get("type") == "input" and set(message) == {"type", "data"} and isinstance(message["data"], str):
                data = message["data"].encode("utf-8")
                input_bytes += len(data)
                if len(data) > 8192 or input_bytes > 65536:
                    reason = "ssh_input_rate_exceeded"
                    break
                if data:
                    # The channel has a nonblocking timeout; slow remote input
                    # closes rather than tying up the API thread indefinitely.
                    await asyncio.wait_for(asyncio.to_thread(send_input, channel, data), timeout=5)
                    session.touched = now
            elif message.get("type") == "resize" and set(message) == {"type", "cols", "rows"}:
                cols, rows = message["cols"], message["rows"]
                if type(cols) is not int or type(rows) is not int or not 20 <= cols <= 300 or not 5 <= rows <= 120:
                    reason = "ssh_protocol_invalid"
                    break
                # resize_pty sends a protocol request with no response wait.
                await asyncio.wait_for(asyncio.to_thread(channel.resize_pty, width=cols, height=rows), timeout=5)
            else:
                reason = "ssh_protocol_invalid"
                break
            receiver = asyncio.create_task(websocket.receive())
    except HTTPException as error:
        reason = str(error.detail)
    except (WebSocketDisconnect, EOFError, OSError, paramiko.SSHException, asyncio.TimeoutError, SQLAlchemyError):
        reason = "ssh_disconnected"
    finally:
        if receiver is not None and not receiver.done():
            receiver.cancel()
            await asyncio.gather(receiver, return_exceptions=True)
        if session is not None:
            await asyncio.to_thread(manager.close, session.id)
        try:
            await asyncio.wait_for(websocket.send_json({"type": "closed", "reason": reason}), timeout=1)
        except (RuntimeError, WebSocketDisconnect, OSError, asyncio.TimeoutError):
            pass
        try:
            await websocket.close(code=1000 if session is not None else 1008, reason=reason)
        except (RuntimeError, WebSocketDisconnect, OSError):
            pass


def send_input(channel, data):
    offset = 0
    while offset < len(data):
        sent = channel.send(data[offset:])
        if sent <= 0:
            raise EOFError()
        offset += sent
