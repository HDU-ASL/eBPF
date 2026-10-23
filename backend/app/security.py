import hashlib
import hmac
import secrets
import time

from fastapi import HTTPException, Request
from sqlalchemy import select

from backend.app.domain.models import User, UserSession, HostCredential


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def hash_password(password):
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)
    return "scrypt$" + salt.hex() + "$" + key.hex()


def check_password(password, stored):
    try:
        _, salt, expected = stored.split("$")
        actual = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1)
        return hmac.compare_digest(actual.hex(), expected)
    except (ValueError, TypeError):
        return False


def token(request):
    auth = request.headers.get("Authorization", "")
    return auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else request.cookies.get("hostsec_session", "")


def user(request, session, required="viewer"):
    value = token(request)
    record = session.get(UserSession, digest(value)) if value else None
    if not record or int(record.expires_at) <= time.time_ns():
        raise HTTPException(401, "session_required")
    actor = session.get(User, record.user_id)
    levels = {"viewer": 0, "analyst": 1, "admin": 2}
    if not actor or actor.disabled:
        raise HTTPException(401, "session_revoked")
    if levels[actor.role] < levels[required]:
        raise HTTPException(403, "role_denied")
    return actor


def host(request, session):
    value = token(request)
    record = session.get(HostCredential, digest(value)) if value else None
    if not record or record.revoked:
        raise HTTPException(401, "host_credential_required")
    return record.host_id


def lock(session, key):
    # Stable 63-bit transaction lock serializes conflicts without sequence assumptions.
    from sqlalchemy import text
    number = int(hashlib.sha256(key.encode()).hexdigest()[:15], 16)
    session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": number})


def try_lock(session, key):
    from sqlalchemy import text
    number = int(hashlib.sha256(key.encode()).hexdigest()[:15], 16)
    return bool(session.scalar(text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": number}))
