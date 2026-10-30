"""Real PostgreSQL tests use an isolated database created for this pytest run."""
import json
import os
import secrets
import uuid
from pathlib import Path
import pytest
import psycopg
from psycopg import sql
from sqlalchemy.engine import make_url

ROOT=Path(__file__).resolve().parents[1]
_original=os.environ.get("DATABASE_URL")
_db=None
_maintenance=None


def pytest_configure(config):
    global _db,_maintenance
    if not any("integration" in arg for arg in config.args):
        return
    routing=[key for key in ["PGHOSTADDR","PGSERVICE","PGSERVICEFILE","PGSYSCONFDIR"] if os.getenv(key)]
    if routing:raise RuntimeError("Test database routing environment is not allowed: "+",".join(routing))
    source=os.getenv("TEST_DATABASE_URL") or json.loads((ROOT/".local/runtime.json").read_text())["database_url"]
    url=make_url(source)
    if url.drivername!="postgresql+psycopg" or url.query or url.host not in ["127.0.0.1","localhost","postgres"]:
        raise RuntimeError("Test database must be project-local or explicit isolated CI service")
    _db="hostsec_test_"+uuid.uuid4().hex
    _maintenance=url.set(drivername="postgresql",database="postgres").render_as_string(hide_password=False)
    with psycopg.connect(_maintenance,autocommit=True) as c:
        c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(_db)))
    os.environ["DATABASE_URL"]=url.set(database=_db).render_as_string(hide_password=False)
    from alembic.config import Config
    from alembic import command
    command.upgrade(Config(str(ROOT/"backend/alembic.ini")),"head")


def pytest_unconfigure(config):
    if _db:
        from backend.app.db import engine
        engine.dispose()
        with psycopg.connect(_maintenance,autocommit=True) as c:
            c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(_db)))
    if _original is None:os.environ.pop("DATABASE_URL",None)
    else:os.environ["DATABASE_URL"]=_original


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from backend.app.api.main import app
    return TestClient(app,base_url="https://testserver")


@pytest.fixture
def actors():
    from backend.app.db import Session
    from backend.app.domain.models import User,UserSession,Host,HostCredential
    from backend.app.security import hash_password,digest
    import time
    data={}
    with Session.begin() as s:
        for role in ["admin","analyst","viewer"]:
            actor=User(username=role+"-"+uuid.uuid4().hex,password_hash=hash_password(secrets.token_urlsafe(16)),role=role)
            s.add(actor);s.flush()
            raw=secrets.token_urlsafe(32);s.add(UserSession(id=digest(raw),user_id=actor.id,expires_at=time.time_ns()+3600*10**9))
            data[role]={"Authorization":"Bearer "+raw}
            data[role+"_id"]=actor.id
        host=Host(name="test-host");s.add(host);s.flush()
        raw=secrets.token_urlsafe(32);s.add(HostCredential(id=digest(raw),host_id=host.id))
        data["host"]={"Authorization":"Bearer "+raw};data["host_id"]=host.id
    return data
