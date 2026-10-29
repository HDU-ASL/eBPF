"""Disposable databases only; credentials travel in the environment, never argv/logs."""
import json,os,uuid
from contextlib import contextmanager
from pathlib import Path
import psycopg
from psycopg import sql
from sqlalchemy.engine import make_url
ROOT=Path(__file__).resolve().parents[1]
@contextmanager
def isolated_database(prefix="hostsec_experiment_"):
    source=os.getenv("TEST_DATABASE_URL") or os.getenv("DATABASE_URL") or json.loads((ROOT/".local/runtime.json").read_text())["database_url"]
    url=make_url(source)
    if url.host not in ["localhost","127.0.0.1","postgres"]:raise RuntimeError("isolated local database required")
    maintenance=url.set(drivername="postgresql",database="postgres").render_as_string(hide_password=False)
    name=prefix+uuid.uuid4().hex;old=os.getenv("DATABASE_URL")
    with psycopg.connect(maintenance,autocommit=True) as c:c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    os.environ["DATABASE_URL"]=url.set(database=name).render_as_string(hide_password=False)
    try:
        from alembic import command
        from alembic.config import Config
        command.upgrade(Config(str(ROOT/"backend/alembic.ini")),"head")
        yield name
    finally:
        from backend.app.db import engine
        engine.dispose()
        with psycopg.connect(maintenance,autocommit=True) as c:c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(name)))
        if old is None:os.environ.pop("DATABASE_URL",None)
        else:os.environ["DATABASE_URL"]=old
