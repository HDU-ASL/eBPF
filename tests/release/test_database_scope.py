"""No connection is opened while testing database URL admission boundaries."""
import os
import runpy

import pytest
from sqlalchemy.engine import make_url

from scripts import isolation

LOCAL = "postgresql+psycopg://hostsec:fixture-canary@127.0.0.1:55432/hostsec"
QUERIES = ["host=remote-manager", "port=5432", "dbname=production", "user=other-owner"]


@pytest.mark.parametrize("query,key,value", [
    (QUERIES[0], "host", "remote-manager"),
    (QUERIES[1], "port", "5432"),
    (QUERIES[2], "dbname", "production"),
    (QUERIES[3], "user", "other-owner"),
])
def test_dialect_query_really_overrides_authority_and_guard_rejects(query, key, value):
    source = LOCAL + "?" + query
    url = make_url(source)
    assert (url.host, url.port, url.database, url.username) == ("127.0.0.1", 55432, "hostsec", "hostsec")
    _, arguments = url.get_dialect()().create_connect_args(url)
    assert str(arguments[key]) == value
    with pytest.raises(RuntimeError, match="without_query"):
        isolation.validated_local_database_url(source)


@pytest.mark.parametrize("source", [LOCAL + "?" + query for query in QUERIES] + [
    LOCAL.replace("postgresql+psycopg", "postgresql"),
    LOCAL.replace("127.0.0.1", "remote-manager"),
])
def test_isolation_rejects_before_connect_or_environment_change(monkeypatch, source):
    monkeypatch.setenv("TEST_DATABASE_URL", source)
    monkeypatch.setenv("DATABASE_URL", "preserve-caller-binding")
    monkeypatch.setattr(isolation.psycopg, "connect", lambda *args, **kwargs: pytest.fail("must reject before connecting"))
    with pytest.raises(RuntimeError, match="isolated_local_database"):
        with isolation.isolated_database():
            pytest.fail("invalid database URL admitted")
    assert os.environ["DATABASE_URL"] == "preserve-caller-binding"


@pytest.mark.parametrize("source", [LOCAL, LOCAL.replace("127.0.0.1", "localhost"), LOCAL.replace("127.0.0.1", "postgres")])
def test_explicit_local_or_ci_database_without_overrides_is_admitted(source):
    assert isolation.validated_local_database_url(source).drivername == "postgresql+psycopg"


@pytest.mark.parametrize("query", QUERIES)
def test_browser_database_rejects_override_before_any_connect(monkeypatch, tmp_path, query):
    monkeypatch.setenv("TEST_DATABASE_URL", LOCAL + "?" + query)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setattr(isolation.psycopg, "connect", lambda *args, **kwargs: pytest.fail("browser test must not connect"))
    with pytest.raises(RuntimeError, match="isolated_local_database"):
        runpy.run_path(str(isolation.ROOT / "scripts/web_e2e.py"))


@pytest.mark.parametrize("name", isolation.PG_ROUTING_ENV)
def test_routing_environment_is_rejected_before_any_database_action(monkeypatch, name):
    monkeypatch.setenv(name, "fixture-private-routing-target")
    monkeypatch.setenv("TEST_DATABASE_URL", LOCAL)
    monkeypatch.setattr(isolation.psycopg, "connect", lambda *args, **kwargs: pytest.fail("must not connect"))
    with pytest.raises(RuntimeError, match="database_routing_environment_rejected") as captured:
        with isolation.isolated_database():
            pytest.fail("routing environment admitted")
    assert name in str(captured.value) and "fixture-private-routing-target" not in str(captured.value)
