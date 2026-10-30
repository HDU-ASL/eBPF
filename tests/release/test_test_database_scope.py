"""A test invocation must reject URL overrides before opening any connection."""
import importlib
from types import SimpleNamespace

import pytest


@pytest.mark.parametrize("suffix", ["?host=remote-manager", "?port=5432", "?dbname=hostsec", "?user=other-owner", "?sslmode=require"])
def test_pytest_database_guard_rejects_connection_query_before_creation(monkeypatch, suffix):
    module = importlib.import_module("tests.conftest")
    monkeypatch.setenv("TEST_DATABASE_URL", "postgresql+psycopg://hostsec:fixture-placeholder@127.0.0.1:55432/hostsec" + suffix)
    def forbidden(*args, **kwargs):
        pytest.fail("unsafe test URL attempted to open a database")
    monkeypatch.setattr(module.psycopg, "connect", forbidden)
    with pytest.raises(RuntimeError):
        module.pytest_configure(SimpleNamespace(args=["tests/integration"]))


@pytest.mark.parametrize("key", ["PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR"])
def test_pytest_database_guard_rejects_inherited_routing_before_connect(monkeypatch, key):
    module = importlib.import_module("tests.conftest")
    monkeypatch.setenv(key, "fixture-routing-never-connect")
    def forbidden(*args, **kwargs):
        pytest.fail("unsafe test environment attempted to open a database")
    monkeypatch.setattr(module.psycopg, "connect", forbidden)
    with pytest.raises(RuntimeError, match=key):
        module.pytest_configure(SimpleNamespace(args=["tests/integration"]))
