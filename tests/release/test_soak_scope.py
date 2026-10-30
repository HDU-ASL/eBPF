"""Public child flags cannot turn a correctness experiment into app DB writes."""
import pytest

from experiments.soak import validate_sample_database


@pytest.mark.parametrize("url", [None, "postgresql+psycopg://hostsec@127.0.0.1:55432/hostsec", "postgresql://hostsec@example.com/hostsec_soak_" + "a" * 32, "postgresql://hostsec@localhost/hostsec_test_" + "a" * 32])
def test_soak_child_refuses_application_or_external_database(url):
    with pytest.raises(ValueError):
        validate_sample_database({}, url, "fixture-token-long-enough")


def test_soak_child_binds_disposable_database_and_requires_parent_token():
    name = "hostsec_soak_" + "a" * 32
    url = "postgresql+psycopg://hostsec@127.0.0.1/" + name
    validate_sample_database({"database_name": name}, url, "fixture-token-long-enough")
    with pytest.raises(ValueError):
        validate_sample_database({"database_name": "hostsec_soak_" + "b" * 32}, url, "fixture-token-long-enough")
    with pytest.raises(ValueError):
        validate_sample_database({}, url, None)


@pytest.mark.parametrize("override", ["host=remote-manager", "port=5432", "dbname=hostsec", "user=other-owner", "sslmode=require"])
def test_soak_child_rejects_query_override_of_disposable_database(override):
    name = "hostsec_soak_" + "a" * 32
    url = "postgresql+psycopg://hostsec@127.0.0.1/" + name + "?" + override
    with pytest.raises(ValueError):
        validate_sample_database({"database_name": name}, url, "fixture-token-long-enough")


@pytest.mark.parametrize("key", ["PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGSYSCONFDIR"])
def test_soak_child_refuses_inherited_connection_routing(monkeypatch, key):
    monkeypatch.setenv(key, "fixture-routing-never-connect")
    with pytest.raises(ValueError, match=key):
        validate_sample_database({}, "postgresql+psycopg://hostsec@127.0.0.1/hostsec_soak_" + "a" * 32, "fixture-token-long-enough")
