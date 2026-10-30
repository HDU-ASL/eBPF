import json

import pytest

from scripts import localdb
from scripts.isolation import PG_ROUTING_ENV


@pytest.mark.parametrize("failure", [SystemExit(70), OSError("fixture initdb could not start")])
def test_failed_initdb_removes_plaintext_temporary_password(tmp_path, monkeypatch, failure):
    private = tmp_path / ".local"
    private.mkdir()
    configuration = private / "runtime.json"
    configuration.write_text(json.dumps({"database_url": "postgresql+psycopg://hostsec:fixture-private-password@127.0.0.1:55432/hostsec"}), encoding="utf-8")
    before = configuration.read_bytes()
    cache = tmp_path / "cache"
    binary = cache / "pgsql/bin"
    binary.mkdir(parents=True)
    monkeypatch.setattr(localdb, "ROOT", tmp_path)
    monkeypatch.setattr(localdb, "LOCAL", private)
    monkeypatch.setattr(localdb, "CACHE", cache)
    monkeypatch.setattr(localdb, "BIN", binary)
    monkeypatch.setattr(localdb, "DATA", cache / "pgdata")
    monkeypatch.setenv("PGPASSWORD", "previous-fixture-value")
    def failed_initialize(arguments):
        assert arguments[0] == str(binary / "initdb.exe")
        assert (cache / "initdb.pw").read_text(encoding="utf-8") == "fixture-private-password"
        raise failure
    monkeypatch.setattr(localdb, "run", failed_initialize)
    with pytest.raises(type(failure)):
        localdb.start()
    assert not (cache / "initdb.pw").exists()
    assert configuration.read_bytes() == before


@pytest.mark.parametrize("name", PG_ROUTING_ENV)
def test_direct_localdb_start_rejects_routing_environment_before_side_effects(tmp_path, monkeypatch, name):
    monkeypatch.setenv(name, "fixture-private-routing-target")
    monkeypatch.setattr(localdb, "LOCAL", tmp_path / ".local")
    monkeypatch.setattr(localdb, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(localdb, "run", lambda *args: pytest.fail("must not launch a database tool"))
    with pytest.raises(RuntimeError, match="database_routing_environment_rejected") as captured:
        localdb.start()
    assert name in str(captured.value) and "fixture-private-routing-target" not in str(captured.value)
    assert not (tmp_path / ".local").exists() and not (tmp_path / "cache").exists()
