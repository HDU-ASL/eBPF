import json

import pytest

from scripts.live_rules import LiveRuleSession, RULE_IDS


class Response:
    def __init__(self, value, status=200):
        self.value, self.status_code = value, status
    def json(self): return self.value
    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError("fixture_http_" + str(self.status_code))


class RulesAPI:
    def __init__(self, paginated=False):
        self.active = {rule: rule + ":1" for rule in sorted(RULE_IDS)}
        self.rows = {version: {"id": version, "rule_id": rule, "active": True, "config": {"marker": "private-canary-configuration"}} for rule, version in self.active.items()}
        self.calls = []
        self.paginated, self.before_activate, self.uncertain = paginated, None, False
    def operator_activate(self, rule):
        version = rule + ":9000"
        self.rows[version] = {"id": version, "rule_id": rule, "active": True, "config": {"version": "operator"}}
        self.active[rule] = version
        return version
    def get(self, path, params=None):
        self.calls.append(("GET", path, params))
        if self.paginated and not params.get("cursor"):
            return Response({"items": [{"id": "old:" + str(i), "rule_id": "old", "active": False} for i in range(100)], "next_cursor": "next-page"})
        rows = [{**row, "active": self.active.get(row["rule_id"]) == row["id"]} for row in self.rows.values()]
        return Response({"items": rows, "next_cursor": None})
    def post(self, path, json=None):
        self.calls.append(("POST", path, json))
        if "/rules/" in path and path.endswith("/versions"):
            rule = path.split("/")[-2]
            version = rule + ":" + str(1 + sum(row["rule_id"] == rule for row in self.rows.values()))
            self.rows[version] = {"id": version, "rule_id": rule, "active": False, "config": json}
            return Response({"id": version})
        version = path.split("/")[-2]
        if path.endswith("/replays"):
            return Response({"status": "pass"})
        if path.endswith("/activate"):
            rule = self.rows[version]["rule_id"]
            if self.before_activate:
                self.before_activate(version, json)
            if self.active[rule] != json["expected_active_version_id"]:
                return Response({"error": "active_rule_version_conflict"}, 409)
            self.active[rule] = version
            if self.uncertain:
                self.uncertain = False
                raise ConnectionError("fixture lost response after commit")
            return Response({"status": "activated", "id": version})
        raise AssertionError("unexpected fixture path")


def test_live_rule_inventory_paginates_and_journals_originals_before_mutations(tmp_path):
    api = RulesAPI(paginated=True)
    checkpoint = tmp_path / "rule-versions.json"
    session = LiveRuleSession(api, checkpoint)
    originals = session.begin()
    data = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert len(originals) == 4 and len(api.calls) == 2
    assert all(call[0] == "GET" for call in api.calls)
    assert set(data["previous"]) == set(api.active.values()) and data["temporary"] == []
    assert "private-canary-configuration" not in checkpoint.read_text(encoding="utf-8")


def test_live_activation_has_durable_pending_checkpoint_and_cas(tmp_path):
    api = RulesAPI()
    checkpoint = tmp_path / "rule-versions.json"
    session = LiveRuleSession(api, checkpoint)
    original = session.begin()[0]
    def before(version, body):
        data = json.loads(checkpoint.read_text(encoding="utf-8"))
        row = next(row for row in data["rules"] if row["rule_id"] == original["rule_id"])
        assert row["phase"] == "activation_pending"
        assert version in row["temporary_version_ids"]
        assert body["expected_active_version_id"] == original["id"]
    api.before_activate = before
    temporary = session.activate(original, {"version": "fixture"})
    assert temporary in json.loads(checkpoint.read_text(encoding="utf-8"))["temporary"]
    assert session.data["rules"][0]["phase"] == "active"


def test_uncertain_activation_commit_is_still_owned_and_can_be_restored(tmp_path):
    api = RulesAPI()
    session = LiveRuleSession(api, tmp_path / "rules.json")
    original = session.begin()[0]
    api.uncertain = True
    with pytest.raises(ConnectionError):
        session.activate(original, {"version": "fixture"})
    assert api.active[original["rule_id"]] != original["id"]
    result = session.restore()
    assert result["status"] == "restored"
    assert api.active[original["rule_id"]] == original["id"]


def test_live_cleanup_preserves_operator_override_and_restores_other_owned_changes(tmp_path):
    api = RulesAPI()
    session = LiveRuleSession(api, tmp_path / "rules.json")
    originals = session.begin()
    for original in originals[:2]:
        session.activate(original, {"version": "fixture"})
    changed = originals[0]["rule_id"]
    operator_version = api.operator_activate(changed)
    result = session.restore()
    assert result["status"] == "blocked"
    assert api.active[changed] == operator_version
    assert api.active[originals[1]["rule_id"]] == originals[1]["id"]
    assert result["rules"][0]["phase"] == "operator_change_preserved"
    assert result["rules"][0]["current_active_version_ids"] == [operator_version]


def test_live_cleanup_cas_refuses_racing_operator_activation(tmp_path):
    api = RulesAPI()
    session = LiveRuleSession(api, tmp_path / "rules.json")
    original = session.begin()[0]
    session.activate(original, {"version": "fixture"})
    def race(version, body):
        if version == original["id"]:
            api.operator_activate(original["rule_id"])
    api.before_activate = race
    result = session.restore()
    assert result["status"] == "blocked"
    assert api.active[original["rule_id"]] == original["rule_id"] + ":9000"
    assert result["rules"][0]["phase"] == "restoration_unconfirmed"


def test_live_cleanup_can_use_persisted_checkpoint_after_process_loss(tmp_path):
    api = RulesAPI()
    checkpoint = tmp_path / "rules.json"
    session = LiveRuleSession(api, checkpoint)
    original = session.begin()[0]
    session.activate(original, {"version": "fixture"})
    before = checkpoint.read_bytes()
    recovered = LiveRuleSession.recover(api, checkpoint)
    assert recovered.restore()["status"] == "restored"
    assert api.active[original["rule_id"]] == original["id"]
    assert recovered.path != checkpoint and recovered.path.is_file()
    assert checkpoint.read_bytes() == before


def test_recovery_rejects_cross_rule_version_ids_before_any_api_call(tmp_path):
    api = RulesAPI()
    checkpoint = tmp_path / "rules.json"
    session = LiveRuleSession(api, checkpoint)
    session.begin()
    data = json.loads(checkpoint.read_text(encoding="utf-8"))
    data["rules"][0]["original_version_id"] = data["rules"][1]["original_version_id"]
    checkpoint.write_text(json.dumps(data), encoding="utf-8")
    calls = len(api.calls)
    with pytest.raises(ValueError, match="version_id_invalid"):
        LiveRuleSession.recover(api, checkpoint)
    assert len(api.calls) == calls
