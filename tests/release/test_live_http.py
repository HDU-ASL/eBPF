import ssl
from types import SimpleNamespace

import pytest

from scripts import live_http


def test_live_http_excludes_proxies_and_preserves_explicit_tls_verification(monkeypatch):
    options = {}
    def client(**kwargs):
        options.update(kwargs)
        return object()
    monkeypatch.setattr(live_http, "httpx", SimpleNamespace(Client=client))
    live_http.loopback_client("https://localhost:8443", "fixture-placeholder")
    assert options["trust_env"] is False and options["follow_redirects"] is False
    assert options["verify"].verify_mode == ssl.CERT_REQUIRED
    assert options["verify"].check_hostname is True


def test_nonlocal_live_http_endpoint_is_rejected_before_client_creation(monkeypatch):
    monkeypatch.setattr(live_http, "httpx", SimpleNamespace(Client=lambda **kwargs: pytest.fail("must not construct a nonlocal client")))
    with pytest.raises(ValueError, match="loopback"):
        live_http.loopback_client("https://outside.invalid", "fixture-placeholder")


def test_captured_alerts_require_exact_run_versions_and_survive_later_rule_restoration():
    current = {"id": "current", "rule_version": "live-this-run", "match_status": "matched", "seed_event_ids": ["observed-1"], "category": "sensitive_file"}
    old = {**current, "id": "prior-run", "rule_version": "live-a-previous-run"}
    invalidated = {**current, "id": "invalidated", "match_status": "invalidated"}
    calls = []
    class Response:
        def __init__(self, value): self.value = value
        def raise_for_status(self): pass
        def json(self): return self.value
    class Client:
        def get(self, path, params):
            calls.append(params)
            return Response({"items": [current], "next_cursor": None} if params.get("cursor") else {"items": [old, invalidated], "next_cursor": "next-page"})
    captured = live_http.capture_alerts(Client(), "fixture-host", {"live-this-run"})
    assert [row["id"] for row in captured] == ["current"] and len(calls) == 2
    current["match_status"] = "invalidated"
    current["seed_event_ids"].append("later-context")
    valid = live_http.observed_alerts(captured, {"live-this-run"}, {"observed-1"})
    assert len(valid) == 1 and valid[0]["match_status"] == "matched"
    assert live_http.observed_alerts(captured, {"live-this-run"}, {"different-run-event"}) == []
