"""Private live-acceptance HTTP and capture of this run's exact rule versions."""
import copy
import ssl

import httpx

from scripts.cloud_agent import validate_api_url


def loopback_client(api_url, token, timeout=30):
    endpoint = validate_api_url(api_url)
    if endpoint.hostname not in ["localhost", "127.0.0.1", "::1"]:
        raise ValueError("live_acceptance_loopback_required")
    return httpx.Client(base_url=api_url, headers={"Authorization": "Bearer " + token}, verify=ssl.create_default_context(), timeout=timeout, follow_redirects=False, trust_env=False)


def capture_alerts(client, host_id, rule_versions):
    captured, cursor, seen = [], None, set()
    for _ in range(1000):
        params = {"space": "live", "host_id": host_id, "match_status": "matched", "limit": 100}
        if cursor:
            params["cursor"] = cursor
        response = client.get("/api/v1/alerts", params=params)
        response.raise_for_status()
        value = response.json()
        captured.extend(copy.deepcopy(row) for row in value["items"] if row.get("rule_version") in rule_versions and row.get("match_status", "matched") == "matched")
        cursor = value.get("next_cursor")
        if not cursor:
            return captured
        if cursor in seen:
            raise RuntimeError("alert_pagination_did_not_advance")
        seen.add(cursor)
    raise RuntimeError("live_alert_inventory_capacity_exceeded")


def observed_alerts(captured, rule_versions, observed_event_ids):
    ids = set(observed_event_ids)
    return [copy.deepcopy(row) for row in captured if row.get("rule_version") in rule_versions and row.get("match_status", "matched") == "matched" and row.get("seed_event_ids") and set(row["seed_event_ids"]) <= ids]
