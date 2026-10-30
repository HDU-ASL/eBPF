import pytest


@pytest.mark.parametrize("value", ["1e400", "-1e400"])
def test_json_overflow_is_rejected_before_database_serialization(client, actors, value):
    response = client.post("/api/v1/agent/heartbeat", headers={**actors["host"], "Content-Type": "application/json"}, content='{"mode":"live","counters":{"unknown":' + value + '}}')
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_json"


@pytest.mark.parametrize("counters", [r'{"broken":"\ud800"}', r'{"\ud800":"value"}', r'{"broken":"\u0000"}', r'{"\u0000":"value"}'])
def test_unpersistable_json_text_is_rejected_at_api_boundary(client, actors, counters):
    response = client.post("/api/v1/agent/heartbeat", headers={**actors["host"], "Content-Type": "application/json"}, content='{"mode":"live","counters":' + counters + '}')
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_json"
