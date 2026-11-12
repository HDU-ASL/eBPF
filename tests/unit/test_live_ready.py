"""Independent actions cannot begin before actual collector readiness."""
import json
from types import SimpleNamespace
import uuid

import pytest

from scripts.live_ready import AgentReadyError, wait_for_agent_ready


def marker(pid=73, host_id="fixture-host"):
    return {"status": "ready", "pid": pid, "host_id": host_id, "agent_epoch": str(uuid.uuid4()),
            "stage": "probes_attached_ring_reader_open"}


def test_slow_kernel_attach_does_not_release_actions_after_a_fixed_one_second(tmp_path):
    path = tmp_path / "ready.json"
    elapsed = [0.0]
    actions = []
    def sleep(seconds):
        elapsed[0] += seconds
        if 1 <= elapsed[0] < 7:
            path.write_text('{"status":', encoding="utf-8")
        if elapsed[0] >= 7:
            path.write_text(json.dumps(marker()), encoding="utf-8")
    process = SimpleNamespace(pid=73, poll=lambda: None)
    ready = wait_for_agent_ready(process, path, "fixture-host", timeout=15, poll_interval=0.5,
                                 clock=lambda: elapsed[0], sleep=sleep)
    actions.append("start-helper")
    assert ready["wait_seconds"] == 7 and actions == ["start-helper"]


def test_early_exit_is_reported_without_releasing_actions(tmp_path):
    process = SimpleNamespace(pid=73, poll=lambda: 17)
    with pytest.raises(AgentReadyError) as failure:
        wait_for_agent_ready(process, tmp_path / "ready.json", "fixture-host")
    assert failure.value.code == "agent_exited_before_ready" and failure.value.exit_code == 17


def test_exit_after_marker_read_is_still_a_failed_start(tmp_path):
    path = tmp_path / "ready.json"
    path.write_text(json.dumps(marker()), encoding="utf-8")
    returns = iter([None, 9])
    process = SimpleNamespace(pid=73, poll=lambda: next(returns))
    with pytest.raises(AgentReadyError, match="agent_exited_before_ready"):
        wait_for_agent_ready(process, path, "fixture-host")


def test_missing_readiness_has_bounded_timeout(tmp_path):
    elapsed = [0.0]
    process = SimpleNamespace(pid=73, poll=lambda: None)
    with pytest.raises(AgentReadyError, match="agent_ready_timeout"):
        wait_for_agent_ready(process, tmp_path / "ready.json", "fixture-host", timeout=3, poll_interval=0.5,
                             clock=lambda: elapsed[0], sleep=lambda n: elapsed.__setitem__(0, elapsed[0] + n))
    assert elapsed[0] == 3


@pytest.mark.parametrize("change,code", [
    ({"pid": 74}, "agent_ready_identity_mismatch"),
    ({"pid": True}, "agent_ready_identity_mismatch"),
    ({"host_id": "other-host"}, "agent_ready_identity_mismatch"),
    ({"agent_epoch": "not-an-epoch"}, "agent_ready_marker_invalid"),
    ({"stage": "loading"}, "agent_ready_marker_invalid"),
    ({"status": "starting"}, "agent_ready_marker_invalid"),
])
def test_stale_or_wrong_process_marker_cannot_release_actions(tmp_path, change, code):
    path = tmp_path / "ready.json"
    path.write_text(json.dumps({**marker(), **change}), encoding="utf-8")
    with pytest.raises(AgentReadyError) as failure:
        wait_for_agent_ready(SimpleNamespace(pid=73, poll=lambda: None), path, "fixture-host")
    assert failure.value.code == code
