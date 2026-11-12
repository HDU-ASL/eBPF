import json
import pytest
from scripts.live_handoff import hold_for_analysis


def test_default_never_holds_or_writes(tmp_path):
    hold_for_analysis(tmp_path, {}, 0)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("seconds", [-1, 601, True, "20"])
def test_invalid_hold_rejected(tmp_path, seconds):
    with pytest.raises(ValueError):
        hold_for_analysis(tmp_path, {}, seconds)


def test_matching_release_finishes_only_after_stopped_handoff(tmp_path):
    def release(_):
        saved = json.loads((tmp_path / "fullflow-handoff.json").read_text())
        assert saved["collection_stopped"] and saved["source_origin"] == "live"
        (tmp_path / "fullflow-release.json").write_text(json.dumps({"run_name": tmp_path.name, "release": True}))
    hold_for_analysis(tmp_path, {"source_origin": "live"}, 1, sleep=release)
    assert json.loads((tmp_path / "fullflow-handoff-status.json").read_text())["status"] == "released"


def test_timeout_keeps_evidence_for_existing_restoration_finalizer(tmp_path):
    ticks = iter([0, 0, 2])
    with pytest.raises(TimeoutError):
        hold_for_analysis(tmp_path, {}, 1, clock=lambda: next(ticks), sleep=lambda _: None)
    assert json.loads((tmp_path / "fullflow-handoff-status.json").read_text())["status"] == "timed_out"
    assert (tmp_path / "fullflow-handoff.json").exists()


def test_wrong_run_release_never_acknowledged(tmp_path):
    def release(_):
        (tmp_path / "fullflow-release.json").write_text(json.dumps({"run_name": "different-run", "release": True}))
    with pytest.raises(ValueError):
        hold_for_analysis(tmp_path, {}, 1, sleep=release)


def test_never_overwrites_previous_gate(tmp_path):
    old = tmp_path / "fullflow-handoff.json"
    old.write_text("preserve")
    with pytest.raises(FileExistsError):
        hold_for_analysis(tmp_path, {}, 1)
    assert old.read_text() == "preserve"
