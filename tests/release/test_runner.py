"""Use a temporary evidence root and stubbed progress; never touch real stages."""
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import run as runner


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    updates = []
    monkeypatch.setattr(runner, "update_progress", lambda target, mode, status, *args: updates.append((target, mode, status)))
    return tmp_path, updates


def evidence(root):
    runs = list((root / "artifacts").iterdir())
    assert len(runs) == 1
    return runs[0], json.loads((runs[0] / "manifest.json").read_text()), json.loads((runs[0] / "results.json").read_text())


@pytest.mark.parametrize("target", ["test-release", "test-analysis", "ci"])
def test_fixture_targets_cannot_be_relabelled_real_model(workspace, monkeypatch, target):
    root, updates = workspace
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: pytest.fail("rejected mode cannot execute a child"))
    assert runner.main([target, "--mode", "real_model"]) == 1
    _, manifest, result = evidence(root)
    assert manifest["verification_mode"] == "fixture"
    assert manifest["requested_verification_mode"] == "real_model"
    assert manifest["subprocess_started"] is False
    assert result["commands"] == [] and result["failure"]["code"] == "target_mode_not_allowed"
    assert updates == [(target, "fixture", "fail")]
    assert not (root / "progress").exists()


@pytest.mark.parametrize("target,mode", [("live-model", "fixture"), ("live-process", "fixture"), ("doctor-live", "real_model")])
def test_external_targets_reject_fixture_or_wrong_external_mode(workspace, monkeypatch, target, mode):
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: pytest.fail("rejected mode cannot execute a child"))
    assert runner.main([target, "--mode", mode]) == 1
    _, manifest, result = evidence(workspace[0])
    assert manifest["verification_mode"] == ("real_model" if target == "live-model" else "live")
    assert result["failure"]["phase"] == "mode_validation"


@pytest.mark.parametrize("target", ["unknown-target", "live-does-not-exist", "../../escape"])
def test_unknown_target_has_complete_nonexecuted_evidence_inside_artifacts(workspace, monkeypatch, target):
    root, updates = workspace
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: pytest.fail("unknown target cannot execute a child"))
    assert runner.main([target]) == 1
    directory, manifest, result = evidence(root)
    assert directory.resolve().is_relative_to((root / "artifacts").resolve())
    assert all((directory / name).is_file() for name in ["environment.json", "manifest.json", "results.json", "stdout.log", "stderr.log"])
    assert result["failure"]["code"] == "unknown_target" and result["commands"] == []
    assert manifest["subprocess_started"] is False


def test_spawn_error_is_not_reported_as_an_executed_command_or_exit_code(workspace, monkeypatch):
    def fail(*args, **kwargs):
        raise FileNotFoundError("controlled missing executable")
    monkeypatch.setattr(runner.subprocess, "run", fail)
    assert runner.main(["test-release"]) == 1
    _, manifest, result = evidence(workspace[0])
    assert result["commands"][0]["executed"] is False
    assert result["commands"][0]["exit_code"] is None
    assert result["failure"]["code"] == "command_not_started"
    assert manifest["subprocess_started"] is False


@pytest.mark.parametrize("arguments,script,mode", [
    (["demo", "--mode", "live"], "scripts/live.py", "live"),
    (["demo"], "scripts/replay.py", "fixture"),
    (["live-model"], "scripts/live_model.py", "real_model"),
    (["doctor-live"], "scripts/doctor.py", "live"),
])
def test_allowed_modes_route_to_the_matching_implementation(workspace, monkeypatch, arguments, script, mode):
    calls = []
    monkeypatch.setattr(runner.subprocess, "run", lambda command, **kwargs: calls.append(command) or SimpleNamespace(returncode=3, stdout="blocked fixture response", stderr=""))
    assert runner.main(arguments) == 3
    _, manifest, result = evidence(workspace[0])
    assert calls[0][1] == script and manifest["verification_mode"] == mode
    assert result["commands"][0]["executed"] is True and result["commands"][0]["exit_code"] == 3


def test_runner_does_not_change_caller_environment_or_cwd_and_redacts_commands(workspace, monkeypatch, capsys):
    root, _ = workspace
    monkeypatch.setenv("EVIDENCE_DIR", "caller-evidence-directory")
    monkeypatch.setenv("PYTHONOPTIMIZE", "1")
    monkeypatch.setenv("RUNNER_TEST_SECRET", "fixture-secret-command-value")
    before = Path.cwd()
    child = {}
    def run(command, **kwargs):
        child.update({key: kwargs["env"][key] for key in ["EVIDENCE_DIR", "PYTHONPATH", "PYTHONUTF8", "PYTHONOPTIMIZE"]})
        assert kwargs["cwd"] == root
        return SimpleNamespace(returncode=0, stdout=os.environ["RUNNER_TEST_SECRET"], stderr="")
    monkeypatch.setattr(runner.subprocess, "run", run)
    assert runner.main(["cloud-preflight", "--extra", os.environ["RUNNER_TEST_SECRET"]]) == 0
    directory, _, _ = evidence(root)
    assert child["EVIDENCE_DIR"] == str(directory) and child["PYTHONPATH"] == str(root)
    assert Path.cwd() == before and os.environ["EVIDENCE_DIR"] == "caller-evidence-directory"
    assert child["PYTHONOPTIMIZE"] == "0" and os.environ["PYTHONOPTIMIZE"] == "1"
    captured = capsys.readouterr()
    assert os.environ["RUNNER_TEST_SECRET"] not in captured.out + captured.err + (directory / "results.json").read_text() + (directory / "stdout.log").read_text()


def test_generated_bpf2go_outputs_have_separate_build_identity(workspace):
    root, _ = workspace
    directory = root / "agent/internal/collector"
    directory.mkdir(parents=True)
    source = directory / "collector_linux.go"
    source.write_text("package collector\n", encoding="utf-8")
    before = runner.source_digest()
    (directory / "sensor_bpfel.go").write_text("package collector // generated\n", encoding="utf-8")
    (directory / "sensor_bpfel.o").write_bytes(b"generated BPF object")
    assert runner.source_digest() == before
    source.write_text("package collector // source change\n", encoding="utf-8")
    assert runner.source_digest() != before


def test_successful_child_cannot_mask_failed_progress_recording(workspace, monkeypatch):
    root, _ = workspace
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0, stdout="passed child", stderr=""))
    def fail_progress(*args):
        raise OSError("controlled progress write failure")
    monkeypatch.setattr(runner, "update_progress", fail_progress)
    assert runner.main(["test-release"]) == 1
    _, _, result = evidence(root)
    assert result["commands"][0]["exit_code"] == 0
    assert result["status"] == "fail" and result["progress_error"]["code"] == "progress_not_saved"


def test_missing_post_run_source_digest_prevents_a_success_record(workspace, monkeypatch):
    calls = []
    def digest():
        calls.append(True)
        if len(calls) > 1:
            raise OSError("controlled post-run source read failure")
        return "f" * 64
    monkeypatch.setattr(runner, "source_digest", digest)
    monkeypatch.setattr(runner.subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0, stdout="passed child", stderr=""))
    assert runner.main(["test-release"]) == 1
    _, manifest, result = evidence(workspace[0])
    assert manifest["source_sha256_after"] is None
    assert result["failure"]["code"] == "post_run_source_inventory_unavailable"


@pytest.mark.parametrize("value", ["https://username:placeholder-password@localhost:8443", "https://placeholder-key@localhost:8443"])
def test_command_and_error_url_userinfo_is_redacted_even_without_environment_secret(value):
    redacted = runner.redact(value)
    assert "placeholder-" not in redacted
    assert redacted.endswith("@localhost:8443")
