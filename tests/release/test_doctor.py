from types import SimpleNamespace

from scripts import doctor


def linux_fixture(monkeypatch, tmp_path):
    class ProbePath:
        def __init__(self, value): self.value = value
        def exists(self): return self.value in ["/sys/kernel/btf/vmlinux", "/sys/kernel/tracing/events"]
        def read_bytes(self): return b"fixture-BTF"
    monkeypatch.setattr(doctor, "sys", SimpleNamespace(platform="linux", version=doctor.sys.version))
    monkeypatch.setattr(doctor, "platform", SimpleNamespace(platform=lambda: "Linux fixture", machine=lambda: "x86_64", node=lambda: "fixture-host"))
    monkeypatch.setattr(doctor, "shutil", SimpleNamespace(which=lambda name: None))
    monkeypatch.setattr(doctor, "ROOT", tmp_path)
    monkeypatch.setattr(doctor, "Path", ProbePath)


def test_default_linux_doctor_never_loads_probes_or_claims_live_pass(monkeypatch, tmp_path):
    linux_fixture(monkeypatch, tmp_path)
    commands = []
    monkeypatch.setattr(doctor, "invoke", lambda args: commands.append(args) or {"command": args, "exit_code": 0})
    result = doctor.report(False)
    assert result["live_status"] == "not_run" and result["mode"] == "development"
    assert commands == [["uname", "-a"], ["id"]]
    assert not any("--load" in command or command[:2] == ["bpftool", "feature"] for command in commands)


def test_explicit_linux_doctor_runs_load_attach_gate_and_records_actual_failure(monkeypatch, tmp_path):
    linux_fixture(monkeypatch, tmp_path)
    commands = []
    def invoke(args):
        commands.append(args)
        return {"command": args, "exit_code": 3 if "--load" in args else 0, "stderr": "fixture load denied" if "--load" in args else ""}
    monkeypatch.setattr(doctor, "invoke", invoke)
    result = doctor.report(True)
    assert ["bpftool", "feature", "probe", "kernel"] in commands
    assert any("--load" in command for command in commands)
    assert result["live_status"] == "blocked" and result["blocker"]["code"] == "BLOCKED_KERNEL"
