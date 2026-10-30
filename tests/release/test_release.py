import hashlib
import json
import struct
import tarfile
from pathlib import Path

import pytest
from scripts import cloud_agent, cloud_preflight, package_release, runtime_layout


def elf(machine):
    data = bytearray(64)
    data[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", data, 18, machine)
    return bytes(data)


def build(tmp_path):
    out = tmp_path / "build"
    out.mkdir()
    files = {"host-agent-linux-amd64": elf(62), "sensor_bpfel.o": elf(247), "live-helper-linux-amd64": elf(62)}
    for name, data in files.items():
        (out / name).write_bytes(data)
    from scripts.run import source_digest
    source = source_digest(tmp_path / "project")
    (out / "build.json").write_text(json.dumps({"artifacts": {n: hashlib.sha256(d).hexdigest() for n, d in files.items()}, "source_sha256": source, "source_sha256_after": source, "source_changed_during_build": False, "kernel_verification": "not_run"}))
    return out


def test_release_reproducible_checksums_permissions_and_private_exclusions(tmp_path):
    root = tmp_path / "project"
    (root / "backend/.local").mkdir(parents=True)
    (root / "backend/app.py").write_text("print('safe')\n")
    for name in [".env", "private.key", ".local/credentials.json"]:
        (root / "backend" / name).write_text("private-canary-value")
    (root / "README.md").write_text("fixture source, not a Linux qualification")
    compiled = build(tmp_path)
    first = package_release.package(root, compiled, tmp_path / "first")
    second = package_release.package(root, compiled, tmp_path / "second")
    assert first["sha256"] == second["sha256"]
    with tarfile.open(tmp_path / "first" / first["archive"]) as tar:
        names = tar.getnames()
        assert all(".." not in Path(n).parts and not Path(n).is_absolute() for n in names)
        for member in tar:
            assert b"private-canary-value" not in tar.extractfile(member).read()
        manifest = json.load(tar.extractfile(package_release.PREFIX + "/release.json"))
        assert manifest["qualification"]["live_behavior"] == "not_run"
        for name, record in manifest["files"].items():
            member = tar.getmember(package_release.PREFIX + "/" + name)
            assert hashlib.sha256(tar.extractfile(member).read()).hexdigest() == record["sha256"]
            assert oct(member.mode) == record["mode"]
        assert tar.getmember(package_release.PREFIX + "/host-agent").mode == 0o755


def test_release_rejects_wrong_architecture_and_tampered_artifact(tmp_path):
    root = tmp_path / "project";root.mkdir()
    compiled = build(tmp_path)
    (compiled / "host-agent-linux-amd64").write_bytes(elf(183))
    with pytest.raises(ValueError, match="ELF architecture"):
        package_release.package(root, compiled, tmp_path / "out")
    (compiled / "host-agent-linux-amd64").write_bytes(elf(62) + b"changed")
    with pytest.raises(ValueError, match="build manifest"):
        package_release.package(root, compiled, tmp_path / "out")


def test_release_rejects_binary_build_from_a_different_source_tree(tmp_path):
    root = tmp_path / "project"
    (root / "agent").mkdir(parents=True)
    source = root / "agent/version.go"
    source.write_text("package main // original", encoding="utf-8")
    compiled = build(tmp_path)
    source.write_text("package main // changed after build", encoding="utf-8")
    with pytest.raises(ValueError, match="build source identity"):
        package_release.package(root, compiled, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_tar_write_failure_preserves_previous_completed_release(tmp_path, monkeypatch):
    root = tmp_path / "project"
    root.mkdir()
    compiled = build(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    archive = out / (package_release.PREFIX + ".tar.gz")
    previous = b"previous-completed-release"
    archive.write_bytes(previous)
    def fail(*args, **kwargs):
        raise OSError("controlled write failure")
    monkeypatch.setattr(package_release.tarfile.TarFile, "addfile", fail)
    with pytest.raises(OSError, match="controlled write failure"):
        package_release.package(root, compiled, out)
    assert archive.read_bytes() == previous
    assert not list(out.glob(".hostsec-release-*.tar.gz"))


def test_preflight_does_not_promote_workstation_to_live(monkeypatch, tmp_path):
    monkeypatch.setattr(cloud_preflight.platform, "system", lambda: "Windows")
    monkeypatch.setattr(cloud_preflight.platform, "machine", lambda: "ARM64")
    monkeypatch.setattr(cloud_preflight.shutil, "which", lambda _: None)
    result = cloud_preflight.inspect(root=tmp_path, load_probes=True)
    assert result["status"] == "blocked"
    assert result["live_behavior"] == "not_run"
    assert not any("specific_load_attach" == key for key in result["environment"])


def test_preflight_rejects_inherited_remote_docker_endpoint(monkeypatch, tmp_path):
    monkeypatch.setattr(cloud_preflight.shutil, "which", lambda _: "/usr/bin/tool")
    monkeypatch.setenv("DOCKER_HOST", "ssh://private-manager")
    monkeypatch.setattr(cloud_preflight, "command", lambda _: pytest.fail("must not contact a remote Docker context"))
    result = cloud_preflight.inspect("manager", root=tmp_path)
    assert next(c for c in result["checks"] if c["name"] == "local_docker_endpoint")["status"] == "blocked"


def test_agent_config_preserves_existing_file_and_never_copies_token(tmp_path):
    token = tmp_path / "token";token.write_text("private-canary-token");token.chmod(0o600)
    (tmp_path / "sensor_bpfel.o").write_bytes(elf(247))
    config = tmp_path / ".local/agent/config.json"
    result = cloud_agent.configure("11111111-1111-4111-8111-111111111111", "https://localhost:8443", token, config, root=tmp_path)
    assert "private-canary-token" not in config.read_text() + json.dumps(result)
    first = config.read_bytes()
    with pytest.raises(FileExistsError):
        cloud_agent.configure("11111111-1111-4111-8111-111111111111", "https://localhost:8443", token, config, root=tmp_path)
    assert first == config.read_bytes()
    with pytest.raises(ValueError, match="HTTPS root"):
        cloud_agent.configure("11111111-1111-4111-8111-111111111111", "https://user:password@host/?token=secret", token, config, root=tmp_path)


def test_published_live_assets_need_no_compiler_and_keep_hashes(tmp_path, monkeypatch):
    (tmp_path / "host-agent").write_bytes(elf(62))
    (tmp_path / "live-helper-linux-amd64").write_bytes(elf(62))
    monkeypatch.setattr(runtime_layout.shutil, "which", lambda _: pytest.fail("published helper must not need a compiler"))
    agent, helper = runtime_layout.live_assets(tmp_path, tmp_path / "evidence")
    assert agent == tmp_path / "host-agent"
    assert helper.read_bytes() == elf(62)
    assert json.loads((tmp_path / "evidence/live-assets.json").read_text())["helper_origin"] == "packaged_helper"


@pytest.mark.parametrize("endpoint",["https://localhost:8443/?","https://localhost:8443/#","https://@localhost:8443","HTTPS://localhost:8443"," https://localhost:8443"])
def test_config_rejects_the_same_ambiguous_endpoints_as_agent(tmp_path, endpoint):
    with pytest.raises(ValueError, match="HTTPS root"):
        cloud_agent.configure("11111111-1111-4111-8111-111111111111", endpoint, tmp_path / "absent-token", tmp_path / "config.json", root=tmp_path)
    assert not (tmp_path / "config.json").exists()


@pytest.mark.parametrize("exe,uid,service", [
    ("/usr/bin/python3", 1001, "x" * 257),
    ("/usr/bin/python3", 1001, "服" * 257),
    ("/usr/bin/python3", 1001, "\ud800"),
    ("/usr/bin/python3", 1001, "web\x00hidden"),
    ("/usr/bin/python3", 1001, " \t"),
    ("/usr/bin/python3", True, "web"),
    ("/usr/bin/python3", 1.0, "web"),
    ("/usr/bin/python3", 4294967295, "web"),
    ("/usr/bin/python3", None, "web"),
    ("/usr/bin/python3", -1, "web"),
    ("/", 1001, "web"),
    ("/usr/..", 1001, "web"),
    ("usr/bin/python3", 1001, "web"),
    ("/" + "x" * 4096, 1001, "web"),
    ("/bin/\ud800", 1001, "web"),
    ("/bin/python\x00hidden", 1001, "web"),
])
def test_config_rejects_invalid_service_profile_before_state_creation(tmp_path, exe, uid, service):
    token = tmp_path / "token"
    token.write_text("private-canary-token")
    token.chmod(0o600)
    config = tmp_path / ".local/agent/config.json"
    with pytest.raises(ValueError, match="service"):
        cloud_agent.configure("11111111-1111-4111-8111-111111111111", "https://localhost:8443", token, config,
                              root=tmp_path, service_exe=exe, service_uid=uid, service_name=service)
    assert not (tmp_path / ".local").exists()


def test_service_profile_unicode_limit_counts_characters_and_preserves_label():
    name = "服" * 256
    assert cloud_agent.service_profile("/usr/bin/python3", 4294967294, name) == [
        {"exe": "/usr/bin/python3", "uid": 4294967294, "service": name}]
    assert cloud_agent.service_profile(None, None, None) == []


def test_load_probe_keeps_bounded_actual_error_evidence(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(cloud_preflight.subprocess,"run",lambda *a,**kw:SimpleNamespace(returncode=3,stdout="",stderr="verifier: permission denied\n"+"x"*40000))
    result=cloud_preflight.command(["host-agent","doctor"])
    assert result["exit_code"]==3 and result["stderr"].startswith("verifier: permission denied")
    assert len(result["stderr"])==32768 and result["diagnostics_truncated"]
