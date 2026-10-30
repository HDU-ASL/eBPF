import json
import os
import zipfile
from pathlib import Path

import pytest

from scripts import cloud_agent, evidence_bundle, package_release, prepare_deploy


def directory_link(target, link):
    try:
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(target), str(link))
        else:
            link.symlink_to(target, target_is_directory=True)
    except (OSError, AttributeError) as error:
        pytest.skip("Directory links unavailable on this filesystem: " + type(error).__name__)


@pytest.mark.parametrize("publisher", ["release", "evidence"])
def test_archive_rejects_top_level_directory_links_without_reading_external_files(tmp_path, publisher):
    root = tmp_path / "project"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "credentials.json"
    secret.write_text("outside-canary-value", encoding="utf-8")
    directory_link(outside, root / "backend")
    with pytest.raises(ValueError, match="linked path"):
        if publisher == "release":
            package_release.payloads(root)
        else:
            evidence_bundle.bundle(root, tmp_path / "output")
    assert secret.read_text(encoding="utf-8") == "outside-canary-value"


def test_evidence_excludes_nested_private_state_environment_keys_and_archives(tmp_path):
    root = tmp_path / "project"
    (root / "backend/.local").mkdir(parents=True)
    (root / "backend/.env-cache").mkdir()
    for name in [".local/credentials.json", ".env-cache/credentials.json", ".env", ".ENV.production", "private.KEY", "database.dump", "old.tar.gz"]:
        (root / "backend" / name).write_text("private-canary-value", encoding="utf-8")
    (root / "backend/app.py").write_text("print('public')", encoding="utf-8")
    result = evidence_bundle.bundle(root, tmp_path / "output")
    with zipfile.ZipFile(result["file"]) as archive:
        assert archive.namelist() == ["backend/app.py"]
        assert b"private-canary-value" not in archive.read("backend/app.py")


def test_failed_secret_validation_preserves_previous_completed_bundle(tmp_path):
    root, out = tmp_path / "project", tmp_path / "output"
    (root / "docs").mkdir(parents=True)
    out.mkdir()
    old = out / "hostsec-delivery.zip"
    previous = b"previous-completed-artifact"
    old.write_bytes(previous)
    (root / "docs/trace.log").write_text("Bearer " + "privatecanarytokenvalue0123456789", encoding="utf-8")
    with pytest.raises(ValueError, match="unredacted bearer"):
        evidence_bundle.bundle(root, out)
    assert old.read_bytes() == previous
    assert not list(out.glob(".hostsec-delivery-*.zip"))


def test_invalid_acceptance_metadata_does_not_replace_an_existing_bundle(tmp_path):
    root, out = tmp_path / "project", tmp_path / "output"
    (root / "progress").mkdir(parents=True)
    (root / "progress/final_acceptance.json").write_text("{incomplete", encoding="utf-8")
    out.mkdir()
    previous = out / "hostsec-delivery.zip"
    previous.write_bytes(b"existing-completed-delivery")
    with pytest.raises(ValueError):
        evidence_bundle.bundle(root, out)
    assert previous.read_bytes() == b"existing-completed-delivery"


def test_release_rejects_private_key_content_in_unexpected_text_file(tmp_path):
    (tmp_path / "backend").mkdir()
    (tmp_path / "backend/credentials.txt").write_text("-----BEGIN " + "PRIVATE KEY-----\nprivate-canary-value\n", encoding="utf-8")
    with pytest.raises(ValueError, match="private key"):
        package_release.payloads(tmp_path)


@pytest.mark.parametrize("component", [".local", ".local/agent", ".local/agent/spool"])
def test_agent_configuration_rejects_linked_state_without_chmod_or_external_writes(tmp_path, component):
    root, outside = tmp_path / "project", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    token = root / "token"
    token.write_text("test-only-token", encoding="utf-8")
    token.chmod(0o600)
    (root / "sensor_bpfel.o").write_bytes(b"test-only-object")
    link = root / component
    link.parent.mkdir(parents=True, exist_ok=True)
    directory_link(outside, link)
    before = outside.stat().st_mode
    with pytest.raises(ValueError, match="linked Agent"):
        cloud_agent.configure("11111111-1111-4111-8111-111111111111", "https://localhost:8443", token, root / ".local/agent/config.json", root=root)
    assert outside.stat().st_mode == before
    assert list(outside.iterdir()) == []


def test_prepare_deploy_rejects_linked_private_directory_before_writing_secrets(tmp_path):
    root, outside = tmp_path / "project", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    directory_link(outside, root / ".local")
    before = outside.stat().st_mode
    with pytest.raises(ValueError, match="directory_symlink"):
        prepare_deploy.prepare(root)
    assert outside.stat().st_mode == before
    assert list(outside.iterdir()) == []


def test_missing_bpf_is_rejected_before_creating_agent_state(tmp_path):
    token = tmp_path / "token"
    token.write_text("test-only-token", encoding="utf-8")
    token.chmod(0o600)
    with pytest.raises(ValueError, match="BPF object required"):
        cloud_agent.configure("11111111-1111-4111-8111-111111111111", "https://localhost:8443", token, tmp_path / ".local/agent/config.json", root=tmp_path)
    assert not (tmp_path / ".local").exists()


@pytest.mark.parametrize("publisher", ["release", "evidence"])
def test_publisher_rejects_linked_output_directory_before_writing(tmp_path, publisher):
    root, outside = tmp_path / "project", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    previous_name = package_release.PREFIX + ".tar.gz" if publisher == "release" else "hostsec-delivery.zip"
    previous = outside / previous_name
    previous.write_bytes(b"existing-completed-delivery")
    output = root / "output"
    directory_link(outside, output)
    with pytest.raises(ValueError, match="linked archive output"):
        if publisher == "release":
            package_release.package(root, tmp_path / "unused-build", output)
        else:
            evidence_bundle.bundle(root, output)
    assert list(outside.iterdir()) == [previous]
    assert previous.read_bytes() == b"existing-completed-delivery"
