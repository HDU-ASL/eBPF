"""Vault keys are test-generated and never loaded from workstation state."""
import csv
import json
import os
import re
import subprocess
import uuid

import pytest
from cryptography.fernet import Fernet


def private_fixture_key(path, key):
    """Restrict only this pytest temporary file, never workstation secrets."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(key)
    path.chmod(0o600)
    if os.name == "nt":
        identity = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True)
        assert identity.returncode == 0, "Fixture identity lookup failed"
        row = next(csv.reader(identity.stdout.strip().splitlines()))
        sid = row[-1]
        assert re.fullmatch(r"S-1-[0-9-]+", sid), "Fixture identity SID is invalid"
        changed = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", "*" + sid + ":(F)", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)"], capture_output=True, text=True)
        assert changed.returncode == 0, "Fixture-only key ACL could not be made private"
    return path


@pytest.fixture(autouse=True)
def isolated_vault(monkeypatch, tmp_path):
    from backend.app import ssh_vault as vault
    monkeypatch.setenv("SSH_VAULT_KEY", Fernet.generate_key().decode())
    monkeypatch.delenv("SSH_VAULT_KEY_FILE", raising=False)
    monkeypatch.setattr(vault, "ROOT", tmp_path)
    monkeypatch.setattr(vault, "DEFAULT_KEY_FILE", tmp_path / ".local/ssh-vault.key")
    return vault, tmp_path


@pytest.fixture
def binding():
    return {"host_id": str(uuid.uuid4()), "owner_id": str(uuid.uuid4()),
            "address": "192.168.5.23", "port": 2222,
            "username": "fixture-user", "fingerprint": "SHA256:" + "A" * 43}


def test_missing_key_fails_without_creating_a_replacement(isolated_vault, monkeypatch):
    vault, root = isolated_vault
    monkeypatch.delenv("SSH_VAULT_KEY")
    with pytest.raises(vault.VaultError) as error:
        vault.load_cipher()
    assert error.value.code == "ssh_vault_unavailable" and error.value.status == 503
    assert not (root / ".local").exists()


def test_explicit_missing_file_does_not_fall_back_or_create_it(isolated_vault, monkeypatch):
    vault, root = isolated_vault
    monkeypatch.delenv("SSH_VAULT_KEY")
    fallback = root / ".local/ssh-vault.key"
    private_fixture_key(fallback, Fernet.generate_key())
    missing = root / "missing-explicit.key"
    monkeypatch.setenv("SSH_VAULT_KEY_FILE", str(missing))
    with pytest.raises(vault.VaultError):
        vault.load_cipher()
    assert not missing.exists()


@pytest.mark.parametrize("source", ["environment", "file", "existing_fallback"])
def test_configured_key_round_trips_without_plaintext_or_binding_leak(isolated_vault, binding, monkeypatch, source, caplog):
    vault, root = isolated_vault
    key = Fernet.generate_key()
    if source == "environment":
        monkeypatch.setenv("SSH_VAULT_KEY", key.decode())
    else:
        monkeypatch.delenv("SSH_VAULT_KEY")
        key_file = root / ("fixture.key" if source == "file" else ".local/ssh-vault.key")
        private_fixture_key(key_file, key)
        if source == "file":
            monkeypatch.setenv("SSH_VAULT_KEY_FILE", str(key_file))
    password = "fixture-only-vault-passphrase"
    cipher = vault.load_cipher()
    ciphertext = vault.encrypt_password(cipher, password, binding)
    assert isinstance(ciphertext, str) and password not in ciphertext
    assert binding["owner_id"] not in ciphertext and binding["address"] not in ciphertext
    assert vault.decrypt_password(cipher, ciphertext, binding) == password
    assert password not in caplog.text and key.decode() not in caplog.text


@pytest.mark.parametrize("key", ["", "bad-key", "A" * 200, "含有无效字符"])
def test_invalid_explicit_environment_key_never_uses_valid_fallback(isolated_vault, monkeypatch, key):
    vault, root = isolated_vault
    fallback = root / ".local/ssh-vault.key"
    private_fixture_key(fallback, Fernet.generate_key())
    monkeypatch.setenv("SSH_VAULT_KEY", key)
    with pytest.raises(vault.VaultError) as error:
        vault.load_cipher()
    assert error.value.code == "ssh_vault_unavailable"


@pytest.mark.parametrize("field", ["host_id", "owner_id", "address", "port", "username", "fingerprint"])
def test_ciphertext_is_bound_to_account_and_exact_host_identity(isolated_vault, binding, field):
    vault, _ = isolated_vault
    cipher = Fernet(Fernet.generate_key())
    ciphertext = vault.encrypt_password(cipher, "fixture-only-vault-passphrase", binding)
    replacement = {**binding, field: 22 if field == "port" else "different-binding-value"}
    with pytest.raises(vault.VaultError) as error:
        vault.decrypt_password(cipher, ciphertext, replacement)
    assert error.value.code == "ssh_saved_credential_invalid" and error.value.status == 409


@pytest.mark.parametrize("damage", ["changed_key", "bit_flip", "truncated", "empty"])
def test_changed_key_or_tampered_ciphertext_fails_closed(isolated_vault, binding, damage):
    vault, _ = isolated_vault
    cipher = Fernet(Fernet.generate_key())
    ciphertext = vault.encrypt_password(cipher, "fixture-only-vault-passphrase", binding)
    if damage == "changed_key":
        cipher = Fernet(Fernet.generate_key())
    elif damage == "bit_flip":
        index = len(ciphertext) // 2
        ciphertext = ciphertext[:index] + ("B" if ciphertext[index] != "B" else "C") + ciphertext[index + 1:]
    elif damage == "truncated":
        ciphertext = ciphertext[:-20]
    else:
        ciphertext = ""
    with pytest.raises(vault.VaultError) as error:
        vault.decrypt_password(cipher, ciphertext, binding)
    assert error.value.code == "ssh_saved_credential_invalid"


@pytest.mark.parametrize("payload", [
    {"version": 2, "binding": {}, "password": "fixture-only-vault-passphrase"},
    {"version": 1, "binding": {}, "password": None},
    ["not-a-credential-envelope"],
])
def test_authenticated_but_invalid_envelope_is_not_used(isolated_vault, binding, payload):
    vault, _ = isolated_vault
    cipher = Fernet(Fernet.generate_key())
    ciphertext = cipher.encrypt(json.dumps(payload).encode()).decode()
    with pytest.raises(vault.VaultError) as error:
        vault.decrypt_password(cipher, ciphertext, binding)
    assert error.value.code == "ssh_saved_credential_invalid"


def test_key_file_readable_by_other_users_is_rejected(isolated_vault, monkeypatch):
    vault, root = isolated_vault
    key_file = private_fixture_key(root / "public-fixture.key", Fernet.generate_key())
    if os.name == "nt":
        granted = subprocess.run(["icacls", str(key_file), "/grant:r", "*S-1-1-0:(R)"], capture_output=True, text=True)
        assert granted.returncode == 0, "Fixture-only public ACL setup failed"
    else:
        key_file.chmod(0o644)
    monkeypatch.delenv("SSH_VAULT_KEY")
    monkeypatch.setenv("SSH_VAULT_KEY_FILE", str(key_file))
    with pytest.raises(vault.VaultError) as error:
        vault.load_cipher()
    assert error.value.code == "ssh_vault_unavailable"


def test_symbolic_key_file_is_not_followed(isolated_vault, monkeypatch):
    vault, root = isolated_vault
    target = private_fixture_key(root / "fixture.key", Fernet.generate_key())
    alias = root / "alias.key"
    try:
        alias.symlink_to(target)
    except OSError:
        pytest.skip("This test user cannot create a fixture symlink")
    monkeypatch.delenv("SSH_VAULT_KEY")
    monkeypatch.setenv("SSH_VAULT_KEY_FILE", str(alias))
    with pytest.raises(vault.VaultError) as error:
        vault.load_cipher()
    assert error.value.code == "ssh_vault_unavailable"
