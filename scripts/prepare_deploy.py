"""Prepare private host directories and read-only mounts for non-root services.

Compose file secrets are bind mounts; host UID and permissions survive mounting.
"""
import json
import os
import secrets
import shutil
import ssl
import subprocess
import sys
from pathlib import Path

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.archive_safety import linked


def private_directory(path):
    if linked(path):
        raise ValueError("deployment_directory_symlink_rejected")
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        path.chmod(0o700)


def prepare(root=ROOT, openssl=None):
    root = Path(root)
    private_directory(root / ".local")
    out = root / ".local/deploy"
    private_directory(out)
    vault, initialized = out / "ssh_vault_key", out / ".ssh_vault.initialized"
    if linked(vault) or linked(initialized):
        raise ValueError("deployment_secret_symlink_rejected")
    if not vault.exists() and initialized.exists():
        raise ValueError("ssh_vault_key_missing_restore_original_key")
    if not vault.exists():
        try:
            descriptor = os.open(vault, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(Fernet.generate_key())
        except FileExistsError:
            pass
    try:
        Fernet(vault.read_bytes().strip())
    except (ValueError, TypeError):
        raise ValueError("ssh_vault_key_invalid") from None
    if not initialized.exists():
        try:
            with initialized.open("x", encoding="utf-8") as stream:
                stream.write("Keep the matching SSH vault key with database backups.\n")
        except FileExistsError:
            pass
    if os.name == "posix":
        vault.chmod(0o444)
        initialized.chmod(0o444)
    for name in ["db_password", "admin_password", "model_key"]:
        path = out / name
        if linked(path):
            raise ValueError("deployment_secret_symlink_rejected")
        if not path.exists():
            try:
                with path.open("x", encoding="utf-8") as stream:
                    stream.write(secrets.token_urlsafe(32) if name != "model_key" else "")
            except FileExistsError:
                pass
        if name != "model_key" and not path.read_bytes().decode("utf-8").rstrip("\n"):
            raise ValueError("deployment_required_secret_empty")
        if os.name == "posix":
            path.chmod(0o444)

    cert, key = out / "localhost.crt", out / "localhost.key"
    if linked(cert) or linked(key):
        raise ValueError("deployment_tls_symlink_rejected")
    if cert.exists() != key.exists():
        raise ValueError("deployment_tls_pair_incomplete_existing_files_preserved")
    if not cert.exists():
        openssl = openssl or shutil.which("openssl")
        fallback = Path("C:/Program Files/Git/usr/bin/openssl.exe")
        if not openssl and fallback.exists():
            openssl = str(fallback)
        if not openssl:
            return {"status": "blocked", "code": "LOCAL_TLS_GENERATOR_MISSING", "action": "provide .local/deploy/localhost.crt and localhost.key"}
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "30", "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], check=True, capture_output=True, timeout=30)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key, password="")
    if os.name == "posix":
        cert.chmod(0o444)
        key.chmod(0o444)
    return {"status": "pass", "configuration": ".local/deploy", "secret_values": "not logged", "certificate": "local only, 30 days when generated", "permissions": "private 0700 directories, read-only 0444 files on Linux; inherited user ACL on Windows"}


def main():
    try:
        result = prepare()
    except (ValueError, OSError, subprocess.SubprocessError, ssl.SSLError) as error:
        print(json.dumps({"status": "fail", "code": "DEPLOYMENT_PREPARATION_FAILED", "error_type": type(error).__name__}))
        return 1
    print(json.dumps(result))
    return 3 if result["status"] == "blocked" else 0


if __name__ == "__main__":
    raise SystemExit(main())
