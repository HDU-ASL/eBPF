"""Read mounted secrets before importing backend modules; no secret output."""
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote


def read_secret(path):
    # PostgreSQL's Docker file_env uses shell command substitution: trailing LF
    # bytes are removed, while spaces and CR are part of the actual password.
    value = Path(path).read_bytes().decode("utf-8").rstrip("\n")
    if "\0" in value:
        raise ValueError("secret_contains_nul")
    return value


def configure_environment(environment):
    for name in ["MODEL_API_KEY", "ADMIN_PASSWORD"]:
        path = environment.get(name + "_FILE")
        if path:
            environment[name] = read_secret(path)
    if environment.get("DB_PASSWORD_FILE"):
        password = read_secret(environment["DB_PASSWORD_FILE"])
        if not password:
            raise ValueError("database_password_missing")
        environment["DATABASE_URL"] = "postgresql+psycopg://hostsec:" + quote(password, safe="") + "@postgres:5432/hostsec"


def main(arguments=None):
    arguments = sys.argv[1:] if arguments is None else arguments
    if not arguments:
        raise SystemExit("container_command_required")
    configure_environment(os.environ)
    if arguments == ["bootstrap"]:
        result = subprocess.run([sys.executable, "-m", "alembic", "-c", "backend/alembic.ini", "upgrade", "head"])
        if result.returncode:
            return result.returncode
        os.execv(sys.executable, [sys.executable, "-m", "backend.app.cli"])
    os.execvp(arguments[0], arguments)


if __name__ == "__main__":
    raise SystemExit(main())
