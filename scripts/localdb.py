"""Run a project-local PostgreSQL instance on loopback, without a system service."""
import json
import secrets
import shutil
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8")
LOCAL = ROOT / ".local"
CACHE = Path.home() / ".cache" / ("hostsec-" + hashlib.sha256(str(ROOT).encode()).hexdigest()[:10])
BIN = CACHE / "pgsql/bin"
DATA = CACHE / "pgdata"
PORT = "55432"


def run(args):
    # File handles avoid postmaster inheriting a PIPE and keeping communicate open.
    log = CACHE / ("command-" + secrets.token_hex(4) + ".log")
    with log.open("wb") as out:
        p = subprocess.run(args, stdout=out, stderr=out, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
    output = log.read_text(encoding="utf-8", errors="replace")
    print(output, end="", flush=True)
    if p.returncode:
        raise SystemExit(p.returncode)
    return output


def start():
    from scripts.isolation import reject_routing_environment
    reject_routing_environment()
    LOCAL.mkdir(exist_ok=True)
    CACHE.mkdir(parents=True, exist_ok=True)
    if not BIN.exists():
        shutil.copytree(ROOT / ".tools/pgsql", CACHE / "pgsql")
    config = LOCAL / "runtime.json"
    if not config.exists():
        config.write_text(json.dumps({"database_url": f"postgresql+psycopg://hostsec:{secrets.token_urlsafe(32)}@127.0.0.1:{PORT}/hostsec"}), encoding="utf-8")
    from sqlalchemy.engine import make_url
    password = make_url(json.loads(config.read_text())["database_url"]).password
    import os
    os.environ["PGPASSWORD"] = password
    if not DATA.exists():
        pw = CACHE / "initdb.pw"
        try:
            pw.write_text(password, encoding="utf-8")
            run([str(BIN / "initdb.exe"), "-D", str(DATA), "-U", "hostsec", "--pwfile", str(pw), "--auth-host=scram-sha-256", "--auth-local=trust", "--encoding=UTF8", "--locale=C"])
        finally:
            pw.unlink(missing_ok=True)
        with (DATA / "postgresql.conf").open("a", encoding="utf-8") as f:
            f.write(f"\nlisten_addresses='127.0.0.1'\nport={PORT}\nmax_connections=40\nshared_buffers='64MB'\n")
    if subprocess.run([str(BIN / "pg_ctl.exe"), "-D", str(DATA), "status"], capture_output=True).returncode:
        run([str(BIN / "pg_ctl.exe"), "-D", str(DATA), "-l", str(CACHE / "postgres.log"), "start", "-w"])
    os.environ["PGPASSWORD"] = password
    check = subprocess.run([str(BIN / "psql.exe"), "-h", "127.0.0.1", "-p", PORT, "-U", "hostsec", "-d", "postgres", "-tAc", "SELECT 1 FROM pg_database WHERE datname='hostsec';"], capture_output=True, text=True)
    if "1" not in check.stdout:
        run([str(BIN / "createdb.exe"), "-h", "127.0.0.1", "-p", PORT, "-U", "hostsec", "hostsec"])
    run([str(BIN / "psql.exe"), "-h", "127.0.0.1", "-p", PORT, "-U", "hostsec", "-d", "postgres", "-c", "SELECT version();"])


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "stop":
        run([str(BIN / "pg_ctl.exe"), "-D", str(DATA), "stop", "-m", "fast", "-w"])
    else:
        # libpq receives only this child-local credential, not logged.
        import os
        from sqlalchemy.engine import make_url
        if (LOCAL / "runtime.json").exists():
            os.environ["PGPASSWORD"] = make_url(json.loads((LOCAL / "runtime.json").read_text())["database_url"]).password
        start()
