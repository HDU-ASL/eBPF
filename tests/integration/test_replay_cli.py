"""Acceptance replay must not insert events into the configured application DB."""
import json
import os
import subprocess
import sys
from pathlib import Path

from sqlalchemy import func, select, text

from backend.app.db import Session
from backend.app.domain.models import EventRow, DetectionTask
from scripts.targets import resolve

ROOT = Path(__file__).resolve().parents[2]


def test_isolated_replay_cli_preserves_configured_database(tmp_path):
    with Session() as session:
        before = (session.scalar(select(func.count()).select_from(EventRow)),
                  session.scalar(select(func.count()).select_from(DetectionTask)),
                  session.scalar(text("SELECT version_num FROM alembic_version")))
    environment = os.environ.copy()
    environment.pop("TEST_DATABASE_URL", None)
    environment["EVIDENCE_DIR"] = str(tmp_path)
    process = subprocess.run([sys.executable, "scripts/replay.py", "--smoke", "--isolated"],
                             cwd=ROOT, env=environment, capture_output=True, text=True, timeout=30)
    assert process.returncode == 0, "isolated replay failed; credential-bearing subprocess output withheld"
    report = json.loads(process.stdout.strip().splitlines()[-1])
    assert report["verification_mode"] == "fixture" and report["database_scope"] == "disposable"
    assert report["dataset_count"] == 1
    assert json.loads((tmp_path / "replays.json").read_text(encoding="utf-8"))[0]["event_ids"]
    with Session() as session:
        after = (session.scalar(select(func.count()).select_from(EventRow)),
                 session.scalar(select(func.count()).select_from(DetectionTask)),
                 session.scalar(text("SELECT version_num FROM alembic_version")))
    assert after == before
    assert "--isolated" in resolve("replay-all", [])[0]
    assert "--isolated" in resolve("replay-smoke", [])[0]
    assert "--isolated" not in resolve("demo", [])[0]
