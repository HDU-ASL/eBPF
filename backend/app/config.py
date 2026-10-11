import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def database_url():
    if os.getenv("DATABASE_URL"):
        return os.environ["DATABASE_URL"]
    config = ROOT / ".local/runtime.json"
    if config.exists():
        return json.loads(config.read_text())["database_url"]
    raise RuntimeError("DATABASE_URL missing; run scripts/localdb.py or configure deployment")
