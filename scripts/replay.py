import argparse
import hashlib
import json
import os
import sys
import uuid
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT));sys.stdout.reconfigure(encoding="utf-8")

def run_replays(ids):
    # Import after choosing the database: SQLAlchemy creates its engine on import.
    from backend.app.db import Session
    from backend.app.replay import replay_dataset
    from backend.app.domain.models import Alert,Edge,EventRow
    from backend.app.workers.detector import drain
    from sqlalchemy import select
    reports=[]
    for key in ids:
        with Session.begin() as s:run=replay_dataset(s,key,"r-"+uuid.uuid4().hex)
        drain()
        with Session() as s:
            alerts=[a.payload for a in s.scalars(select(Alert).where(Alert.space==run["space"]))]
            edges=[e.payload for e in s.scalars(select(Edge).where(Edge.space==run["space"]))]
            raw=[e.payload for e in s.scalars(select(EventRow).where(EventRow.space==run["space"]))]
            report={**run,"alerts":alerts,"edges":edges,"event_ids":[e["event_id"] for e in raw]}
            reports.append(report)
    return reports


def main():
    parser=argparse.ArgumentParser();parser.add_argument("--smoke",action="store_true");parser.add_argument("--all",action="store_true");parser.add_argument("--dataset-id")
    parser.add_argument("--isolated",action="store_true",help="validate in a disposable PostgreSQL database; retain the configured application database")
    args=parser.parse_args()
    catalog=json.loads((ROOT/"tests/fixtures/catalog.json").read_text())
    ids=[args.dataset_id] if args.dataset_id else list(catalog) if args.all else [next(iter(catalog))]
    if args.isolated:
        from scripts.isolation import isolated_database
        with isolated_database("hostsec_replay_"):
            reports=run_replays(ids)
    else:
        reports=run_replays(ids)
    out=Path(os.getenv("EVIDENCE_DIR",str(ROOT/".local")))
    out.mkdir(parents=True,exist_ok=True)
    (out/"replays.json").write_text(json.dumps(reports,ensure_ascii=False,indent=2),encoding="utf-8")
    print(json.dumps({"mode":"replay","verification_mode":"fixture","database_scope":"disposable" if args.isolated else "configured_application","dataset_count":len(reports),"alerts":sum(len(r["alerts"]) for r in reports),"report":str(out/"replays.json")},ensure_ascii=False))


if __name__=="__main__":main()
