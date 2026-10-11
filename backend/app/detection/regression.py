import hashlib
import json
from pathlib import Path
from backend.app.detection.engine import RuleEngine

ROOT=Path(__file__).resolve().parents[3]


def run_regression(config):
    truth=json.loads((ROOT/"tests/truth/fixture.v1.json").read_text())
    catalog=json.loads((ROOT/"tests/fixtures/catalog.json").read_text())
    cases=[]
    for case in truth:
        events=[json.loads(l) for l in (ROOT/catalog[case["dataset_id"]]["path"]).read_text().splitlines()]
        actual=RuleEngine(config).rebuild(events=events)
        found=sorted({a["category"] for a in actual["alerts"]})
        cases.append({"dataset_id":case["dataset_id"],"expected":sorted(case["expected_categories"]),"actual":found,"pass":found==sorted(case["expected_categories"])})
    return {"status":"pass" if all(c["pass"] for c in cases) else "fail","cases":cases,"config_hash":hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest(),"algorithm_version":config["algorithm_version"],"dataset_version":"fixture-v1","verification_mode":"fixture"}
