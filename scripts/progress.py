import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPECS = [
    ("S00", [], ["ENV-01"], ["doctor", "doctor-live"]),
    ("S01", ["S00"], ["EVT-01"], ["contracts-check"]),
    ("S02", ["S01"], ["ING-01"], ["test-integration"]),
    ("S03", ["S02"], ["REP-01", "GRA-01"], ["replay-smoke", "test-projector", "web-smoke"]),
    ("S04", ["S01", "S02", "live-kernel"], ["COL-P-01"], ["agent-build", "test-agent", "live-process"]),
    ("S05", ["S04"], ["COL-F-01"], ["test-file-identity", "live-file"]),
    ("S06", ["S05", "S02"], ["COL-N-01", "REL-01"], ["test-spool", "live-tcp", "live-ingest"]),
    ("S07", ["S03"], ["DET-RS-01", "DET-SF-01", "DET-DX-01", "DET-WX-01", "GRA-01"], ["test-rules", "replay-all", "live-detection"]),
    ("S08", ["S07-fixture"], ["SNP-01", "JOB-01"], ["test-snapshots", "test-tools", "test-jobs"]),
    ("S09", ["S08", "model-credentials"], ["LLM-01", "LLM-02"], ["test-analysis", "test-analysis-security", "live-model"]),
    ("S10", ["S07", "S09-fixture"], ["UI-01", "SSH-01"], ["web-check", "web-e2e", "test-ssh"]),
    ("S11", ["S06", "S07", "S08", "S09", "S10"], ["OPS-01", "CLOUD-01", "REL-PKG-01"], ["ci", "deploy-check", "resilience", "soak", "loadtest", "test-deploy", "test-release", "release-package", "cloud-preflight", "deploy-build"]),
    ("S12", ["S00-S11-P0"], ["EXP-01"], ["experiment", "evaluate", "acceptance", "evidence-bundle"]),
]
FIELDS = "requirement_id,test_ids,stage_id,verification_mode,command,expected,actual,status,evidence_paths,commit,environment_id,executed_at".split(",")


def initialize():
    (ROOT / "progress").mkdir(exist_ok=True)
    if not (ROOT / "progress/stages.yaml").exists():
        stages = [{"stage_id": s, "dependencies": d, "requirements": r, "targets": t, "status": "todo", "contract_version": 1, "verification": {"fixture": "not_run", "live": "not_run", "real_model": "not_run"}, "executions": {}, "evidence": [], "next_action": "execute ready targets"} for s, d, r, t in SPECS]
        # JSON is valid YAML 1.2 and remains readable without optional packages.
        (ROOT / "progress/stages.yaml").write_text(json.dumps({"stages": stages}, ensure_ascii=False, indent=2), encoding="utf-8")
    if not (ROOT / "progress/requirements.csv").exists():
        with (ROOT / "progress/requirements.csv").open("w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(FIELDS)
    # New engineering targets join existing stages without dropping past evidence.
    path=ROOT/"progress/stages.yaml"
    data=json.loads(path.read_text(encoding="utf-8"))
    for stage in data["stages"]:
        spec=next((item for item in SPECS if item[0]==stage["stage_id"]),None)
        if spec:
            stage["targets"]=list(dict.fromkeys(stage["targets"]+spec[3]))
            stage["requirements"]=list(dict.fromkeys(stage["requirements"]+spec[2]))
    path.write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")


def update(target, mode, status, run, manifest, result):
    initialize()
    path = ROOT / "progress/stages.yaml"
    data = json.loads(path.read_text(encoding="utf-8"))
    for stage in data["stages"]:
        if target not in stage["targets"]:
            continue
        stage["executions"][target] = {"mode": mode, "status": status, "evidence": str(run.relative_to(ROOT))}
        stage["evidence"].append(str(run.relative_to(ROOT) / "results.json"))
        for m in ["fixture", "live", "real_model"]:
            recorded = [x["status"] for x in stage["executions"].values() if x["mode"] == m]
            stage["verification"][m] = "fail" if "fail" in recorded else "blocked" if "blocked" in recorded else "pass" if recorded and all(x == "pass" for x in recorded) else "not_run"
        finished = all(t in stage["executions"] and stage["executions"][t]["status"] == "pass" for t in stage["targets"])
        if stage["stage_id"] == "S00":
            finished = stage["executions"].get("doctor", {}).get("status") == "pass" and "doctor-live" in stage["executions"]
        stage["status"] = "verified" if finished else "blocked" if "blocked" in stage["verification"].values() else "in_progress"
        stage["next_action"] = "next ready dependency" if finished else "complete remaining acceptance; external gates stay open"
        if status == "blocked":
            stage["blocker"] = {"code": "BLOCKED_MODEL" if mode == "real_model" else "BLOCKED_KERNEL" if mode=="live" else "BLOCKED_DEPLOYMENT" if target=="deploy-check" else "P0_GATES_INCOMPLETE", "detail": "See actual command error in " + str(run.relative_to(ROOT) / "stdout.log")}
        with (ROOT / "progress/requirements.csv").open("a", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            for req in stage["requirements"]:
                w.writerow(dict(requirement_id=req, test_ids=target, stage_id=stage["stage_id"], verification_mode=mode, command="python scripts/run.py " + target, expected="target assertions and explicit mode gates", actual=json.dumps(result["commands"], ensure_ascii=False), status=status, evidence_paths=str(run.relative_to(ROOT) / "results.json"), commit=manifest["source_sha256"], environment_id=manifest["environment_id"], executed_at=manifest["executed_at"]))
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    initialize()
