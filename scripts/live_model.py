import json
import os
import sys
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
sys.stdout.reconfigure(encoding="utf-8")
missing=[k for k in ["MODEL_BASE_URL","MODEL_ID","MODEL_API_KEY"] if not os.getenv(k)]
if missing:
    print(json.dumps({"status":"blocked","code":"BLOCKED_MODEL","detail":"Required provider configuration missing","missing_variables":missing,"provider_mode":"unconfigured","no_real_calls_performed":True},ensure_ascii=False));raise SystemExit(3)
from backend.app.db import Session
from backend.app.domain.models import Alert,AnalysisJob,ToolAudit,AnalysisAttempt
from backend.app.analysis.jobs import create_job,claim
from backend.app.workers.analyzer import run_claim
from sqlalchemy import select
reports=[]
for category in ["reverse_shell","sensitive_file","download_execute","web_command"]:
    with Session.begin() as s:
        alert=s.scalar(select(Alert).where(Alert.category==category).order_by(Alert.id))
        if not alert:raise SystemExit("freeze a case for every category before real_model acceptance")
        jid=create_job(s,alert.id,"real-model-acceptance","v1-"+category)["id"]
    with Session.begin() as s:
        item=claim(s,job_id=jid)
    if item:run_claim(item)
    with Session() as s:
        job=s.get(AnalysisJob,jid);attempts=list(s.scalars(select(AnalysisAttempt).where(AnalysisAttempt.job_id==jid)))
        audit=list(s.scalars(select(ToolAudit).where(ToolAudit.attempt_id.in_([a.id for a in attempts]))))
        reports.append({"category":category,"job_id":jid,"snapshot_id":job.snapshot_id,"status":job.status,"error_code":job.error_code,"provider_mode":job.config["provider_mode"],"budget":job.budget,"tools":[a.payload for a in audit],"usage":[a.usage for a in attempts]})
(Path(os.getenv("EVIDENCE_DIR",".local"))/"real-model-results.json").write_text(json.dumps(reports,indent=2),encoding="utf-8")
print(json.dumps(reports,ensure_ascii=False))
raise SystemExit(0 if all(r["status"] in ["partial","succeeded"] and r["tools"] for r in reports) else 1)
