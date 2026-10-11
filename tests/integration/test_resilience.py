import json,os,subprocess,sys,uuid
from pathlib import Path
import pytest,psycopg
from psycopg import sql
from sqlalchemy import select,func,create_engine
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker
from backend.app.db import Session,engine
from backend.app.domain.models import DetectionTask,Alert,EventRow,AnalysisJob,Snapshot
from backend.app.ingest import ingest
from backend.app.workers import detector
from backend.app.analysis.jobs import create_job,claim
from tests.factory import Stream,batch
from tests.integration.test_analysis import alert
ROOT=Path(__file__).resolve().parents[2]

def test_real_connection_refusal_then_api_recovery(client,actors,monkeypatch):
    from backend.app.api import main
    bad=create_engine(engine.url.set(port=9),connect_args={"connect_timeout":1})
    data=Stream(host=actors["host_id"]);data.exec();payload=batch(data.events)
    for event in payload["events"]:event.update(data_space_id="live",data_origin="live",source_origin="live")
    with monkeypatch.context() as patch:
        patch.setattr(main,"Session",sessionmaker(bad))
        response=client.post("/api/v1/agent/events/batch",json=payload,headers=actors["host"])
        assert response.status_code==503 and "persisted_event_ids" not in response.text
    bad.dispose()
    assert client.post("/api/v1/agent/events/batch",json=payload,headers=actors["host"]).status_code==200

def test_detector_failure_rollback_and_separate_process_restart(monkeypatch):
    stream=Stream();stream.exec();stream.io();space="replay-"+uuid.uuid4().hex
    with Session.begin() as s:ingest(s,batch(stream.events,space=space),space,replay=True)
    class Fail:
        def __init__(self,*args):pass
        def rebuild(self,**kwargs):raise RuntimeError("controlled worker failure")
    with monkeypatch.context() as patch:
        patch.setattr(detector,"RuleEngine",Fail)
        with pytest.raises(RuntimeError):detector.process_one()
    with Session() as s:
        assert s.scalar(select(DetectionTask).where(DetectionTask.status=="queued"))
        assert not s.scalar(select(Alert).where(Alert.space==space))
    p=subprocess.run([sys.executable,"-m","backend.app.workers.detector","--once"],cwd=ROOT,capture_output=True,text=True)
    assert p.returncode==0,p.stderr
    with Session() as s:assert s.scalar(select(Alert).where(Alert.space==space))

def test_analyzer_process_failure_preserves_alert_and_snapshot(alert):
    with Session.begin() as s:
        jid=create_job(s,alert,"resilience",uuid.uuid4().hex)["id"]
        # Lease tests intentionally leave abandoned running attempts in this
        # disposable database. Keep this one-shot worker scenario independent
        # of whether those earlier leases expired during a slower CI run.
        for row in s.scalars(select(AnalysisJob).where(AnalysisJob.id!=jid,AnalysisJob.status.in_(["queued","running","retry_wait"]))):
            row.status="cancelled";row.cancel_requested=True
    p=subprocess.run([sys.executable,"-m","backend.app.workers.analyzer","--once"],cwd=ROOT,capture_output=True,text=True)
    assert p.returncode==0
    with Session() as s:
        job=s.get(AnalysisJob,jid);assert job.status=="failed" and job.error_code=="provider_unconfigured"
        assert s.get(Alert,alert) and s.get(Snapshot,job.snapshot_id).status=="ready"

def test_actual_postgres_dump_restore_of_isolated_database():
    import scripts.localdb as localdb
    binary=localdb.BIN if os.name=="nt" else None
    url=engine.url;env=os.environ.copy();env["PGPASSWORD"]=url.password or ""
    backup=ROOT/".local/backups"/(uuid.uuid4().hex+".dump");backup.parent.mkdir(parents=True,exist_ok=True)
    target="hostsec_restore_"+uuid.uuid4().hex
    maintenance=url.set(drivername="postgresql",database="postgres").render_as_string(hide_password=False)
    tool=lambda name:str(binary/(name+".exe")) if binary else name
    args=["-h",url.host,"-p",str(url.port),"-U",url.username]
    with Session() as s:before=s.scalar(select(func.count()).select_from(EventRow))
    with psycopg.connect(maintenance,autocommit=True) as c:c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(target)))
    try:
        p=subprocess.run([tool("pg_dump"),*args,"--no-owner","--no-acl","-Fc","-f",str(backup),url.database],env=env,capture_output=True)
        assert p.returncode==0,"pg_dump failed (credential-safe error)"
        p=subprocess.run([tool("pg_restore"),*args,"--no-owner","--no-acl","-d",target,str(backup)],env=env,capture_output=True)
        assert p.returncode==0,"pg_restore failed (credential-safe error)"
        with psycopg.connect(url.set(drivername="postgresql",database=target).render_as_string(hide_password=False)) as c:
            assert c.execute("SELECT count(*) FROM events").fetchone()[0]==before
            assert c.execute("SELECT version_num FROM alembic_version").fetchone()[0]=="0001"
        if os.getenv("EVIDENCE_DIR"):
            (Path(os.environ["EVIDENCE_DIR"])/"backup-restore.json").write_text(json.dumps({"database":"isolated test and restore databases","format":"PostgreSQL custom","rows":before,"migration":"0001","dump_contains_secrets":"excluded from evidence"}))
    finally:
        with psycopg.connect(maintenance,autocommit=True) as c:c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(target)))
        backup.unlink(missing_ok=True)
