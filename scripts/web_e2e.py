"""Exercise the owned local application against a fresh real PostgreSQL database."""
import json,os,secrets,subprocess,sys,time,uuid
from pathlib import Path
import httpx,psycopg
from psycopg import sql
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.isolation import validated_local_database_url
out=Path(os.environ.get("EVIDENCE_DIR",ROOT/".local/web-e2e"));out.mkdir(parents=True,exist_ok=True)
source=os.getenv("TEST_DATABASE_URL") or json.loads((ROOT/".local/runtime.json").read_text())["database_url"]
url=validated_local_database_url(source);db="hostsec_e2e_"+uuid.uuid4().hex
maintenance=url.set(drivername="postgresql",database="postgres").render_as_string(hide_password=False)
with psycopg.connect(maintenance,autocommit=True) as c:c.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(db)))
os.environ["DATABASE_URL"]=url.set(database=db).render_as_string(hide_password=False)
os.environ["COOKIE_SECURE"]="false"
processes=[];logs=[]
try:
    from alembic import command
    from alembic.config import Config
    command.upgrade(Config(str(ROOT/"backend/alembic.ini")),"head")
    from backend.app.db import Session
    from backend.app.domain.models import User,RuleVersion,Alert,DetectionTask
    from backend.app.security import hash_password
    from backend.app.detection.config import DEFAULT
    from backend.app.replay import replay_dataset
    from backend.app.workers.detector import drain
    credentials={}
    with Session.begin() as s:
        for role in ["admin","analyst","viewer"]:
            credentials[role]=secrets.token_urlsafe(20)
            s.add(User(username="e2e-"+role,role=role,password_hash=hash_password(credentials[role])))
        for rid in ["DET-RS-01","DET-SF-01","DET-DX-01","DET-WX-01"]:
            s.add(RuleVersion(id=rid+":1",rule_id=rid,version=1,active=True,config=DEFAULT,regression={"status":"not_run"}))
        dataset=next(iter(json.loads((ROOT/"tests/fixtures/catalog.json").read_text())))
        replay=replay_dataset(s,dataset)
    drain()
    from backend.app.analysis.jobs import create_job,claim,analyzer_config
    from backend.app.analysis.provider import FakeProvider
    from backend.app.workers.analyzer import run_claim
    with Session.begin() as s:
        alert_id=s.query(Alert).filter_by(space=replay["space"]).one().id
        config=analyzer_config();config.update(provider_mode="fake",model="fixture-e2e")
        job_id=create_job(s,alert_id,"browser-fixture",uuid.uuid4().hex,config)["id"]
        item=claim(s,job_id=job_id)
    class UntrustedText(FakeProvider):
        def request(self,*args,**kwargs):
            response=super().request(*args,**kwargs)
            if response["message"].get("content"):
                content=json.loads(response["message"]["content"]);content["summary"]='<img src=x onerror="window.__injected=1">';response["message"]["content"]=json.dumps(content)
            return response
    run_claim(item,provider=UntrustedText())
    with Session.begin() as s:
        existing=s.query(DetectionTask).filter(DetectionTask.partition["space"].as_string()==replay["space"]).first()
        existing.id="browser-blocked-fixture";existing.status="blocked";existing.attempts=5;existing.error_code="detector_processing_failed"
    # Separate history case: freeze a DX match before late foreign overwrite.
    # The original browser fixture remains a single reviewed sensitive alert.
    from tests.factory import Stream, batch, fileobj
    from backend.app.ingest import ingest
    correction_space="replay-correction-"+uuid.uuid4().hex
    correction=Stream();correction.exec(exe="/usr/bin/python3",task=True,when=1);correction.net(when=2)
    correction.io("write",path="/tmp/lab/item",inode="8001",when=3)
    correction.exec(exe="/tmp/lab/item",file=fileobj("f1","/tmp/lab/item","8001"),seq=2,when=5)
    with Session.begin() as s:ingest(s,batch(correction.events,space=correction_space),correction_space,replay=True)
    drain()
    with Session.begin() as s:
        old=s.query(Alert).filter_by(space=correction_space,category="download_execute").one()
        create_job(s,old.id,"browser-correction",uuid.uuid4().hex,config)
    correction.io("write",proc="foreign",path="/tmp/lab/item",inode="8001",when=4)
    with Session.begin() as s:ingest(s,batch([correction.events[-1]],space=correction_space),correction_space,replay=True)
    drain()
    race_space="replay-selection-"+uuid.uuid4().hex
    race=Stream();race.exec("first",exe="/usr/bin/cat",when=1);race.io(proc="first",file="first-file",when=2)
    race.exec("second",exe="/usr/bin/cat",when=3);race.io(proc="second",file="second-file",when=4)
    with Session.begin() as s:ingest(s,batch(race.events,space=race_space),race_space,replay=True)
    drain()
    env=os.environ.copy();env["E2E_CREDENTIALS"]=json.dumps(credentials);env["E2E_SPACE"]=replay["space"];env["E2E_CORRECTION_SPACE"]=correction_space;env["E2E_RACE_SPACE"]=race_space
    env["PLAYWRIGHT_BROWSERS_PATH"]=str(ROOT/".local/playwright")
    for name,args in [("api",[sys.executable,"-m","uvicorn","backend.app.api.main:app","--host","127.0.0.1","--port","8000"]),("web",[sys.executable,"scripts/tool.py","web","dev"])]:
        log=(out/(name+".log")).open("w",encoding="utf-8");logs.append(log)
        processes.append(subprocess.Popen(args,cwd=ROOT,env=env,stdout=log,stderr=log))
    for endpoint in ["http://127.0.0.1:8000/readyz","http://127.0.0.1:5173"]:
        for _ in range(100):
            try:
                if httpx.get(endpoint,timeout=1).status_code==200:break
            except httpx.HTTPError:pass
            time.sleep(.2)
        else:raise RuntimeError("local e2e endpoint not ready")
    chrome=Path("C:/Program Files/Google/Chrome/Application/chrome.exe")
    if chrome.exists():env["E2E_BROWSER_EXECUTABLE"]=str(chrome)
    else:
        install=subprocess.run([sys.executable,"scripts/tool.py","web","exec","playwright","install","chromium"],cwd=ROOT,env=env,timeout=180)
        if install.returncode:raise SystemExit(install.returncode)
    p=subprocess.run([sys.executable,"scripts/tool.py","web","e2e"],cwd=ROOT,env=env)
    if p.returncode:raise SystemExit(p.returncode)
    with Session() as s:
        a=s.query(Alert).filter_by(space=replay["space"]).one()
        assert a.status=="confirmed" and a.review_version==2
    print(json.dumps({"mode":"fixture","database":"isolated PostgreSQL","browser":"Chromium","review_persistence":"pass","screenshots":["alert-detail.png","overview.png"]}))
finally:
    for p in processes:
        if os.name=="nt":subprocess.run(["taskkill","/PID",str(p.pid),"/T","/F"],capture_output=True)
        else:p.terminate();p.wait(timeout=10)
    for log in logs:log.close()
    from backend.app.db import engine
    engine.dispose()
    with psycopg.connect(maintenance,autocommit=True) as c:c.execute(sql.SQL("DROP DATABASE {} WITH (FORCE)").format(sql.Identifier(db)))
