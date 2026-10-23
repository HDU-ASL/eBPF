"""Real load/attach and independently recorded Linux actions. Never fall back to replay."""
import json,os,signal,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
out=Path(os.getenv("EVIDENCE_DIR",ROOT/".local/live"));out.mkdir(parents=True,exist_ok=True)
target=sys.argv[1]
from scripts.doctor import report
environment=report(True);(out/"kernel-environment.json").write_text(json.dumps(environment,ensure_ascii=False,indent=2),encoding="utf-8")
if environment["live_status"]!="pass":print(json.dumps({"status":"blocked","target":target,**environment["blocker"],"probes":environment["probes"]},ensure_ascii=False));raise SystemExit(3)
missing=[key for key in ["AGENT_CONFIG"] if not os.getenv(key)]
if target in ["live-ingest","live-detection","demo"]:missing +=[key for key in ["LIVE_VIEW_TOKEN"] if not os.getenv(key)]
if target=="live-detection" and not os.getenv("LIVE_ADMIN_TOKEN"):missing.append("LIVE_ADMIN_TOKEN")
if missing:print(json.dumps({"status":"blocked","code":"BLOCKED_LIVE_CONFIGURATION","missing_variables":missing}));raise SystemExit(3)
cfg=json.loads(Path(os.environ["AGENT_CONFIG"]).read_text(encoding="utf-8"))
from urllib.parse import urlparse
endpoint=urlparse(cfg["api_url"])
if endpoint.hostname not in ["localhost","127.0.0.1","::1"]:raise RuntimeError("Live helpers only authorize this loopback lab endpoint")
from scripts.runtime_layout import live_assets
try:agent,helper=live_assets(ROOT,out)
except FileNotFoundError:
    print(json.dumps({"status":"blocked","code":"BLOCKED_LIVE_ASSETS","detail":"Agent/helper missing; use release-package or build locally with a C compiler"}));raise SystemExit(3)
import copy,shutil,uuid
original_rules=[];candidate_ids=[];client=None
restored=False
def restore_rules():
    global restored
    if client and not restored:
        for original in original_rules:
            response=client.post("/api/v1/rule-versions/"+original["id"]+"/replays");response.raise_for_status()
            response=client.post("/api/v1/rule-versions/"+original["id"]+"/activate",json={"reason":"restore pre-acceptance active version"});response.raise_for_status()
        restored=True
import atexit
atexit.register(restore_rules)
if target=="live-detection":
    import httpx
    client=httpx.Client(base_url=cfg["api_url"],headers={"Authorization":"Bearer "+os.environ["LIVE_ADMIN_TOKEN"]},timeout=30)
    response=client.get("/api/v1/rules");response.raise_for_status();original_rules=[r for r in response.json()["items"] if r["active"]]
    if len(original_rules)!=4:raise RuntimeError("four active lab rules required")
    import secrets
    worker=out/secrets.token_hex(6);shutil.copy2(out/"helper",worker);worker.chmod(0o700)
    file_folder=out/"objects-file";file_folder.mkdir(exist_ok=True)
    cfg.setdefault("service_profiles",[]).append({"exe":str(worker),"uid":os.getuid(),"service":"lab-web-live"})
    protected=ROOT/".local/live-config";protected.mkdir(parents=True,exist_ok=True)
    config_path=protected/(uuid.uuid4().hex+".json");config_path.write_text(json.dumps(cfg));config_path.chmod(0o600)
    os.environ["AGENT_CONFIG"]=str(config_path)
    for rule in original_rules:
        config=copy.deepcopy(rule["config"]);config["version"]="live-"+uuid.uuid4().hex[:12]
        config["sensitive_paths"].append(str(file_folder/"item"));config["web_services"].append({"exe":str(worker),"uid":os.getuid(),"service":"lab-web-live"})
        response=client.post("/api/v1/rules/"+rule["rule_id"]+"/versions",json=config);response.raise_for_status();candidate=response.json()["id"];candidate_ids.append(candidate)
        response=client.post("/api/v1/rule-versions/"+candidate+"/replays");response.raise_for_status();assert response.json()["status"]=="pass"
        response=client.post("/api/v1/rule-versions/"+candidate+"/activate",json={"reason":"isolated loopback live acceptance with recorded temporary object and worker scope"});response.raise_for_status()
    (out/"rule-versions.json").write_text(json.dumps({"temporary":candidate_ids,"previous":[r["id"] for r in original_rules]}))
raw=out/"events.jsonl";log=(out/"agent.log").open("w")
process=subprocess.Popen([str(agent),"run","--config",os.environ["AGENT_CONFIG"],"--jsonl",str(raw)],stdout=log,stderr=log,cwd=ROOT)
try:
    time.sleep(1)
    if process.poll() is not None:raise RuntimeError("Agent terminated; inspect verifier/attach log")
    suites=["file","relay","transfer","worker"] if target=="live-detection" else [target.removeprefix("live-")] if target in ["live-process","live-file","live-tcp"] else ["process","file","tcp"]
    truth=[]
    for suite in suites:
        folder=out/("objects-"+suite);folder.mkdir(exist_ok=True)
        p=subprocess.run([str(worker if suite=="worker" else out/"helper"),suite,*([str(folder)] if suite in ["file","relay","transfer"] else [])],capture_output=True,text=True,timeout=15)
        records=[json.loads(line) for line in p.stdout.splitlines()];truth.extend(records)
        if p.returncode:raise RuntimeError("independent helper operation failed")
    (out/"helper-truth.json").write_text(json.dumps(truth,indent=2));time.sleep(3)
    if target=="live-detection":
        for _ in range(30):
            response=client.get("/api/v1/alerts",params={"host_id":cfg["host_id"],"limit":100});response.raise_for_status()
            current=[a for a in response.json()["items"] if a["rule_version"].startswith("live-")]
            if {"reverse_shell","sensitive_file","download_execute","web_command"}<={a["category"] for a in current}:break
            time.sleep(.5)
        else:raise RuntimeError("live scenario detection timeout; preserve actual observations")
finally:
    process.send_signal(signal.SIGINT)
    try:process.wait(timeout=5)
    except subprocess.TimeoutExpired:process.kill();process.wait()
    log.close()
    if client:
        restore_rules()
        client.close()
        config_path.unlink(missing_ok=True)
events=[json.loads(line) for line in raw.read_text().splitlines()]
from backend.app.domain.contracts import Event
for event in events:Event.model_validate(event)
assert events and all(e["source_origin"]=="live" and e["data_space_id"]=="live" for e in events)
pids={r["pid"] for r in truth}|{r["return"] for r in truth if r["action"].endswith("child")};observed=[e for e in events if e["tgid"] in pids]
assert observed
if "process" in suites:
    assert {"process.exec","process.exec_failed","process.fork","process.exit"}<={e["event_type"] for e in observed}
    assert any(e["object"].get("old_pid")!=e["tgid"] and e["object"].get("old_pid") for e in observed if e["event_type"]=="process.exec")
if "file" in suites:
    assert any(e["event_type"]=="file.read" and e["object"]["bytes_count"]==0 for e in observed)
    assert any(e["event_type"]=="file.write" and e["object"]["bytes_count"]>0 for e in observed)
    inode=next(r["inode"] for r in truth if r["action"]=="stat")
    assert any(e["object"].get("inode")==inode for e in observed)
if "tcp" in suites:
    assert {"pending","established","failed","closed"}<={e["result"]["status"] for e in observed if e["event_type"].startswith("net.")}
if target in ["live-ingest","live-detection","demo"]:
    import httpx
    for event in observed:
        response=httpx.get(cfg["api_url"]+"/api/v1/events",params={"event_id":event["event_id"]},headers={"Authorization":"Bearer "+os.environ["LIVE_VIEW_TOKEN"]},timeout=10)
        response.raise_for_status();assert response.json()["items"]
if target=="live-detection":
    import httpx
    response=httpx.get(cfg["api_url"]+"/api/v1/alerts",params={"host_id":cfg["host_id"],"limit":100},headers={"Authorization":"Bearer "+os.environ["LIVE_VIEW_TOKEN"]},timeout=10)
    response.raise_for_status();alerts=[a for a in response.json()["items"] if a["rule_version"].startswith("live-") and set(a["seed_event_ids"])<={e["event_id"] for e in observed}]
    expected={"reverse_shell","sensitive_file","download_execute","web_command"}
    assert expected<={a["category"] for a in alerts},"actual live four-class evidence incomplete"
    (out/"live-alerts.json").write_text(json.dumps(alerts,indent=2))
(out/"live-assertions.json").write_text(json.dumps({"suites":suites,"truth":truth,"event_ids":[e["event_id"] for e in observed]},indent=2))
print(json.dumps({"status":"pass","target":target,"event_count":len(observed),"verification_mode":"live"}))
