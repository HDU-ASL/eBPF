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
flush_seconds=int(os.getenv("LIVE_FLUSH_SECONDS","90"))
if not 30<=flush_seconds<=600:raise ValueError("live_flush_seconds_out_of_range")
from scripts.cloud_agent import validate_api_url
from scripts.live_http import loopback_client,capture_alerts,observed_alerts
endpoint=validate_api_url(cfg["api_url"])
if endpoint.hostname not in ["localhost","127.0.0.1","::1"]:raise RuntimeError("Live helpers only authorize this loopback lab endpoint")
from scripts.runtime_layout import live_assets
try:agent,helper=live_assets(ROOT,out)
except FileNotFoundError:
    print(json.dumps({"status":"blocked","code":"BLOCKED_LIVE_ASSETS","detail":"Agent/helper missing; use release-package or build locally with a C compiler"}));raise SystemExit(3)
import copy,shutil,uuid
original_rules=[];candidate_ids=[];client=None;rule_session=None;rule_versions=set();captured_alerts=[]
restored=False
restoration_ok=False
completed=False
config_path=None
def restore_rules():
    global restored,restoration_ok
    if rule_session and not restored:
        result=rule_session.restore()
        restored=True
        restoration_ok=result["status"]=="restored"
        if not restoration_ok:raise RuntimeError("Live rule restoration incomplete; preserve rule-versions.json and operator changes")
import atexit
def captured_text(value):return value.decode("utf-8",errors="replace") if isinstance(value,bytes) else value or ""

def cleanup_live():
    try:
        restore_rules()
        if completed and (not rule_session or restoration_ok) and config_path:config_path.unlink(missing_ok=True)
    finally:
        if client:client.close()
atexit.register(cleanup_live)
if target=="live-detection":
    import httpx
    from scripts.live_rules import LiveRuleSession
    client=loopback_client(cfg["api_url"],os.environ["LIVE_ADMIN_TOKEN"])
    rule_session=LiveRuleSession(client,out/"rule-versions.json")
    original_rules=rule_session.begin()
    import secrets
    worker=out/secrets.token_hex(6);shutil.copy2(out/"helper",worker);worker.chmod(0o700)
    file_folder=out/"objects-file";file_folder.mkdir(exist_ok=True)
    cfg.setdefault("service_profiles",[]).append({"exe":str(worker),"uid":os.getuid(),"service":"lab-web-live"})
    for rule in original_rules:
        config=copy.deepcopy(rule["config"]);config["version"]="live-"+uuid.uuid4().hex[:12]
        rule_versions.add(config["version"])
        config["sensitive_paths"].append(str(file_folder/"item"));config["web_services"].append({"exe":str(worker),"uid":os.getuid(),"service":"lab-web-live"})
        candidate_ids.append(rule_session.activate(rule,config))
# Each acceptance run keeps its own durable spool; earlier failed-run queues
# stay intact. All runs retain the same host/boot/live DB partition and limits.
protected=ROOT/".local/live-config";protected.mkdir(parents=True,exist_ok=True)
cfg["spool_dir"]=str(ROOT/".local/live-spool"/out.name)
config_path=protected/(uuid.uuid4().hex+".json");config_path.write_text(json.dumps(cfg));config_path.chmod(0o600)
os.environ["AGENT_CONFIG"]=str(config_path)
(out/"spool-scope.json").write_text(json.dumps({"scope":"this acceptance run only; earlier spools preserved", "spool_dir":cfg["spool_dir"],"host_id":cfg["host_id"],"data_space_id":"live","partition_capacity_bypassed":False,"protected_config_file":str(config_path),"failed_run_config_retained":True},indent=2))

raw=out/"events.jsonl";log=(out/"agent.log").open("w")
ready_path=out/"agent-ready.json"
process=subprocess.Popen([str(agent),"run","--config",os.environ["AGENT_CONFIG"],"--jsonl",str(raw),"--ready-file",str(ready_path)],stdout=log,stderr=log,cwd=ROOT)
try:
    from scripts.live_ready import wait_for_agent_ready,AgentReadyError
    try:
        startup=wait_for_agent_ready(process,ready_path,cfg["host_id"])
    except AgentReadyError as failure:
        (out/"startup-status.json").write_text(json.dumps({"status":"fail","code":failure.code,"agent_exit_code":failure.exit_code,"readiness_file":str(ready_path)}),encoding="utf-8")
        raise RuntimeError(failure.code+"; inspect startup-status.json and agent.log") from None
    (out/"startup-status.json").write_text(json.dumps({"status":"ready",**startup}),encoding="utf-8")
    suites=["file","relay","transfer","worker"] if target=="live-detection" else [target.removeprefix("live-")] if target in ["live-process","live-file","live-tcp"] else ["process","file","tcp"]
    truth=[]
    for suite in suites:
        folder=out/("objects-"+suite);folder.mkdir(exist_ok=True)
        try:
            p=subprocess.run([str(worker if suite=="worker" else out/"helper"),suite,*([str(folder)] if suite in ["file","relay","transfer"] else [])],capture_output=True,text=True,timeout=15)
        except subprocess.TimeoutExpired as failure:
            (out/("helper-"+suite+"-stdout.log")).write_text(captured_text(failure.stdout),encoding="utf-8")
            (out/("helper-"+suite+"-stderr.log")).write_text(captured_text(failure.stderr),encoding="utf-8")
            (out/("helper-"+suite+"-status.json")).write_text(json.dumps({"exit_code":None,"timed_out":True,"timeout_seconds":15}),encoding="utf-8")
            raise RuntimeError("independent helper timed out; preserve truth output and private spool") from None
        (out/("helper-"+suite+"-stdout.log")).write_text(p.stdout,encoding="utf-8")
        (out/("helper-"+suite+"-stderr.log")).write_text(p.stderr,encoding="utf-8")
        (out/("helper-"+suite+"-status.json")).write_text(json.dumps({"exit_code":p.returncode}),encoding="utf-8")
        records=[json.loads(line) for line in p.stdout.splitlines()];truth.extend(records)
        if p.returncode:raise RuntimeError("independent helper operation failed")
    (out/"helper-truth.json").write_text(json.dumps(truth,indent=2));time.sleep(3)

finally:
    if process.poll() is None:process.send_signal(signal.SIGINT)
    try:process.wait(timeout=5)
    except subprocess.TimeoutExpired:process.kill();process.wait()
    log.close()
    (out/"agent-exit.json").write_text(json.dumps({"exit_code":process.returncode}),encoding="utf-8")
    if process.returncode:raise RuntimeError("Agent did not exit cleanly; preserve its log and spool")
# Probes are now stopped. Drain this run's persisted batches without adding
# baseline traffic while waiting for the SSH/TLS path to acknowledge them.
if target in ["live-ingest","live-detection","demo"]:
    try:
        sent=subprocess.run([str(agent),"flush","--config",str(config_path),"--timeout",str(flush_seconds)+"s"],capture_output=True,text=True,timeout=flush_seconds+5)
    except subprocess.TimeoutExpired as failure:
        (out/"flush-stdout.log").write_text(captured_text(failure.stdout),encoding="utf-8")
        (out/"flush-stderr.log").write_text(captured_text(failure.stderr),encoding="utf-8")
        (out/"flush-status.json").write_text(json.dumps({"exit_code":None,"collection_stopped":True,"timed_out":True,"error_type":"TimeoutExpired","timeout_seconds":flush_seconds+5}),encoding="utf-8")
        raise RuntimeError("live flush subprocess timed out; private config and spool retained") from None
    (out/"flush-stdout.log").write_text(sent.stdout,encoding="utf-8")
    (out/"flush-stderr.log").write_text(sent.stderr,encoding="utf-8")
    (out/"flush-status.json").write_text(json.dumps({"exit_code":sent.returncode,"collection_stopped":True,"timeout_seconds":flush_seconds}),encoding="utf-8")
    if sent.returncode:raise RuntimeError("live run spool not acknowledged; inspect flush evidence")
if target=="live-detection":
    for _ in range(30):
        captured_alerts=capture_alerts(client,cfg["host_id"],rule_versions)
        (out/"live-alerts-captured.json").write_text(json.dumps({"rule_versions":sorted(rule_versions),"captured_before_rule_restoration":True,"alerts":captured_alerts},indent=2),encoding="utf-8")
        if {"reverse_shell","sensitive_file","download_execute","web_command"}<={a["category"] for a in captured_alerts}:break
        time.sleep(.5)
    else:raise RuntimeError("live scenario detection timeout; preserve actual observations")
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
    with loopback_client(cfg["api_url"],os.environ["LIVE_VIEW_TOKEN"],timeout=10) as viewer:
        for event in observed:
            response=viewer.get("/api/v1/events",params={"space":"live","event_id":event["event_id"]})
            response.raise_for_status();assert response.json()["items"]
if target=="live-detection":
    alerts=observed_alerts(captured_alerts,rule_versions,{e["event_id"] for e in observed})
    expected={"reverse_shell","sensitive_file","download_execute","web_command"}
    assert expected<={a["category"] for a in alerts},"actual live four-class evidence incomplete"
    (out/"live-alerts.json").write_text(json.dumps(alerts,indent=2))
(out/"live-assertions.json").write_text(json.dumps({"suites":suites,"truth":truth,"event_ids":[e["event_id"] for e in observed]},indent=2))
if target=="live-detection":
    from scripts.live_handoff import hold_for_analysis
    handoff_alerts=[next(a for a in sorted(alerts,key=lambda row:row["id"]) if a["category"]==category)
        for category in ["reverse_shell","sensitive_file","download_execute","web_command"]]
    hold_for_analysis(out,{"host_id":cfg["host_id"],"boot_id":events[0]["boot_id"],
        "data_space_id":"live","source_origin":"live","event_ids":[e["event_id"] for e in observed],
        "rule_versions":sorted(rule_versions),"alerts":handoff_alerts},int(os.getenv("LIVE_FULLFLOW_HOLD_SECONDS","0")))
completed=True
cleanup_live()
print(json.dumps({"status":"pass","target":target,"event_count":len(observed),"verification_mode":"live"}))
