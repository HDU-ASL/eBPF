"""Small, explicitly developmental fixture experiment. No real-model surrogate metrics."""
import copy,hashlib,json,os,random,sys,time
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from backend.app.detection.engine import RuleEngine
from backend.app.detection.config import DEFAULT
from backend.app.domain.projector import project
from backend.app.domain.contracts import canonical
from scripts.run import source_digest
if any(not arg.startswith("PLAN=") for arg in sys.argv[1:]):raise SystemExit("expected PLAN=experiments/plans/<registered-plan>.yaml")
plan_name=next((arg.split("=",1)[1] for arg in sys.argv[1:] if arg.startswith("PLAN=")),"experiments/plans/final.yaml")
plan_path=(ROOT/plan_name).resolve()
if not plan_path.is_relative_to((ROOT/"experiments/plans").resolve()) or plan_path.suffix!=".yaml":raise SystemExit("registered experiment plan required")
plan=yaml.safe_load(plan_path.read_text())
run_id=Path(os.environ["EVIDENCE_DIR"]).name if os.getenv("EVIDENCE_DIR") else "fixture-"+str(time.time_ns())
out=ROOT/"experiments/results"/run_id;out.mkdir(parents=True,exist_ok=False)
truth=json.loads((ROOT/plan["truth"]).read_text());catalog=json.loads((ROOT/plan["dataset"]).read_text())
categories=list(DEFAULT["windows"])
def baseline(events):
    observed=set()
    for e in events:
        o=e["object"];path=o.get("path_display") or o.get("exe_path") or ""
        if path in DEFAULT["sensitive_paths"]:observed.add("sensitive_file")
        if path in DEFAULT["shells"]:observed.add("reverse_shell")
        if e["event_type"]=="process.exec" and path.startswith("/tmp/"):observed.add("download_execute")
        if e["event_type"]=="process.exec" and any(word in " ".join(o["argv"]) for word in ["sh -c","bash -c"]):observed.add("web_command")
    return observed
def ablate(events,group):
    events=copy.deepcopy(events)
    source={"no_process":"process.","no_file":"file.","no_network":"net."}.get(group)
    if source:return [e for e in events if not e["event_type"].startswith(source)]
    for e in events:
        o=e["object"]
        if group=="path_proxy":
            for file in [o,o.get("exe_file")]:
                if file and "file_uid" in file:
                    path=file.get("path_display")
                    if path:file.update(file_uid="path-proxy-"+hashlib.sha256(path.encode()).hexdigest()[:20],mount_context="proxy",dev_major=0,dev_minor=0,inode="1")
        if group=="ignore_result":
            if e["event_type"] in ["file.read","file.write"]:e["result"]={"status":"succeeded","return_value":"64","errno":None};o["bytes_count"]=64
            if e["event_type"]=="process.exec_failed":e["event_type"]="process.exec";e["result"]={"status":"executed"}
            if e["event_type"].startswith("net."):e["event_type"]="net.state";e["result"]={"status":"established"};o.update(old_state="SYN_SENT",new_state="ESTABLISHED")
    return events
rows=[];templates=[]
for index,case in enumerate(truth):
    path=ROOT/catalog[case["dataset_id"]]["path"]
    assert hashlib.sha256(path.read_bytes()).hexdigest()==catalog[case["dataset_id"]]["sha256"]
    events=[json.loads(line) for line in path.read_text().splitlines()]
    variants={"B0":events,"B1":events,**{group:ablate(events,group) for group in plan["ablations"]}}
    for pct in plan["deletion_percent"]:
        rng=random.Random(plan["seed"]+index*100+pct)
        variants[f"drop_{pct}"]=[e for e in events if rng.random()>=pct/100]
    size=max(1,len(events)//4);start=max(0,(len(events)-size)//2);variants["drop_burst"]=events[:start]+events[start+size:]
    for group,visible in variants.items():
        begin=time.perf_counter();result=RuleEngine().rebuild(events=visible) if group!="B0" else None
        predicted=baseline(visible) if group=="B0" else {a["category"] for a in result["alerts"]}
        expected=set(case["expected_categories"])
        rows.append({"dataset_id":case["dataset_id"],"family":case["family"],"split":"development","group":group,"expected":sorted(expected),"predicted":sorted(predicted),"original_events":len(events),"visible_events":len(visible),"deleted_events":len(events)-len(visible),"duration_ms":(time.perf_counter()-begin)*1000,"alert_count":len(result["alerts"]) if result else len(predicted),"raw_ids":[e["event_id"] for e in visible],"missing_original_categories":sorted(expected-predicted),"extra_categories":sorted(predicted-expected),"seeds_present":all(set(a["seed_event_ids"])<={e["event_id"] for e in visible} for a in result["alerts"]) if result else None})
    graph=project(events)
    templates.append({"dataset_id":case["dataset_id"],"method":"T0","provider_mode":"template","summary_source":"backend facts","fact_ids":[f["fact_id"] for f in graph["facts"]],"edge_ids":[e["edge_id"] for e in graph["edges"]],"model_tokens":None,"model_quality":"not a model score"})
manifest={"run_id":run_id,"mode":"fixture","source_origin":"synthetic","source_sha256":source_digest(),"dataset_sha256":hashlib.sha256(canonical(catalog)).hexdigest(),"truth_sha256":hashlib.sha256(canonical(truth)).hexdigest(),"rule_sha256":hashlib.sha256(canonical(DEFAULT)).hexdigest(),"plan":plan,"plan_sha256":hashlib.sha256(canonical(plan)).hexdigest(),"categories":categories,"case_count":len(truth),"real_model":{"status":"blocked","missing_variables":[key for key in ["MODEL_BASE_URL","MODEL_ID","MODEL_API_KEY"] if not os.getenv(key)]},"normal_host_hours":None,"held_out_cases":0}
(out/"manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding="utf-8")
(out/"raw-counts.json").write_text(json.dumps(rows,ensure_ascii=False,indent=2),encoding="utf-8")
(out/"template-results.json").write_text(json.dumps(templates,ensure_ascii=False,indent=2),encoding="utf-8")
(ROOT/"experiments/results/latest.json").write_text(json.dumps({"run_id":run_id}))
if os.getenv("EVIDENCE_DIR"):(Path(os.environ["EVIDENCE_DIR"])/"experiment-output.json").write_text(json.dumps({"run_id":run_id,"path":str(out.relative_to(ROOT)),"groups":sorted({r["group"] for r in rows}),"fixture_only":True}))
print(json.dumps({"run_id":run_id,"case_count":len(truth),"fixture_runs":len(rows),"held_out_cases":0,"real_research":"blocked"}))
