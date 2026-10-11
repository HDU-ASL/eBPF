import copy
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tests.factory import Stream, fileobj

datasets, truth = {}, []


def add(name, stream, expected, family, state=None):
    key = "d-" + hashlib.sha256(name.encode()).hexdigest()[:12]
    (ROOT / "tests/fixtures").mkdir(parents=True, exist_ok=True)
    path = ROOT / "tests/fixtures" / (key + ".jsonl")
    path.write_text("\n".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in stream.events)+"\n", encoding="utf-8")
    datasets[key] = {"path": path.relative_to(ROOT).as_posix(), "sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "source_origin": "synthetic"}
    truth.append({"dataset_id": key, "description": name, "family": family, "expected_categories": expected, "expected_access_state": state, "split": "development"})


for state, rv, expected_state in [("read", 64, "read_confirmed"), ("open", 3, "opened"), ("read", 0, None), ("open", -13, "denied")]:
    s = Stream(); s.exec(exe="/usr/bin/cat"); s.io(kind=state, rv=rv)
    add("sensitive-"+expected_state if expected_state else "sensitive-EOF", s, ["sensitive_file"] if expected_state else [], "sf", expected_state)
s = Stream(); s.exec(exe="/usr/sbin/lab-backup", service="backup", cwd="/opt/lab"); s.io()
add("sensitive-approved-backup", s, [], "sf")
s = Stream(); s.exec(exe="/usr/bin/cat"); s.io(kind="open", rv=3, flags=2097152)
add("sensitive-O_PATH", s, ["sensitive_file"], "sf", "opened")
for variant in ["shell-first", "connect-first-exec", "parent-first", "pending", "failed", "unrelated", "no-network", "maintenance", "pid-reuse"]:
    s = Stream()
    if variant == "parent-first":
        s.exec(exe="/usr/bin/python3", task=True); s.net(); s.fork("p1", "p2"); s.exec("p2", parent="p1")
    elif variant == "connect-first-exec":
        s.exec(exe="/usr/bin/python3"); s.net(); s.exec(seq=2)
    else:
        s.exec(exe="/bin/sh", service="maintenance" if variant == "maintenance" else None, cwd="/opt/maintenance" if variant == "maintenance" else "/tmp/lab")
        if variant != "no-network":
            s.net(proc="p2" if variant in ["unrelated", "pid-reuse"] else "p1", state=variant if variant in ["pending", "failed"] else "established", port=45679 if variant == "maintenance" else 45678)
    add("rs-"+variant, s, ["reverse_shell"] if variant in ["shell-first", "connect-first-exec", "parent-first"] else [], "rs")
for variant in ["direct", "siblings", "script", "no-exec", "exec-before-write", "different-object", "different-context", "CI", "overwrite", "no-connect", "path-only"]:
    s = Stream(); s.exec(exe="/usr/bin/python3", task=True, service="ci" if variant == "CI" else None, cwd="/opt/ci" if variant == "CI" else "/tmp/lab")
    if variant == "siblings":
        s.fork("p1", "p2"); s.exec("p2", exe="/usr/bin/curl", parent="p1"); s.fork("p1", "p3")
    writer = "p2" if variant == "siblings" else "p1"
    executor = "p3" if variant == "siblings" else "p1"
    path = "/opt/ci/item" if variant == "CI" else "/tmp/lab/item"
    if variant != "no-connect": s.net(writer, port=45680 if variant == "CI" else 45678)
    if variant == "exec-before-write": s.exec(executor, exe=path, file=fileobj("f1", path))
    s.io("write", writer, path=path)
    if variant == "overwrite": s.exec("p4", exe="/usr/bin/cp", task=True); s.io("write", "p4", path=path)
    if variant not in ["no-exec", "exec-before-write"]:
        if variant == "script":
            s.exec(executor, exe="/usr/bin/python3", args=["python3", path], seq=2); s.io("read", executor, path=path, seq=2)
        else:
            uid = "f2" if variant == "different-object" else "f1"
            s.exec("p4" if variant == "different-context" else executor, exe=path, file=None if variant == "path-only" else fileobj(uid, path, "8002" if uid == "f2" else "9007199254740997"), seq=2, service="ci" if variant == "CI" else None, cwd="/opt/ci" if variant == "CI" else "/tmp/lab")
    add("dx-"+variant, s, ["download_execute"] if variant in ["direct", "siblings", "script"] else [], "dx")
for variant in ["shell", "helper-shell", "approved-helper", "two-branches", "no-command", "fake-nginx", "no-fork"]:
    s = Stream(); s.exec("web", exe="/usr/bin/gunicorn" if variant != "fake-nginx" else "/usr/sbin/nginx", service="web", cwd="/opt/app")
    if variant not in ["no-command", "no-fork"]:
        s.fork("web", "p1")
        if variant == "helper-shell": s.exec("p1", exe="/usr/bin/python3", parent="web"); s.fork("p1", "p2"); s.exec("p2", parent="p1")
        elif variant == "approved-helper": s.exec(parent="web", exe="/usr/bin/convert", args=["convert", "input.png", "output.png"], cwd="/opt/app")
        else: s.exec(parent="web")
        if variant == "two-branches": s.fork("web", "p3"); s.exec("p3", parent="web"); s.net("p3")
    elif variant == "no-fork": s.exec(parent="web")
    else: s.net("web")
    expected = ["web_command"] if variant in ["shell", "helper-shell", "two-branches"] else []
    if variant == "two-branches": expected += ["reverse_shell"]
    add("web-"+variant, s, expected, "wx")
(ROOT / "tests/truth").mkdir(parents=True, exist_ok=True)
(ROOT / "tests/fixtures/catalog.json").write_text(json.dumps(datasets, indent=2)+"\n", encoding="utf-8")
(ROOT / "tests/truth/fixture.v1.json").write_text(json.dumps(truth, indent=2)+"\n", encoding="utf-8")
# Shared language golden cases include full uint64 precision and semantic failures.
s = Stream(); good = s.exec(); good["sequence"] = "9007199254740993"; good["event_id"] = f'{s.host}:{s.boot}:{good["agent_epoch"]}:{good["sequence"]}'; good["capture_quality"]["truncated"] = True
samples = [{"name": "uint64-and-truncation", "valid": True, "event": good}]
for name, key, value in [("unknown-major", "schema_version", 2), ("unknown-kind", "event_type", "process.magic"), ("integer-ns", "event_time_mono_ns", 9007199254740993), ("invalid-uuid", "host_id", "h1"), ("unknown-field", "shell_command", "echo hi")]:
    e = copy.deepcopy(good); e[key] = value; samples.append({"name": name, "valid": False, "event": e})
s = Stream(); bad = s.io(rv=0); bad["result"] = {"status": "succeeded", "return_value": "0", "errno": 13}
samples.append({"name": "errno-success-conflict", "valid": False, "event": bad})
bad = copy.deepcopy(good); bad["exec_seq"] = 1; bad["image_resolution_status"] = "image_unknown"
samples.append({"name": "unknown-image-old-sequence", "valid": False, "event": bad})
for key, meta in datasets.items():
    for index, line in enumerate((ROOT / meta["path"]).read_text().splitlines()):
        samples.append({"name": key+"-"+str(index), "valid": True, "event": json.loads(line)})
s=Stream();diagnostic=s.net();diagnostic.update(proc_uid=None,exec_seq=None,image_resolution_status="image_unknown",tgid=None,tid=None,uid=None,euid=None);diagnostic["object"].update(direction="unknown",owner_proc_uid=None,owner_exec_seq=None,owner_quality="owner_unknown");diagnostic["result"]={"status":"state_changed"}
samples.append({"name":"unknown-owner-diagnostic","valid":True,"event":diagnostic})
for field,value in [("status","established"),("owner","callback-pid")]:
    invalid=copy.deepcopy(diagnostic)
    if field=="status":invalid["result"]["status"]=value
    else:invalid["object"]["owner_proc_uid"]=value
    samples.append({"name":"diagnostic-invalid-"+field,"valid":False,"event":invalid})
(ROOT / "contracts/samples.json").write_text(json.dumps(samples, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
print(f"{len(datasets)} datasets, {len(samples)} golden events; truth never in fixture catalog")
