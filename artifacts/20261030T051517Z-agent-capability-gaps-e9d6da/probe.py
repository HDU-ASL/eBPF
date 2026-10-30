import json,sys
from pathlib import Path
root=Path(__file__).resolve().parents[2];sys.path.insert(0,str(root))
from backend.app.detection.engine import RuleEngine
from tests.factory import Stream,fileobj
results={"verification_mode":"fixture","live":"not_run","cases":[]}
for task in [False,True]:
 s=Stream();s.exec("command",exe="/bin/sh",args=["/bin/sh","-c","download; execute"],task=task,when=1)
 s.fork("command","downloader",when=2);s.exec("downloader",exe="/usr/bin/curl",when=3)
 s.net("downloader",when=4);s.io("write",proc="downloader",file="f1",path="/tmp/a",inode="8001",when=5)
 s.fork("command","executor",when=6);s.exec("executor",exe="/tmp/a",file=fileobj("f1","/tmp/a","8001"),when=7)
 categories=sorted({a["category"] for a in RuleEngine().rebuild(events=s.events)["alerts"]})
 results["cases"].append({"case":"sibling_downloader_executor","task_boundary":task,"origin":"Agent currently emits false; true is a synthetic comparison","categories":categories,"events":s.events})
for cwd in [None,"/opt/lab"]:
 s=Stream();s.exec(exe="/usr/sbin/lab-backup",service="backup",cwd=cwd,when=1);s.io(when=2)
 categories=sorted({a["category"] for a in RuleEngine().rebuild(events=s.events)["alerts"]})
 results["cases"].append({"case":"default_backup_allowlist","cwd":cwd,"origin":"Agent currently emits null; /opt/lab is a synthetic comparison","categories":categories,"events":s.events})
Path(__file__).with_name("results.json").write_text(json.dumps(results,ensure_ascii=False,indent=2),encoding="utf-8")
print(json.dumps({"verification_mode":"fixture","cases":[{k:v for k,v in c.items() if k!="events"} for c in results["cases"]]}))
