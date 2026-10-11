import json,os,shutil,subprocess
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[1];out=Path(os.getenv("EVIDENCE_DIR",ROOT/".local"))
config=yaml.safe_load((ROOT/"deploy/compose.yaml").read_text())
assert {"postgres","migrate","api","detector","analyzer","web"}==set(config["services"])
assert config["services"]["web"]["ports"]==["127.0.0.1:8443:443"]
assert all(not s.get("privileged") for s in config["services"].values())
assert all(":latest" not in s["image"] for s in config["services"].values())
assert not config["services"]["postgres"].get("ports")
docker=shutil.which("docker")
results={"static_configuration":"pass","TLS":"required","database":"internal","images":"version tags; runtime digests pending actual pull","systemd":"configuration only, not installed"}
if not docker:
    results.update(status="blocked",code="BLOCKED_CONTAINER_RUNTIME",detail="docker executable not found; Compose build/start/fresh environment deployment unverified")
    (out/"deployment-results.json").write_text(json.dumps(results,indent=2));print(json.dumps(results));raise SystemExit(3)
p=subprocess.run([docker,"compose","-f","deploy/compose.yaml","config","--quiet"],cwd=ROOT,capture_output=True,text=True)
if p.returncode:print(p.stderr);raise SystemExit(p.returncode)
p=subprocess.run([docker,"info","--format","{{.ServerVersion}}"],capture_output=True,text=True)
if p.returncode:results.update(status="blocked",code="BLOCKED_CONTAINER_RUNTIME",detail="Docker daemon unavailable")
else:results.update(status="blocked",code="DEPLOYMENT_START_REQUIRED",detail="Configuration and daemon pass; explicit local up/ready checks still required",docker_version=p.stdout.strip())
(out/"deployment-results.json").write_text(json.dumps(results,indent=2));print(json.dumps(results));raise SystemExit(3)
