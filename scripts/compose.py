import json,shutil,subprocess,sys,time,ssl
from pathlib import Path
import httpx
ROOT=Path(__file__).resolve().parents[1]
docker=shutil.which("docker")
if not docker:print('{"status":"blocked","code":"BLOCKED_CONTAINER_RUNTIME","detail":"docker executable not found"}');raise SystemExit(3)
target=sys.argv[1]
if target=="up":
    p=subprocess.run([sys.executable,"scripts/prepare_deploy.py"],cwd=ROOT)
    if p.returncode:raise SystemExit(p.returncode)
    p=subprocess.run([docker,"compose","-f","deploy/compose.yaml","up","-d","--build"],cwd=ROOT)
    if p.returncode:raise SystemExit(p.returncode)
    context=ssl.create_default_context(cafile=str(ROOT/".local/deploy/localhost.crt"))
    for _ in range(30):
        try:
            response=httpx.get("https://localhost:8443/readyz",verify=context,timeout=2)
            if response.status_code==200:print(json.dumps({"url":"https://localhost:8443","ready":response.json()}));break
        except httpx.HTTPError:pass
        time.sleep(1)
    else:raise SystemExit("Local TLS endpoint did not become ready")
else:raise SystemExit(subprocess.run([docker,"compose","-f","deploy/compose.yaml","stop"],cwd=ROOT).returncode)
