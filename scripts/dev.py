"""Project-local background demo processes; no installed service or public bind."""
import json,os,secrets,socket,subprocess,sys,time
from pathlib import Path
import httpx
ROOT=Path(__file__).resolve().parents[1];out=ROOT/".local/dev";out.mkdir(parents=True,exist_ok=True)
state=out/"pids.json";action=sys.argv[1] if len(sys.argv)>1 else "status"
if action=="stop":
    if state.exists():
        for row in json.loads(state.read_text()):
            if os.name=="nt":
                p=subprocess.run(["powershell","-NoProfile","-Command",f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(row['pid'])}').CommandLine"],capture_output=True)
                command=p.stdout.decode("utf-8",errors="replace").casefold()
                if str(ROOT).casefold() in command:subprocess.run(["taskkill","/PID",str(row["pid"]),"/T","/F"],capture_output=True)
            else:
                import signal
                cwd=Path(f"/proc/{row['pid']}/cwd")
                if cwd.exists() and cwd.resolve()==ROOT:os.kill(row["pid"],signal.SIGTERM)
        state.unlink()
    print('{"development_processes":"stopped; database retained"}');raise SystemExit(0)
if action=="status":
    try:r=httpx.get("http://127.0.0.1:8000/readyz",timeout=2);print(json.dumps({"ready":r.status_code,"processes":json.loads(state.read_text()) if state.exists() else []}))
    except httpx.HTTPError:print('{"ready":false}')
    raise SystemExit(0)
if action!="start":raise SystemExit(2)
for port in [8000,5173]:
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1",port))==0:raise SystemExit(f"Port {port} in use; keep existing process and inspect dev status")
credential=ROOT/".local/dev-admin.json"
if not credential.exists():credential.write_text(json.dumps({"username":"local-operator-"+secrets.token_hex(3),"password":secrets.token_urlsafe(24)}));credential.chmod(0o600)
account=json.loads(credential.read_text());env=os.environ.copy();env.update(ADMIN_USERNAME=account["username"],ADMIN_PASSWORD=account["password"],COOKIE_SECURE="false",PYTHONUTF8="1")
for command in [[sys.executable,"scripts/localdb.py"],[sys.executable,"-m","alembic","-c","backend/alembic.ini","upgrade","head"],[sys.executable,"-m","backend.app.cli"]]:
    p=subprocess.run(command,cwd=ROOT,env=env,capture_output=True)
    if p.returncode:raise SystemExit("local bootstrap failed; no secret-bearing subprocess output emitted")
env.pop("ADMIN_PASSWORD",None)
processes=[]
for name,args in [("api",["-m","uvicorn","backend.app.api.main:app","--host","127.0.0.1","--port","8000"]),("detector",["-m","backend.app.workers.detector"]),("analyzer",["-m","backend.app.workers.analyzer"]),("web",["scripts/tool.py","web","dev"])]:
    log=(out/(name+".log")).open("a",encoding="utf-8")
    p=subprocess.Popen([sys.executable,*args],cwd=ROOT,env=env,stdout=log,stderr=log,creationflags=subprocess.CREATE_NO_WINDOW if os.name=="nt" else 0)
    log.close();processes.append({"name":name,"pid":p.pid})
state.write_text(json.dumps(processes,indent=2))
for url in ["http://127.0.0.1:8000/readyz","http://127.0.0.1:5173"]:
    for _ in range(50):
        try:
            if httpx.get(url,timeout=1).status_code==200:break
        except httpx.HTTPError:pass
        time.sleep(.2)
    else:raise SystemExit("development process readiness failed; inspect .local/dev logs and stop owned processes")
print(json.dumps({"url":"http://127.0.0.1:5173","credentials_file":".local/dev-admin.json","processes":processes,"binding":"loopback only","model":"unconfigured unless environment provides resources"}))
