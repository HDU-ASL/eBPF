import os,secrets,shutil,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];out=ROOT/".local/deploy";out.mkdir(parents=True,exist_ok=True)
for name in ["db_password","admin_password","model_key"]:
    p=out/name
    if not p.exists():p.write_text(secrets.token_urlsafe(32) if name!="model_key" else "",encoding="utf-8");p.chmod(0o600)
openssl=shutil.which("openssl") or ("C:/Program Files/Git/usr/bin/openssl.exe" if Path("C:/Program Files/Git/usr/bin/openssl.exe").exists() else None)
if not (out/"localhost.crt").exists():
    if not openssl:print('{"status":"blocked","code":"LOCAL_TLS_GENERATOR_MISSING","action":"provide .local/deploy/localhost.crt and localhost.key"}');raise SystemExit(3)
    subprocess.run([openssl,"req","-x509","-newkey","rsa:3072","-nodes","-days","30","-keyout",str(out/"localhost.key"),"-out",str(out/"localhost.crt"),"-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost,IP:127.0.0.1"],check=True,capture_output=True)
    (out/"localhost.key").chmod(0o600)
print('{"configuration":".local/deploy","secret_values":"not logged","certificate":"local only, 30 days"}')
