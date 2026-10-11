import os,subprocess,sys
from pathlib import Path
from urllib.parse import quote
for name in ["MODEL_API_KEY","ADMIN_PASSWORD"]:
    file=os.getenv(name+"_FILE")
    if file:os.environ[name]=Path(file).read_text().strip()
if os.getenv("DB_PASSWORD_FILE"):
    password=Path(os.environ["DB_PASSWORD_FILE"]).read_text().strip()
    os.environ["DATABASE_URL"]="postgresql+psycopg://hostsec:"+quote(password,safe="")+"@postgres:5432/hostsec"
if sys.argv[1:]==["bootstrap"]:
    p=subprocess.run([sys.executable,"-m","alembic","-c","backend/alembic.ini","upgrade","head"])
    if p.returncode:raise SystemExit(p.returncode)
    os.execv(sys.executable,[sys.executable,"-m","backend.app.cli"])
os.execvp(sys.argv[1],sys.argv[1:])
