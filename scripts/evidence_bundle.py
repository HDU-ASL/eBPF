"""Bundle checked-in sources and sanitized evidence; never protected configs or DB dumps."""
import hashlib,json,os,re,zipfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];out=Path(os.getenv("EVIDENCE_DIR",ROOT/".local"))
dest=out/"hostsec-delivery.zip";files=[]
for folder in ["agent","backend","contracts","rules","web","tests","scripts","deploy","experiments","progress","docs","artifacts",".github"]:
    for p in (ROOT/folder).rglob("*"):
        if p.is_file() and not any(part in p.parts for part in ["node_modules","__pycache__","bin","dist"]) and p.suffix not in [".zip",".exe",".dump"] and p!=dest:files.append(p)
files += [ROOT/name for name in ["README.md","AGENTS.md","Makefile",".gitignore",".dockerignore"] if (ROOT/name).is_file()]
with zipfile.ZipFile(dest,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
    for p in sorted(set(files)):
        if p.suffix in [".log",".json",".md",".txt",".yaml",".csv"]:
            content=p.read_text(encoding="utf-8-sig",errors="replace")
            if re.search(r"Bearer [A-Za-z0-9._~+/-]{16,}",content):raise RuntimeError("unredacted bearer in evidence: "+str(p.relative_to(ROOT)))
        archive.write(p,p.relative_to(ROOT).as_posix())
result={"file":str(dest.relative_to(ROOT)),"files":len(set(files)),"sha256":hashlib.sha256(dest.read_bytes()).hexdigest(),"excluded":[".local",".tools",".venv","raw credentials","PostgreSQL dumps","node_modules","Windows executable binaries"],"P0_complete":json.loads((ROOT/"progress/final_acceptance.json").read_text())["P0_complete"]}
(out/"bundle.json").write_text(json.dumps(result,indent=2));print(json.dumps(result))
