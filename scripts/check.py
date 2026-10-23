"""Compile sources and check generated contract/migration drift without modifying them."""
import hashlib,json,py_compile,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
for folder in ["backend","scripts","tests","experiments","contracts"]:
    for p in (ROOT/folder).rglob("*.py"):py_compile.compile(str(p),doraise=True)
assert (ROOT/"contracts/event.v1.schema.json").read_bytes()==(ROOT/"agent/internal/contract/event.v1.schema.json").read_bytes()
from backend.app.detection.config import DEFAULT,validate_config
validate_config(DEFAULT)
from sqlalchemy.schema import CreateTable,CreateIndex
from sqlalchemy.dialects import postgresql
from backend.app.domain.models import Base
assert hashlib.sha256((ROOT/"backend/migrations/schema0001.sql").read_text(encoding="utf-8").encode()).hexdigest()=="0a0b311f61ccc95c7ae314e87f8aa6d9bb8a91d28fcab181b57bb4d4e18fee3a", "historical migration 0001 must remain immutable"
from alembic.config import Config
from alembic.script import ScriptDirectory
head=ScriptDirectory.from_config(Config(str(ROOT/"backend/alembic.ini"))).get_current_head()
frozen=f"-- Frozen PostgreSQL schema after migration {head}. Change through a new migration.\n"
for table in Base.metadata.sorted_tables:
    frozen+=str(CreateTable(table).compile(dialect=postgresql.dialect())).strip()+";\n"
    for index in sorted(table.indexes,key=lambda i:i.name):frozen+=str(CreateIndex(index).compile(dialect=postgresql.dialect())).strip()+";\n"
assert frozen==(ROOT/f"backend/migrations/schema{head}.sql").read_text(encoding="utf-8"),"model/schema drift requires reviewed migration"
from scripts.targets import resolve
from scripts.progress import SPECS
for stage,_,_,targets in SPECS:
    for target in targets:
        if target in ["doctor","doctor-live"] or target.startswith("live-"):continue
        for args in resolve(target,[]):
            if len(args)>1 and args[1].endswith(".py"):assert (ROOT/args[1]).is_file(),args[1]
print(json.dumps({"python_compile":"pass","go_schema_copy":"equal","rule_config":"valid","target_entries":"present","migration_head":head,"historical_0001":"unchanged"}))
