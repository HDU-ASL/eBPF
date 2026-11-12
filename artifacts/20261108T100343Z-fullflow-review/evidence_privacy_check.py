"""Compare public evidence to local credential values without emitting values."""
import hashlib,json,sys
from datetime import datetime,timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
OUT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from scripts.dev import local_database_url
from sqlalchemy.engine import make_url
values={
    'MODEL_API_KEY':(ROOT/'.local/deepseek-api-key').read_bytes().strip(),
    'SSH_VAULT_KEY_FILE':(ROOT/'.local/ssh-vault.key').read_bytes().strip(),
    'DATABASE_URL_password':str(make_url(local_database_url(ROOT)).password).encode(),
}
assert all(len(v)>7 for v in values.values())
folders=[OUT,*[ROOT/'artifacts'/name for name in [
    '20261108T091200Z-live-fullflow-bf8a41','20261108T092154Z-live-fullflow-cd92c2',
    '20261108T094124Z-live-fullflow-27771a','20261108T095451Z-live-fullflow-f171ae',
    '20261108T092508Z-live-model-338534','20261108T093313Z-live-model-cfb31e',
    '20261108T094409Z-live-model-7e7bf8','20261108T095704Z-live-model-6002a0',
    '20261108T091133Z-manager-refresh-4c9107','20261108T093303Z-manager-refresh-edf967',
    '20261108T094117Z-manager-refresh-c31f6d','20261108T095444Z-manager-refresh-9031f1',
    '20261108T100546Z-ci-e2beee','20261108T100757Z-acceptance-d32787']]]
matches=[];count=0
for folder in folders:
    for path in folder.rglob('*'):
        if not path.is_file():continue
        count+=1
        data=path.read_bytes()
        present=[name for name,value in values.items() if value in data]
        if present:matches.append({'path':path.relative_to(ROOT).as_posix(),'variable_names':present})
result={'status':'fail' if matches else 'pass','scope':'Exact known local model key, SSH vault master key and DB password; not a comprehensive DLP proof',
        'credential_variable_names':list(values),'files_checked':count,'matches':matches,
        'executed_at':datetime.now(timezone.utc).isoformat(),
        'command':['.venv/Scripts/python.exe',str(Path(__file__).relative_to(ROOT))],
        'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'exit_code':1 if matches else 0}
values.clear()
(OUT/'evidence-privacy-check.json').write_text(json.dumps(result,indent=2),encoding='utf-8')
print(json.dumps({'status':result['status'],'files_checked':count,'matches':matches}))
raise SystemExit(result['exit_code'])
