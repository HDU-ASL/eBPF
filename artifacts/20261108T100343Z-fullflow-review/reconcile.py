"""Read-only reconciliation of captured cloud facts, with public evidence only."""
import hashlib
import json
import os
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
OUT = Path(__file__).resolve().parent
from scripts.dev import local_database_url
from scripts.isolation import PG_ROUTING_ENV
from scripts.run import source_digest
for name in PG_ROUTING_ENV:
    os.environ.pop(name, None)
os.environ['DATABASE_URL'] = local_database_url(ROOT)
from backend.app.db import Session
from backend.app.domain.contracts import canonical
from backend.app.domain.models import DetectionTask, EventRow
from sqlalchemy import func, select, text

HOST = '12976eeb-baac-4c49-af2d-ff91bfdd95bf'
CONTROLLERS = [
    '20261108T091200Z-live-fullflow-bf8a41',
    '20261108T092154Z-live-fullflow-cd92c2',
    '20261108T094124Z-live-fullflow-27771a',
    '20261108T095451Z-live-fullflow-f171ae',
]
roots = [ROOT/'artifacts/20261108T062417Z-cloud-deploy',
         *[ROOT/'artifacts'/name for name in CONTROLLERS]]
start = source_digest()
expected, captures = {}, []
for root in roots:
    for path in sorted((root/'remote-evidence').glob('*/events.jsonl')):
        assert path.stat().st_size < 32*1024*1024
        ids = set()
        for line in path.read_text(encoding='utf-8').splitlines():
            event = json.loads(line)
            assert event['host_id'] == HOST and event['data_space_id'] == 'live'
            assert event['source_origin'] == 'live' and event['data_origin'] == 'live'
            event_id = event['event_id']
            value = hashlib.sha256(canonical(event)).hexdigest()
            assert event_id not in expected or expected[event_id] == value
            expected[event_id] = value
            ids.add(event_id)
        captures.append({'path':path.relative_to(ROOT).as_posix(),
                         'unique_events':len(ids), 'file_sha256':hashlib.sha256(path.read_bytes()).hexdigest()})

actual, corrupt = {}, []
with Session() as session:
    session.execute(text('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY'))
    query = select(EventRow.event_id, EventRow.digest, EventRow.payload).where(
        EventRow.space == 'live', EventRow.host_id == HOST).order_by(EventRow.event_id)
    for event_id, value, payload in session.execute(query.execution_options(yield_per=250)):
        actual[event_id] = value
        if hashlib.sha256(canonical(payload)).hexdigest() != value:
            corrupt.append(event_id)
    tasks = dict(session.execute(select(DetectionTask.status, func.count()).where(
        DetectionTask.partition['host'].as_string() == HOST,
        DetectionTask.partition['space'].as_string() == 'live').group_by(DetectionTask.status)).all())
    session.rollback()
missing = sorted(set(expected)-set(actual))
extra = sorted(set(actual)-set(expected))
changed = sorted(key for key in expected.keys() & actual.keys() if expected[key] != actual[key])
assert not missing and not extra and not changed and not corrupt
assert set(tasks) == {'succeeded'}
def folded(values):
    h = hashlib.sha256()
    for key in sorted(values):
        h.update((key+'\0'+values[key]+'\n').encode())
    return h.hexdigest()
original_paths = [row for row in captures if '062417Z-cloud-deploy' in row['path']]
original_ids = set()
for row in original_paths:
    for line in (ROOT/row['path']).read_text(encoding='utf-8').splitlines():
        original_ids.add(json.loads(line)['event_id'])
before = json.loads((ROOT/'artifacts/20261108T091133Z-manager-refresh-4c9107/before.json').read_text(encoding='utf-8'))
original_digest = folded({key: actual[key] for key in original_ids})
assert len(original_ids) == before['events'] == 11725
assert original_digest == before['immutable_event_id_digest_sha256']
result = {'status':'pass', 'verification_mode':'live', 'database_access':'repeatable-read READ ONLY',
    'host_id':HOST, 'data_space_id':'live', 'captures':captures,
    'captured_unique_events':len(expected), 'persisted_host_events':len(actual),
    'missing':missing, 'extra':extra, 'changed_digests':changed, 'corrupt_payload_digests':corrupt,
    'original_events_preserved':len(original_ids), 'original_event_digest_unchanged':True,
    'original_event_id_digest_sha256':original_digest,
    'all_captured_event_id_digest_sha256':folded(actual), 'detection_tasks_by_status':tasks,
    'qualification':'Exact captured userspace event sets and payload digests only; not a proof of unknown kernel-buffer completeness.'}
(OUT/'fact-reconciliation.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
(OUT/'reconciliation-command.json').write_text(json.dumps({
    'command':['.venv/Scripts/python.exe',str(Path(__file__).relative_to(ROOT))], 'exit_code':0,
    'executed_at':datetime.now(timezone.utc).isoformat(), 'system':platform.platform(),
    'python':sys.version, 'database':'validated project-local PostgreSQL 16.4; URL value omitted',
    'environment_variables':['DATABASE_URL'], 'source_sha256':start,
    'source_sha256_after':source_digest(),
    'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
},ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps({key:result[key] for key in ['status','captured_unique_events','persisted_host_events','original_events_preserved','detection_tasks_by_status']}))
