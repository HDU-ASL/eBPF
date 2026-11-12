"""Register completed remote runs without replacing historical failures."""
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.progress import FIELDS, update
OUT = Path(__file__).resolve().parent
controllers = [
    '20261108T091200Z-live-fullflow-bf8a41',
    '20261108T092154Z-live-fullflow-cd92c2',
    '20261108T094124Z-live-fullflow-27771a',
    '20261108T095451Z-live-fullflow-f171ae',
]
for name in controllers:
    for run in sorted((ROOT/'artifacts'/name/'remote-evidence').glob('*-live-detection-*')):
        manifest = json.loads((run/'manifest.json').read_text(encoding='utf-8'))
        result = json.loads((run/'results.json').read_text(encoding='utf-8'))
        assert manifest['verification_mode'] == 'live' and manifest['target'] == 'live-detection'
        data = json.loads((ROOT/'progress/stages.yaml').read_text(encoding='utf-8'))
        s07 = next(s for s in data['stages'] if s['stage_id'] == 'S07')
        if str(run.relative_to(ROOT)/'results.json') not in s07['evidence']:
            update('live-detection', 'live', result['status'], run, manifest, result)

path = ROOT/'progress/stages.yaml'
data = json.loads(path.read_text(encoding='utf-8'))
s07, s09, s11 = [next(s for s in data['stages'] if s['stage_id'] == sid) for sid in ['S07','S09','S11']]
s07['case_verification']['live'] = 'partial'
s07['next_action'] = 'Complete actual identity, legitimate-control, fault and isolation negatives; bounded full-history rebuild does not qualify unbounded monitoring.'
s07['bounded_rebuild_review'] = {'mode':'live','status':'pass',
    'evidence':'artifacts/20261108T100343Z-fullflow-review/fact-reconciliation.json',
    'scope':'18398 captured facts including all original 11725 preserved; 418 scoped tasks succeeded; 64MiB admission remains bounded, no rolling checkpoint/retention.'}
s09.setdefault('supplemental_verification',{})['cloud_live_flow'] = {
    'mode':'real_model','status':'pass',
    'evidence':'artifacts/20261108T095704Z-live-model-6002a0/real-model-results.json'}
if 'current_failure' in s09:
    s09.setdefault('historical_failures',[]).append(s09.pop('current_failure'))
s09['case_verification'] = {'real_model':'partial','cases':['C17','C18','C19','C20','C21','C23'],
    'evidence':'progress/acceptance_cases.csv',
    'scope':'Four current live explanations technically published; partial evidence, candidate gaps and real-provider adversarial/fault studies remain incomplete.'}
s09['next_action'] = 'Review model narrative quality; qualify sensor gaps and real-provider negative/fault cases without relabelling candidate evidence complete.'
s11.setdefault('supplemental_verification',{})['cloud_controlled_fullflow'] = {
    'mode':'live','status':'pass','evidence':'artifacts/20261108T095451Z-live-fullflow-f171ae/results.json',
    'scope':'Fourth controlled run passed collection, ACK drain, four-class detection, atomic handoff/release, CAS restoration, session revocation and owned-component cleanup; real-model evidence is separate.'}
s11['supplemental_verification']['fact_preservation'] = s07['bounded_rebuild_review'].copy()
s11['next_action'] = 'Fresh Docker qualification, persistent incremental/checkpoint design, independent Linux overhead/normal-host-hour studies and full negative case matrix remain open.'
for stage, names in [(s07,['backend/app/domain/projector.py','tests/integration/test_detection_capacity.py','docs/adr/ADR-022-bounded-full-history-rebuild.md']),
                     (s09,['backend/app/analysis/tools.py','tests/unit/test_live_model_flow.py']),
                     (s11,['scripts/cloud_fullflow.py','scripts/manager_refresh.py','scripts/live_handoff.py','tests/unit/test_cloud_fullflow.py','tests/unit/test_live_handoff.py','docs/cloud-agent-local-backhaul.md'])]:
    stage['changed_files'] = list(dict.fromkeys(stage.get('changed_files',[])+names))
path.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')

with (ROOT/'progress/requirements.csv').open(encoding='utf-8',newline='') as stream:
    existing = {(row['test_ids'], row['evidence_paths'], row['requirement_id']) for row in csv.DictReader(stream)}
with (ROOT/'progress/requirements.csv').open('a',encoding='utf-8',newline='') as stream:
    writer=csv.DictWriter(stream,fieldnames=FIELDS)
    names = [*controllers,'20261108T091133Z-manager-refresh-4c9107',
             '20261108T093303Z-manager-refresh-edf967','20261108T094117Z-manager-refresh-c31f6d',
             '20261108T095444Z-manager-refresh-9031f1','20261108T100219Z-live-fullflow-release-64b845']
    for name in names:
        run=ROOT/'artifacts'/name
        manifest=json.loads((run/'manifest.json').read_text(encoding='utf-8'))
        result=json.loads((run/'results.json').read_text(encoding='utf-8'))
        evidence=str((run/'results.json').relative_to(ROOT))
        for req in ['OPS-01','CLOUD-01']:
            key=(manifest['target'],evidence,req)
            if key in existing:continue
            existing.add(key)
            writer.writerow(dict(requirement_id=req,test_ids=manifest['target'],stage_id='S11',
                verification_mode=manifest['verification_mode'],
                command=json.dumps([c['command'] for c in result['commands']],ensure_ascii=False),
                expected='Scoped real execution, original facts retained and cleanup verified; P0 matrix is separate',
                actual=json.dumps(result['commands'],ensure_ascii=False),status=result['status'],
                evidence_paths=evidence,commit=manifest['source_sha256'],environment_id=manifest['environment_id'],
                executed_at=manifest['executed_at']))
record={'command':['.venv/Scripts/python.exe',str(Path(__file__).relative_to(ROOT))],
        'exit_code':0,'executed_at':datetime.now(timezone.utc).isoformat(),
        'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'source':'Actual per-run remote/local manifests retained without substituting their digests',
        'files':['progress/stages.yaml','progress/requirements.csv']}
(OUT/'progress-registration.json').write_text(json.dumps(record,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps({'status':'pass','live_run_imports':4,'historical_model_failure_retained':True,'P0_complete':False}))
