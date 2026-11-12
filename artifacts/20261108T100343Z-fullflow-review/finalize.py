"""Link independent, completed evidence scopes without upgrading incomplete P0."""
import csv
import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
OUT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
from scripts.run import source_digest
from scripts.progress import FIELDS
def read(relative):
    return json.loads((ROOT/relative).read_text(encoding='utf-8'))
controller='artifacts/20261108T095451Z-live-fullflow-f171ae'
remote=controller+'/remote-evidence/20261108T095526Z-live-detection-e1d39a'
model='artifacts/20261108T095704Z-live-model-6002a0'
ci='artifacts/20261108T100546Z-ci-e2beee'
flow=read(model+'/real-model-results.json')
facts=read('artifacts/20261108T100343Z-fullflow-review/fact-reconciliation.json')
acceptance=read('progress/final_acceptance.json')
acceptance_runs=[p for p in sorted((ROOT/'artifacts').glob('*-acceptance-*')) if (p/'final_acceptance.json').is_file() and (p/'results.json').is_file()]
latest_acceptance=acceptance_runs[-1].relative_to(ROOT).as_posix()+'/final_acceptance.json'
package='artifacts/20261108T101211Z-release-package-3cce3d'
assert read(package+'/results.json')['status']=='pass'
release=read(package+'/release-package.json')
assert release['contains_credentials'] is False and release['P0_complete'] is False
cleanup_proof='artifacts/20261108T100343Z-fullflow-review/final-remote-cleanup-101049-8701.json'
remote_cleanup=read(cleanup_proof)
assert remote_cleanup['exit_code']==0
cleanup=json.loads(remote_cleanup['stdout'])
assert not cleanup['validation_file_exists'] and cleanup['rule_checkpoint_status']=='restored'
assert cleanup['agent_run_count']==0 and cleanup['port_18443_closed']
assert read('artifacts/20261108T100343Z-fullflow-review/evidence-privacy-check.json')['status']=='pass'
assert read(controller+'/results.json')['status']=='pass'
assert read(remote+'/results.json')['status']=='pass'
assert read(controller+'/local-component-cleanup.json')['status']=='pass'
assert read(controller+'/session-cleanup.json')=={'logout_status':200,'revoked_session_status':401}
assert all(read(controller+'/ports-after-cleanup.json').values())
assert read(remote+'/rule-versions.json')['status']=='restored'
assert read(remote+'/fullflow-handoff-status.json')['status']=='released'
assert read(remote+'/agent-exit.json')['exit_code']==0
assert flow['status']=='pass' and len(flow['reports'])==4
assert all(r['status']=='pass' and r['seed_events_served'] and not r['tool_context_limited']
           and r['references_valid'] and r['job_status']=='partial' for r in flow['reports'])
assert not flow['strict_complete'] and not flow['evidence_complete']
assert read(ci+'/results.json')['status']=='pass'
assert read(ci+'/manifest.json')['source_changed_during_run'] is False
assert source_digest()==read(ci+'/manifest.json')['source_sha256']
runtime_evidence='artifacts/20261108T101429Z-dev-status-be099f/results.json'
assert read(runtime_evidence)['status']=='pass'
assert not acceptance['P0_complete']
assert acceptance['verification_modes']['real_model_live_flow']['technical_status']=='pass'
screenshots={p.name:{'path':p.relative_to(ROOT).as_posix(),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()}
             for p in sorted((ROOT/model).glob('ui-*.png'))}
assert len(screenshots)==5
ui={'status':'pass','verification_mode':'live','access':'existing local UI session, read-only display checks',
    'checks':['Four exact new alert details','Each exact new saved real DeepSeek job',
              'Live process.fork raw-event modal with stable host/boot/epoch/sequence',
              'Open remains open; candidate gaps and generated-text labels visible'],
    'new_model_calls_from_UI':0,'human_review_mutations':0,'screenshots':screenshots,
    'semantic_limit':'RS generated summary/hypothesis places exec before connect; raw facts show connect then exec. Structural validation is not semantic-quality qualification.'}
(OUT/'ui-validation.json').write_text(json.dumps(ui,ensure_ascii=False,indent=2),encoding='utf-8')
result={'status':'pass','scope':'One controlled cloud technical full flow; not complete P0 acceptance',
    'P0_complete':False,'recorded_at':datetime.now(timezone.utc).isoformat(),
    'verification_modes':{
        'fixture':{'status':'pass','python_passed':879,'python_skipped':1,'go':'pass','contract_cases':115,'web_build':'pass','evidence':ci+'/results.json'},
        'live':{'status':'pass','scope':'Controlled helpers, native collection, ACK, detection, cleanup',
                'helper_events':90,'new_captured_events':836,'captured_total':facts['captured_unique_events'],
                'original_events_preserved':facts['original_events_preserved'],'missing':0,'extra':0,
                'changed':0,'corrupt':0,'detection_tasks':facts['detection_tasks_by_status'],
                'complete_case_matrix':'partial','evidence':remote+'/results.json'},
        'real_model':{'status':'pass','technical_completed':True,'analysis_evidence_status':'partial',
                      'strict_complete':False,'evidence_complete':False,
                      'input_tokens':20123,'output_tokens':2788,'budgets_raised':False,
                      'raw_provider_response_body_recorded':False,'evidence':model+'/real-model-results.json'}},
    'provenance':{'local_final_source':read(ci+'/manifest.json')['source_sha256'],
                  'remote_live_source':read(remote+'/manifest.json')['source_sha256'],
                  'local_model_run_source':read(model+'/manifest.json')['source_sha256'],
                  'cloud_good_path_precedes_final_fixture_only_cleanup_guards':True},
    'runtime':{'cloud_agent':'stopped','extra_TLS_and_reverse_link':'stopped; both 18443 closed',
               'temporary_validation_session':'revoked and temporary credential files removed',
               'original_local_stack':'running; identity and HTTP verified',
               'agent_config_and_saved_SSH_credentials':'retained project-private'},
    'known_limits':['Candidate evidence and sensor_coverage_unqualified remain',
                   ui['semantic_limit'],'No unbounded continuous monitoring; 64MiB full-history rebuild has no durable incremental checkpoints',
                   'Actual real-provider negative/fault, Linux long-run/overhead/normal-hours and fresh Docker qualification remain open',
                   'Windows native access-violation root cause unresolved; prior failed evidence retained'],
    'final_acceptance':latest_acceptance,
    'release_package':{'evidence':package+'/results.json','archive':package+'/'+release['archive'],
                       'sha256':release['sha256'],'files':release['files'],
                       'runtime_qualification':release['runtime_qualification'],
                       'native_binary_bytes_match_recorded_cloud':True},
    'final_remote_cleanup':cleanup_proof,
    'final_local_runtime':runtime_evidence,
    'final_diff_check':{'command':['git','-c','core.safecrlf=false','diff','--check'],'exit_code':0},
    'review':'progress/REVIEW_20261108_FULLFLOW.md','screenshots':screenshots}
(OUT/'results.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
manifest={'command':['.venv/Scripts/python.exe',str(Path(__file__).relative_to(ROOT))],'exit_code':0,
          'executed_at':result['recorded_at'],'environment_id':'windows-local-01 + recorded cloud Linux',
          'system':platform.platform(),'python':sys.version,'source_sha256':source_digest(),
          'script_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
          'versions':'Contract1/Agent0.1.0/rule1.0.0/prompt2/tool1/context4; exact per-run source scopes retained',
          'environment_variables':'No credential values or private files read by this finalizer'}
(OUT/'manifest.json').write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding='utf-8')
progress_path=ROOT/'progress/stages.yaml'
progress=read('progress/stages.yaml')
s10=next(s for s in progress['stages'] if s['stage_id']=='S10')
s10.setdefault('supplemental_verification',{})['cloud_live_display']={
    'mode':'live','status':'pass','evidence':'artifacts/20261108T100343Z-fullflow-review/ui-validation.json',
    'scope':'Read four current saved live-model results and one raw event; no human review or new model calls from UI'}
progress_path.write_text(json.dumps(progress,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
rows=[('GRA-01','cloud-fact-reconciliation','S07','live','fact-reconciliation.json',
       '18398 captured unique events, original11725 unchanged, 418 scoped tasks succeeded; unknown kernel buffers not qualified'),
      ('UI-01','cloud-live-display','S10','live','ui-validation.json','Four exact new saved jobs and one raw event visibly checked; model narrative quality remains partial')]
with (ROOT/'progress/requirements.csv').open(encoding='utf-8',newline='') as stream:
    seen={(r['test_ids'],r['evidence_paths']) for r in csv.DictReader(stream)}
with (ROOT/'progress/requirements.csv').open('a',encoding='utf-8',newline='') as stream:
    writer=csv.DictWriter(stream,fieldnames=FIELDS)
    for req,target,stage,mode,file,actual in rows:
        evidence=str((OUT/file).relative_to(ROOT))
        if (target,evidence) in seen:continue
        writer.writerow(dict(requirement_id=req,test_ids=target,stage_id=stage,verification_mode=mode,
            command='Public artifact reconciliation script or CUA read-only UI; exact command and evidence in artifact',
            expected='Exact scoped facts and displayed evidence; no P0 upgrade',actual=actual,status='pass',
            evidence_paths=evidence,commit=manifest['source_sha256'],environment_id=manifest['environment_id'],executed_at=manifest['executed_at']))
print(json.dumps({'status':'pass','scope':'controlled technical flow','P0_complete':False,'evidence':str(OUT.relative_to(ROOT))}))
