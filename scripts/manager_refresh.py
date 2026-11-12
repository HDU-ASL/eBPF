"""Back up and reload this project's loopback manager; recover scoped blocked work.

This maintenance command preserves the web process, database and all facts. It
does not install or alter operating-system services. The detector is started
only after the explicit administrator retries have been journalled by the API.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import uuid

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host-id',required=True,type=uuid.UUID)
    parser.add_argument('--model-key-file',required=True,type=Path)
    args=parser.parse_args()
    from scripts.dev import local_database_url,process_identity,stop_record
    from scripts.cloud_link import private_path
    from scripts.isolation import PG_ROUTING_ENV
    from sqlalchemy.engine import make_url
    from sqlalchemy import select,func,cast,Text
    out=Path(os.environ['EVIDENCE_DIR']);host=str(args.host_id)
    env=os.environ.copy()
    for key in PG_ROUTING_ENV:
        env.pop(key,None);os.environ.pop(key,None)
    env['DATABASE_URL']=local_database_url(ROOT)
    os.environ['DATABASE_URL']=env['DATABASE_URL']
    env.update(PYTHONUTF8='1',COOKIE_SECURE='false',MODEL_PROTOCOL='deepseek',MODEL_BASE_URL='https://api.deepseek.com',MODEL_ID='deepseek-flash')
    key=private_path(args.model_key_file)
    if key.stat().st_size>4096:raise ValueError('model_key_file_invalid')
    env['MODEL_API_KEY']=key.read_text(encoding='utf-8').strip()
    if not env['MODEL_API_KEY']:raise ValueError('model_key_file_empty')
    journal=ROOT/'.local/dev/pids.json';original=journal.read_bytes();rows=json.loads(original)
    if {row['name'] for row in rows}!={'api','analyzer','detector','web'}:raise ValueError('manager_runtime_journal_invalid')
    for row in rows:
        if not row.get('identity') or process_identity(row['pid'])!=row['identity']:raise RuntimeError('manager_runtime_identity_mismatch')
    from backend.app.db import Session
    from backend.app.domain.models import EventRow,DetectionTask,AnalysisJob
    def fact_digest(session):
        h=hashlib.sha256()
        query=select(EventRow.event_id,EventRow.digest).where(EventRow.space=='live',EventRow.host_id==host).order_by(EventRow.event_id)
        for event_id,value in session.execute(query.execution_options(yield_per=250)):
            h.update((event_id+'\0'+value+'\n').encode())
        return h.hexdigest()
    with Session() as session:
        baseline={'host_id':host,'events':session.scalar(select(func.count()).select_from(EventRow).where(EventRow.space=='live',EventRow.host_id==host)),
            'payload_bytes':int(session.scalar(select(func.coalesce(func.sum(func.octet_length(cast(EventRow.payload,Text))),0)).where(EventRow.space=='live',EventRow.host_id==host))),
            'analysis_jobs_by_status':dict(session.execute(select(AnalysisJob.status,func.count()).group_by(AnalysisJob.status)).all())}
        baseline['immutable_event_id_digest_sha256']=fact_digest(session)
        tasks=[{'id':row.id,'partition':row.partition,'prior_status':row.status,'prior_error_code':row.error_code,'prior_attempts':row.attempts} for row in session.scalars(select(DetectionTask).where(DetectionTask.status=='blocked',DetectionTask.error_code=='partition_rebuild_capacity_exceeded',DetectionTask.partition['host'].as_string()==host,DetectionTask.partition['space'].as_string()=='live'))]
    if len(tasks)>1000:raise RuntimeError('manager_recovery_batch_too_large')
    (out/'before.json').write_text(json.dumps({**baseline,'tasks_to_retry':tasks},indent=2),encoding='utf-8')
    # Private custom-format backup contains credentials and is never evidence.
    backup=ROOT/'.local/backups'/('before-'+out.name+'.dump')
    if backup.exists():raise FileExistsError('manager_backup_exists')
    url=make_url(env['DATABASE_URL']);pg_env=env.copy();pg_env['PGPASSWORD']=url.password or ''
    pg=ROOT/'.tools/pgsql/bin'
    command=[str(pg/'pg_dump.exe' if os.name=='nt' else pg/'pg_dump'),'-h',url.host,'-p',str(url.port),'-U',url.username,'-d',url.database,'-Fc','-f',str(backup)]
    done=subprocess.run(command,env=pg_env,capture_output=True,timeout=120)
    if done.returncode:raise RuntimeError('manager_private_backup_failed')
    check=subprocess.run([str(pg/'pg_restore.exe' if os.name=='nt' else pg/'pg_restore'),'--list',str(backup)],env=pg_env,capture_output=True,timeout=30)
    if check.returncode or backup.stat().st_size<1024:raise RuntimeError('manager_private_backup_invalid')
    (out/'backup.json').write_text(json.dumps({'command':'project pg_dump -Fc, then pg_restore --list; secret-bearing outputs omitted','exit_code':0,'backup_file':backup.relative_to(ROOT).as_posix(),'bytes':backup.stat().st_size,'sha256':hashlib.sha256(backup.read_bytes()).hexdigest()},indent=2),encoding='utf-8')
    result={'stopped':[],'started':[],'retries':[]};last_journal=original
    def persist():
        nonlocal last_journal
        if journal.read_bytes()!=last_journal:raise RuntimeError('manager_runtime_journal_changed')
        data=json.dumps(rows,indent=2).encode();temporary=journal.with_suffix('.refresh.tmp');temporary.write_bytes(data);os.replace(temporary,journal);last_journal=data
    def start(name):
        nonlocal rows
        arguments={'api':['-m','uvicorn','backend.app.api.main:app','--host','127.0.0.1','--port','8000'],'analyzer':['-u','-m','backend.app.workers.analyzer'],'detector':['-u','-m','backend.app.workers.detector']}[name]
        with (ROOT/'.local/dev'/(name+'.log')).open('a',encoding='utf-8') as log:
            child=subprocess.Popen([sys.executable,*arguments],cwd=ROOT,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=log,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0,start_new_session=os.name!='nt')
        row={'name':name,'pid':child.pid,'identity':process_identity(child.pid),'new_session':os.name!='nt'}
        if row['identity'] is None:child.terminate();raise RuntimeError('manager_new_process_identity_unavailable')
        previous=rows
        rows=[row if old['name']==name else old for old in rows]
        try:persist()
        except BaseException:
            rows=previous;child.terminate();child.wait(timeout=10);raise
        result['started'].append(row)
        return child
    api=None;detector_started=False
    try:
        for name in ['detector','analyzer','api']:
            row=next(row for row in rows if row['name']==name)
            outcome=stop_record(row);result['stopped'].append({'name':name,'status':outcome})
            if outcome!='stop_requested':raise RuntimeError('manager_process_stop_unverified')
        deadline=time.monotonic()+15
        while any(process_identity(row['pid'])==row['identity'] for row in rows if row['name']!='web'):
            if time.monotonic()>deadline:raise TimeoutError('manager_process_stop_timeout')
            time.sleep(.1)
        new_api=start('api');new_analyzer=start('analyzer')
        import httpx
        for _ in range(100):
            if new_api.poll() is not None or new_analyzer.poll() is not None:raise RuntimeError('manager_new_process_exited')
            try:
                if httpx.get('http://127.0.0.1:8000/readyz',trust_env=False,timeout=1).status_code==200:break
            except httpx.HTTPError:pass
            time.sleep(.2)
        else:raise TimeoutError('manager_api_not_ready')
        api=httpx.Client(base_url='http://127.0.0.1:8000',trust_env=False,timeout=30)
        account=json.loads((ROOT/'.local/dev-admin.json').read_text(encoding='utf-8'))
        response=api.post('/api/v1/auth/session',json=account);account.clear();response.raise_for_status()
        for task in tasks:
            response=api.post('/api/v1/detection-tasks/'+task['id']+'/retry',json={'reason':'User-authorized full-flow recovery after complete-history, byte-bounded detector fix; preserve facts and original blocked evidence.'})
            response.raise_for_status();result['retries'].append({'id':task['id'],'http_status':response.status_code})
        start('detector');detector_started=True
        deadline=time.monotonic()+180;pending_ids=[task['id'] for task in tasks]
        while pending_ids:
            with Session() as session:
                states=dict(session.execute(select(DetectionTask.id,DetectionTask.status).where(DetectionTask.id.in_(pending_ids))).all())
            pending_ids=[task for task in pending_ids if states.get(task)!='succeeded']
            if not pending_ids:break
            if any(states.get(task)=='blocked' for task in pending_ids):raise RuntimeError('manager_recovery_blocked_again')
            if time.monotonic()>deadline:raise TimeoutError('manager_recovery_wait_timeout')
            time.sleep(.25)
        with Session() as session:
            after_digest=fact_digest(session)
            final_tasks=dict(session.execute(select(DetectionTask.status,func.count()).group_by(DetectionTask.status)).all())
        if after_digest!=baseline['immutable_event_id_digest_sha256']:raise RuntimeError('manager_fact_preservation_check_failed')
        result.update(retried_tasks_succeeded=len(tasks),original_fact_digest_unchanged=True,detection_tasks_after=final_tasks)
        result.update(status='pass',database='preserved',web='preserved',model_environment_variables=['MODEL_PROTOCOL','MODEL_BASE_URL','MODEL_ID','MODEL_API_KEY'])
        print(json.dumps({'status':'pass','requeued':len(tasks),'prior_event_count':baseline['events'],'prior_payload_bytes':baseline['payload_bytes'],'database_and_web_preserved':True}),flush=True)
        return 0
    finally:
        if api:
            try:api.delete('/api/v1/auth/session')
            except Exception:pass
            api.close()
        # If retry HTTP fails, restore the independent detector process rather
        # than leaving the manager silently without its worker.
        for name in ['api','analyzer','detector']:
            row=next(row for row in rows if row['name']==name)
            if process_identity(row['pid']) is None:
                try:start(name)
                except Exception as error:result[name+'_recovery_error_type']=type(error).__name__
        (out/'manager-refresh.json').write_text(json.dumps(result,indent=2),encoding='utf-8')


if __name__=='__main__':
    try:raise SystemExit(main())
    except Exception as error:
        print(json.dumps({'status':'fail','code':'manager_refresh_failed','error_type':type(error).__name__}),flush=True)
        raise SystemExit(1)
