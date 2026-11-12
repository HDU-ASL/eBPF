"""Bounded, explicitly configured cloud lab using existing project-only assets.

No services are installed and no public listener is created. Model credentials
stay on the management machine. Run with scripts/run.py live-fullflow.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import socket
import ssl
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))


def digest(data):return hashlib.sha256(data).hexdigest()


def publish_remote_release(sftp,path,run_name):
    """Never expose an empty/partial release to the concurrently polling lab."""
    data=json.dumps({'run_name':run_name,'release':True}).encode()
    temporary=path+'.'+uuid.uuid4().hex+'.tmp'
    try:
        with sftp.open(temporary,'wx') as file:file.write(data)
        sftp.chmod(temporary,0o600)
        with sftp.open(temporary,'rb') as file:
            if file.read(1024)!=data:raise RuntimeError('cloud_lab_release_upload_mismatch')
        try:sftp.rename(temporary,path)  # Standard SFTP rename refuses overwrite.
        except OSError:
            try:
                with sftp.open(path,'rb') as file:existing=file.read(1024)
            except OSError:raise
            if existing!=data:raise RuntimeError('cloud_lab_release_conflict')
    finally:
        try:sftp.remove(temporary)
        except OSError:pass


def publish_local_release(root,run_id):
    import re
    if not isinstance(run_id,str) or not re.fullmatch(r'\d{8}T\d{6}Z-live-fullflow-[a-f0-9]{6}',run_id):
        raise ValueError('cloud_lab_run_id_invalid')
    folder=Path(root)/'.local'/('fullflow-'+run_id)
    for path in [folder,*folder.parents]:
        if path.is_symlink() or (hasattr(path,'is_junction') and path.is_junction()):raise ValueError('cloud_lab_linked_release_path')
    handoff_path=Path(root)/'artifacts'/run_id/'live-handoff.json'
    if not folder.is_dir() or not handoff_path.is_file():raise ValueError('cloud_lab_stopped_handoff_required')
    handoff=json.loads(handoff_path.read_text(encoding='utf-8'))
    if handoff.get('collection_stopped') is not True or handoff.get('source_origin')!='live':raise ValueError('cloud_lab_stopped_handoff_required')
    target=folder/'release.json';temporary=folder/('release-'+uuid.uuid4().hex+'.tmp')
    try:
        with temporary.open('x',encoding='utf-8') as file:
            json.dump({'release':True},file);file.flush();os.fsync(file.fileno())
        # A hard link publishes the complete file atomically and refuses an
        # existing destination on both Windows and POSIX. An exists()+replace
        # sequence could overwrite an operator file created between the two.
        try:os.link(temporary,target)
        except FileExistsError:
            try:
                matching=not target.is_symlink() and target.is_file() and target.stat().st_size<=1024 and json.loads(target.read_text(encoding='utf-8'))=={'release':True}
            except (OSError,ValueError):matching=False
            if not matching:raise ValueError('cloud_lab_local_release_conflict') from None
    finally:temporary.unlink(missing_ok=True)


def remote_recovery_required(remote_run,read_checkpoint):
    """An identified run must prove restoration before recovery access closes."""
    if remote_run is None:return False
    try:checkpoint=json.loads(read_checkpoint())
    except (OSError,ValueError,TypeError):return True
    return not isinstance(checkpoint,dict) or checkpoint.get('status')!='restored'


def remote_root(value):
    path=PurePosixPath(value)
    if not path.is_absolute() or path.parent!=PurePosixPath('/root/.local/share/hostsec') or not path.name.startswith('agent-') or '..' in path.parts:
        raise ValueError('cloud_lab_project_directory_required')
    return str(path)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path)
    parser.add_argument('--phase',choices=['preflight','simulate','release'],default='preflight')
    parser.add_argument('--run-id')
    parser.add_argument('--recover-config',help='Exact preserved config of an earlier stopped run, drained before new collection')
    args=parser.parse_args()
    if args.phase=='release':
        publish_local_release(ROOT,args.run_id)
        print(json.dumps({'status':'pass','run_id':args.run_id,'action':'atomic_local_release'}))
        return 0
    if args.config is None:parser.error('--config is required for preflight/simulate')
    from scripts.cloud_link import private_path,read_config,load_credentials
    from scripts.dev import local_database_url,process_identity,stop_record
    from scripts.isolation import PG_ROUTING_ENV
    from scripts.run import source_digest,redact
    # Always use the same explicitly validated local project database as the UI.
    for key in PG_ROUTING_ENV:os.environ.pop(key,None)
    os.environ['DATABASE_URL']=local_database_url(ROOT)
    config=json.loads(private_path(args.config).read_text(encoding='utf-8'))
    if set(config)!={'link_config','remote_root','expected_assets','expected_live_script_sha256'}:
        raise ValueError('cloud_lab_configuration_invalid')
    remote=remote_root(config['remote_root'])
    if args.recover_config:
        recovery=PurePosixPath(args.recover_config)
        import re
        if recovery.parent!=PurePosixPath(remote+'/.local/live-config') or not re.fullmatch(r'[a-f0-9]{32}\.json',recovery.name):
            raise ValueError('cloud_lab_preserved_config_required')
    link_config=read_config(private_path(config['link_config']))
    if link_config.local_tls_host!='127.0.0.1' or link_config.local_tls_port!=18443 or link_config.remote_bind_port!=18443:
        raise ValueError('cloud_lab_fixed_loopback_ports_required')
    out=Path(os.environ['EVIDENCE_DIR']).resolve()
    private=ROOT/'.local'/('fullflow-'+out.name)
    private.mkdir(mode=0o700)
    secrets=[];children=[];transport=None;sftp=None;api=None;channel=None;remote_run=None
    local_release=private/'release.json'
    status={'phase':'starting','host_id':link_config.host_id,'private_state':private.relative_to(ROOT).as_posix()}
    def save(name,value):
        text=json.dumps(value,ensure_ascii=False,indent=2)
        text=redact(text)
        for secret in secrets:
            if secret:text=text.replace(secret,'[REDACTED]')
        (out/name).write_text(text+'\n',encoding='utf-8')
    def phase(value,**extra):
        status.update(phase=value,updated_at=datetime.now(timezone.utc).isoformat(),**extra)
        save('fullflow-status.json',status)
        print(json.dumps({'phase':value,**extra},ensure_ascii=False),flush=True)
    def exec_remote(command,label,timeout=45):
        ch=transport.open_session(timeout=10);ch.exec_command(command)
        start=time.monotonic();stdout=bytearray();stderr=bytearray()
        try:
            while True:
                if ch.recv_ready():stdout.extend(ch.recv(65536))
                if ch.recv_stderr_ready():stderr.extend(ch.recv_stderr(65536))
                if len(stdout)+len(stderr)>16*1024*1024:raise RuntimeError('cloud_lab_output_limit')
                if ch.exit_status_ready() and ch.eof_received and not ch.recv_ready() and not ch.recv_stderr_ready():break
                if time.monotonic()-start>timeout:raise TimeoutError('cloud_lab_remote_timeout')
                time.sleep(.05)
            code=ch.recv_exit_status()
        finally:ch.close()
        result={'command':command,'exit_code':code,'stdout':stdout.decode(errors='replace'),'stderr':stderr.decode(errors='replace'),'duration_seconds':round(time.monotonic()-start,3),'controller_source_sha256':source_digest(),'environment_id':'cloud-'+link_config.host_id}
        save(label+'.json',result)
        if code:raise RuntimeError('cloud_lab_remote_step_failed:'+label)
        return result['stdout']
    def put(path,data):
        with sftp.open(path,'wx') as f:f.write(data)
        sftp.chmod(path,0o600)
    def read(path,limit=32*1024*1024):
        info=sftp.lstat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_size>limit:raise ValueError('cloud_lab_remote_file_invalid')
        with sftp.open(path,'rb') as f:
            # Pipeline a bounded number of READ requests over the high-latency
            # SSH connection instead of one RTT for every 32 KiB packet.
            if info.st_size>65536:f.prefetch(file_size=info.st_size,max_concurrent_requests=8)
            data=f.read(info.st_size)
        if len(data)!=info.st_size:raise ValueError('cloud_lab_remote_file_changed')
        return data
    def fetch_run():
        if remote_run is None:return
        dest=out/'remote-evidence'/remote_run;dest.mkdir(parents=True,exist_ok=True)
        index=out/'remote-evidence-index.json'
        previous_files={row['name']:row for row in json.loads(index.read_text())} if index.exists() else {}
        records=[]
        for item in sftp.listdir_attr(remote+'/artifacts/'+remote_run):
            if not stat.S_ISREG(item.st_mode) or not item.filename.endswith(('.json','.jsonl','.log','.txt')):continue
            old=previous_files.get(item.filename);local=dest/item.filename
            if old and old.get('remote_bytes')==item.st_size and old.get('remote_mtime')==item.st_mtime and local.is_file() and digest(local.read_bytes())==old['sha256']:
                records.append(old);continue
            data=read(remote+'/artifacts/'+remote_run+'/'+item.filename)
            value=data.decode('utf-8',errors='replace')
            for secret in secrets:
                if secret:value=value.replace(secret,'[REDACTED]')
            data=redact(value).encode('utf-8');(dest/item.filename).write_bytes(data)
            records.append({'name':item.filename,'sha256':digest(data),'bytes':len(data),'remote_bytes':item.st_size,'remote_mtime':item.st_mtime})
        save('remote-evidence-index.json',records)
    def spawn(name,command,environment):
        with (private/(name+'.log')).open('a',encoding='utf-8') as log:
            child=subprocess.Popen(command,cwd=ROOT,env=environment,stdin=subprocess.DEVNULL,stdout=log,stderr=log,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0,start_new_session=os.name!='nt')
        row={'name':name,'pid':child.pid,'identity':process_identity(child.pid),'new_session':os.name!='nt','command':command}
        children.append(row)
        (private/'processes.json').write_text(json.dumps(children,indent=2),encoding='utf-8')
        if row['identity'] is None:
            child.terminate();child.wait(timeout=10)
            raise RuntimeError('cloud_lab_process_identity_unavailable')
        return child
    try:
        import httpx,paramiko
        from backend.app.ssh_connections import open_transport,fingerprint,close_transport
        credentials=load_credentials(link_config);secrets.append(credentials.password)
        transport=open_transport(credentials.address,credentials.port)
        if fingerprint(transport.get_remote_server_key())!=credentials.fingerprint:raise RuntimeError('ssh_host_key_changed')
        transport.auth_password(credentials.username,credentials.password,fallback=False)
        credentials.password=''
        if not transport.is_authenticated():raise RuntimeError('ssh_authentication_failed')
        if getattr(transport,'auth_handler',None):transport.auth_handler.password=None
        transport.set_keepalive(20);sftp=paramiko.SFTPClient.from_transport(transport);sftp.get_channel().settimeout(30)
        current=''
        for part in PurePosixPath(remote).parts[1:]:
            current+='/'+part
            if not stat.S_ISDIR(sftp.lstat(current).st_mode):raise ValueError('cloud_lab_remote_directory_invalid')
        probe="import hashlib,json,os,pathlib,platform; r=pathlib.Path("+repr(remote)+"); print(json.dumps({'uname':platform.uname()._asdict(),'btf_readable':os.access('/sys/kernel/btf/vmlinux',os.R_OK),'tracefs_events':pathlib.Path('/sys/kernel/tracing/events').is_dir(),'assets':{n:hashlib.sha256((r/n).read_bytes()).hexdigest() for n in ['host-agent','sensor_bpfel.o','live-helper-linux-amd64']},'live_script_sha256':hashlib.sha256((r/'scripts/live.py').read_bytes()).hexdigest(),'agent_config_exists':(r/'.local/agent-config.json').is_file(),'agent_token_exists':(r/'.local/agent-token').is_file()}))"
        inventory=json.loads(exec_remote('python3 -c '+shlex.quote(probe),'cloud-preflight'))
        if inventory['assets']!=config['expected_assets'] or not all(inventory[k] for k in ['btf_readable','tracefs_events','agent_config_exists','agent_token_exists']):raise RuntimeError('cloud_lab_preflight_mismatch')
        with httpx.Client(trust_env=False,timeout=10) as client:
            assert client.get('http://127.0.0.1:8000/readyz').status_code==200
            assert client.get('http://127.0.0.1:5173').status_code==200
        from sqlalchemy import select,func
        from backend.app.db import Session
        from backend.app.domain.models import EventRow,DetectionTask
        with Session() as session:
            snapshot={'events':session.scalar(select(func.count()).select_from(EventRow).where(EventRow.space=='live',EventRow.host_id==link_config.host_id)),
                      'detection_tasks':dict(session.execute(select(DetectionTask.status,func.count()).group_by(DetectionTask.status)).all())}
        save('local-before.json',snapshot)
        phase('preflight_pass',native_assets_verified=True)
        if args.phase=='preflight':return 0
        for port in [18443]:
            with socket.socket() as sock:
                if sock.connect_ex(('127.0.0.1',port))==0:raise RuntimeError('cloud_lab_local_port_occupied')
        # Avoid two collectors, including an existing run using another spool.
        check="import os,pathlib,json; r="+repr(remote)+"; found=[]\nfor p in pathlib.Path('/proc').iterdir():\n if p.name.isdecimal():\n  try:\n   exe=os.readlink(p/'exe'); cmd=(p/'cmdline').read_bytes().split(b'\\0');\n   if exe==r+'/host-agent' and b'run' in cmd:found.append(int(p.name))\n  except (FileNotFoundError,PermissionError,ProcessLookupError):pass\nprint(json.dumps(found))"
        if json.loads(exec_remote('python3 -c '+shlex.quote(check),'collector-precheck')):raise RuntimeError('cloud_lab_existing_collector_preserved')
        tls=ROOT/'.local/cloud-manager';cert=tls/'tls.crt';key=tls/'tls.key'
        if not cert.is_file() or not key.is_file():raise RuntimeError('cloud_lab_existing_tls_pair_required')
        env=os.environ.copy();env['PYTHONUTF8']='1'
        cloud_api=spawn('cloud-api',[sys.executable,'-m','uvicorn','backend.app.api.main:app','--host','127.0.0.1','--port','18443','--ssl-keyfile',str(key),'--ssl-certfile',str(cert)],env)
        ctx=ssl.create_default_context(cafile=str(cert))
        for _ in range(100):
            if cloud_api.poll() is not None:raise RuntimeError('cloud_lab_tls_api_exited')
            try:
                if httpx.get('https://localhost:18443/readyz',verify=ctx,trust_env=False,timeout=2).status_code==200:break
            except httpx.HTTPError:pass
            time.sleep(.2)
        else:raise RuntimeError('cloud_lab_tls_api_not_ready')
        link_doc={key:getattr(link_config,key) for key in ['host_id','owner_id','local_tls_host','local_tls_port','remote_bind_port']}
        link_doc['state_file']=str(private/'link-state.json');link_path=private/'link-config.json'
        link_path.write_text(json.dumps(link_doc),encoding='utf-8')
        link=spawn('cloud-link',[sys.executable,'-u','scripts/cloud_link.py','--config',str(link_path)],env)
        for _ in range(150):
            if link.poll() is not None:raise RuntimeError('cloud_lab_link_exited')
            state=private/'link-state.json'
            if state.exists() and json.loads(state.read_text()).get('status') in ['connected','healthy','forwarding','ready']:break
            time.sleep(.2)
        else:raise RuntimeError('cloud_lab_link_not_ready')
        if args.recover_config:
            prior=json.loads(read(args.recover_config,65536))
            if prior.get('host_id')!=link_config.host_id or prior.get('api_url')!='https://localhost:18443' or not str(prior.get('spool_dir','')).startswith(remote+'/.local/live-spool/'):
                raise ValueError('cloud_lab_preserved_config_scope_invalid')
            recovery_command='cd '+shlex.quote(remote)+' && SSL_CERT_FILE='+shlex.quote(remote+'/.local/manager-ca.crt')+' ./host-agent flush --config '+shlex.quote(args.recover_config)+' --timeout 300s'
            exec_remote(recovery_command,'preserved-spool-recovery',320)
        api=httpx.Client(base_url='http://127.0.0.1:8000',trust_env=False,timeout=30)
        account=json.loads((ROOT/'.local/dev-admin.json').read_text(encoding='utf-8'))
        login=api.post('/api/v1/auth/session',json=account);account.clear();login.raise_for_status()
        token=api.cookies.get('hostsec_session')
        if not token:raise RuntimeError('cloud_lab_session_required')
        secrets.append(token)
        (private/'validation-session.json').write_text(json.dumps({'LIVE_ADMIN_TOKEN':token,'LIVE_VIEW_TOKEN':token,'LIVE_API_URL':'http://127.0.0.1:8000'}),encoding='utf-8')
        (private/'validation-session.json').chmod(0o600)
        remote_private=remote+'/.local/fullflow-'+out.name
        sftp.mkdir(remote_private,0o700)
        secret_doc={'LIVE_VIEW_TOKEN':token,'LIVE_ADMIN_TOKEN':token,'AGENT_CONFIG':remote+'/.local/agent-config.json','SSL_CERT_FILE':remote+'/.local/manager-ca.crt','LIVE_FULLFLOW_HOLD_SECONDS':'600','LIVE_FLUSH_SECONDS':'300'}
        put(remote_private+'/validation.json',json.dumps(secret_doc).encode())
        # The original script is kept in this run's private directory before a
        # verified update; unrelated remote edits are never overwritten.
        old_live=read(remote+'/scripts/live.py');new_live=(ROOT/'scripts/live.py').read_bytes()
        allowed=config['expected_live_script_sha256']
        if isinstance(allowed,str):allowed=[allowed]
        if not isinstance(allowed,list) or len(allowed)>10 or digest(old_live) not in [*allowed,digest(new_live)]:raise RuntimeError('cloud_lab_remote_script_changed')
        put(remote_private+'/live-original.py',old_live)
        temporary_live=remote+'/scripts/.live-'+out.name+'.tmp'
        put(temporary_live,new_live)
        if digest(read(temporary_live))!=digest(new_live):raise RuntimeError('cloud_lab_script_upload_mismatch')
        sftp.posix_rename(temporary_live,remote+'/scripts/live.py')
        handoff_code=(ROOT/'scripts/live_handoff.py').read_bytes()
        try:
            old=read(remote+'/scripts/live_handoff.py')
        except FileNotFoundError:old=None
        if old is not None and old!=handoff_code:raise RuntimeError('cloud_lab_remote_handoff_changed')
        if old is None:put(remote+'/scripts/live_handoff.py',handoff_code)
        save('uploaded-scripts.json',{'files':{'scripts/live.py':digest(new_live),'scripts/live_handoff.py':digest(handoff_code)},'previous_live_sha256':digest(old_live),'backup':remote_private+'/live-original.py','native_assets_changed':False})
        launcher="import json,os,subprocess,sys\nfrom pathlib import Path\nr=Path("+repr(remote)+")\nos.chdir(r)\nenv=os.environ.copy();env.update(json.loads(Path("+repr(remote_private+'/validation.json')+").read_text()))\nraise SystemExit(subprocess.call([str(r/'.venv/bin/python'),'scripts/run.py','live-detection'],cwd=r,env=env))\n"
        put(remote_private+'/launcher.py',launcher.encode())
        previous={item.filename for item in sftp.listdir_attr(remote+'/artifacts')}
        command='cd '+shlex.quote(remote)+' && .venv/bin/python '+shlex.quote(remote_private+'/launcher.py')
        channel=transport.open_session(timeout=10);channel.exec_command(command)
        stdout=bytearray();stderr=bytearray();started=time.monotonic();released=False
        phase('simulating',release_file=str(local_release.relative_to(ROOT)),validation_environment_file=str((private/'validation-session.json').relative_to(ROOT)))
        while True:
            if channel.recv_ready():stdout.extend(channel.recv(65536))
            if channel.recv_stderr_ready():stderr.extend(channel.recv_stderr(65536))
            if len(stdout)+len(stderr)>16*1024*1024:raise RuntimeError('cloud_lab_output_limit')
            if remote_run is None:
                found=[item.filename for item in sftp.listdir_attr(remote+'/artifacts') if item.filename not in previous and '-live-detection-' in item.filename and stat.S_ISDIR(item.st_mode)]
                if len(found)>1:raise RuntimeError('cloud_lab_ambiguous_remote_run')
                if found:remote_run=found[0]
            if remote_run and status['phase']=='simulating':
                try:handoff=json.loads(read(remote+'/artifacts/'+remote_run+'/fullflow-handoff.json',1024*1024))
                except FileNotFoundError:handoff=None
                if handoff:
                    save('live-handoff.json',handoff);fetch_run()
                    phase('awaiting_local_analysis',remote_run=remote_run,handoff='live-handoff.json')
            if remote_run and not released and local_release.is_file():
                if local_release.stat().st_size>1024 or json.loads(local_release.read_text())!={'release':True}:raise ValueError('cloud_lab_local_release_invalid')
                publish_remote_release(sftp,remote+'/artifacts/'+remote_run+'/fullflow-release.json',remote_run);released=True
                phase('restoring_rules',remote_run=remote_run)
            if channel.exit_status_ready() and channel.eof_received and not channel.recv_ready() and not channel.recv_stderr_ready():break
            if time.monotonic()-started>1080:raise TimeoutError('cloud_lab_run_timeout')
            time.sleep(.5)
        code=channel.recv_exit_status();save('remote-command.json',{'command':command,'exit_code':code,'stdout':stdout.decode(errors='replace'),'stderr':stderr.decode(errors='replace'),'duration_seconds':time.monotonic()-started})
        fetch_run()
        if code:raise RuntimeError('cloud_lab_live_detection_failed')
        checkpoint=json.loads(read(remote+'/artifacts/'+remote_run+'/rule-versions.json'))
        if checkpoint.get('status')!='restored':raise RuntimeError('cloud_lab_rule_restoration_incomplete')
        phase('live_complete',rules_restored=True,model_verification='separate live-model evidence required')
        return 0
    except Exception as error:
        phase('failed',error_type=type(error).__name__,code=getattr(error,'code',str(error) if isinstance(error,(ValueError,RuntimeError)) else 'cloud_lab_operation_failed'))
        return 1
    finally:
        # Releasing this exact run lets the remote timeout/finalizer restore its
        # own temporary versions. Never deactivate a newer operator version.
        remote_safe=True
        if channel is not None and not channel.exit_status_ready() and sftp:
            try:
                deadline=time.monotonic()+300
                while not channel.exit_status_ready() and time.monotonic()<deadline:
                    if remote_run is None:
                        found=[item.filename for item in sftp.listdir_attr(remote+'/artifacts') if item.filename not in previous and '-live-detection-' in item.filename and stat.S_ISDIR(item.st_mode)]
                        if len(found)==1:remote_run=found[0]
                    if remote_run:
                        # Do not publish a premature release before the remote
                        # script has reached its stopped-collection handoff.
                        try:read(remote+'/artifacts/'+remote_run+'/fullflow-handoff.json',1024*1024)
                        except FileNotFoundError:pass
                        else:
                            release_path=remote+'/artifacts/'+remote_run+'/fullflow-release.json'
                            try:read(release_path,1024)
                            except FileNotFoundError:publish_remote_release(sftp,release_path,remote_run)
                    if channel.recv_ready():channel.recv(65536)
                    if channel.recv_stderr_ready():channel.recv_stderr(65536)
                    time.sleep(.25)
                if not channel.exit_status_ready():raise TimeoutError('cloud_lab_remote_cleanup_timeout')
            except Exception as error:
                remote_safe=False
                save('cleanup-remote-error.json',{'error_type':type(error).__name__,'recovery':'Keep owned TLS/SSH link and private validation session; run live-rule-recovery with the exact remote checkpoint before revocation.'})
        if channel is not None and sftp:
            try:
                fetch_run()
                if remote_recovery_required(remote_run,lambda:read(remote+'/artifacts/'+remote_run+'/rule-versions.json')):
                    raise RuntimeError('cloud_lab_rule_restoration_unconfirmed')
            except Exception as error:
                remote_safe=False
                save('cleanup-rule-error.json',{'error_type':type(error).__name__,'remote_run':remote_run})
        if not remote_safe:
            save('local-component-cleanup.json',{'status':'blocked','processes':'retained for exact-run rule recovery','private_state':private.relative_to(ROOT).as_posix()})
            phase('cleanup_blocked',remote_run=remote_run,recovery_required=True)
            if sftp:sftp.close()
            if transport:
                from backend.app.ssh_connections import close_transport
                close_transport(transport)
            if api:api.close()
            return 1
        cleanup_ok=True
        if api is not None:
            try:
                response=api.delete('/api/v1/auth/session',headers={'Authorization':'Bearer '+token})
                verification=api.get('/api/v1/auth/session',headers={'Authorization':'Bearer '+token})
                save('session-cleanup.json',{'logout_status':response.status_code,'revoked_session_status':verification.status_code})
                if response.status_code!=200 or verification.status_code!=401:cleanup_ok=False
            except Exception as error:
                cleanup_ok=False;save('session-cleanup.json',{'error_type':type(error).__name__})
            api.close()
        if sftp:
            try:
                if 'remote_private' in locals():sftp.remove(remote_private+'/validation.json')
            except OSError:pass
            sftp.close()
        outcomes=[]
        for row in reversed(children):
            outcome=stop_record(row);deadline=time.monotonic()+15
            while process_identity(row['pid'])==row.get('identity') and time.monotonic()<deadline:time.sleep(.1)
            stopped=process_identity(row['pid'])!=row.get('identity')
            outcomes.append({'name':row['name'],'stop_result':outcome,'original_process_gone':stopped})
            if not stopped:cleanup_ok=False
        if children:
            with socket.socket() as probe:
                local_closed=probe.connect_ex(('127.0.0.1',18443))!=0
            try:
                check=json.loads(exec_remote("python3 -c "+shlex.quote("import socket,json; s=socket.socket(); print(json.dumps({'closed':s.connect_ex(('127.0.0.1',18443))!=0}))"),'remote-port-after-cleanup'))
                remote_closed=check['closed']
            except Exception:remote_closed=False
            cleanup_ok=cleanup_ok and local_closed and remote_closed
            save('ports-after-cleanup.json',{'local_18443_closed':local_closed,'remote_18443_closed':remote_closed})
        if transport is not None:
            from backend.app.ssh_connections import close_transport
            close_transport(transport)
        save('local-component-cleanup.json',{'status':'pass' if cleanup_ok else 'blocked','processes':outcomes,'original_stack':'not stopped by cloud lab'})
        if cleanup_ok:(private/'validation-session.json').unlink(missing_ok=True)
        else:
            phase('cleanup_blocked',recovery_required=True)
            return 1


if __name__=='__main__':
    if hasattr(sys.stdout,'reconfigure'):sys.stdout.reconfigure(encoding='utf-8')
    raise SystemExit(main())
