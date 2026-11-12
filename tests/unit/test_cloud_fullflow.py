import io
import json
import pytest
from scripts.cloud_fullflow import publish_remote_release,publish_local_release,remote_root,remote_recovery_required


RUN='20261108T000000Z-live-fullflow-abcdef'


class Remote:
    """SFTP OPEN makes an empty file visible before its WRITE, as on a VM."""
    def __init__(self):self.files={};self.renamed=False;self.fail_write=False
    def open(self,path,mode):
        if mode=='rb':
            if path not in self.files:raise FileNotFoundError(path)
            return io.BytesIO(self.files[path])
        if path in self.files:raise FileExistsError(path)
        self.files[path]=b''
        owner=self
        class File(io.BytesIO):
            def write(self,data):
                assert '/lab/fullflow-release.json' not in owner.files or owner.files['/lab/fullflow-release.json']
                if owner.fail_write:raise OSError('interrupted')
                owner.files[path]=data
                return super().write(data)
        return File()
    def chmod(self,path,mode):assert mode==0o600
    def rename(self,old,new):
        if new in self.files:raise FileExistsError(new)
        # At the exact visibility transition the complete JSON must parse.
        assert json.loads(self.files[old])=={'run_name':RUN,'release':True}
        self.files[new]=self.files.pop(old);self.renamed=True
    def remove(self,path):
        if path not in self.files:raise FileNotFoundError(path)
        del self.files[path]


def test_remote_never_publishes_partial_json():
    remote=Remote();publish_remote_release(remote,'/lab/fullflow-release.json',RUN)
    assert remote.renamed
    assert json.loads(remote.files['/lab/fullflow-release.json'])=={'run_name':RUN,'release':True}
    assert len(remote.files)==1


def test_interrupted_upload_never_publishes_or_overwrites_target():
    remote=Remote();remote.fail_write=True
    with pytest.raises(OSError):publish_remote_release(remote,'/lab/fullflow-release.json',RUN)
    assert remote.files=={}


def test_remote_conflict_preserves_operator_file():
    remote=Remote();remote.files['/lab/fullflow-release.json']=b'preserve'
    with pytest.raises(RuntimeError):publish_remote_release(remote,'/lab/fullflow-release.json',RUN)
    assert remote.files=={'/lab/fullflow-release.json':b'preserve'}


def test_remote_repeated_same_release_is_idempotent():
    remote=Remote();publish_remote_release(remote,'/lab/fullflow-release.json',RUN)
    publish_remote_release(remote,'/lab/fullflow-release.json',RUN)
    assert len(remote.files)==1


def test_local_requires_stopped_own_handoff_then_publishes_atomic_json(tmp_path,monkeypatch):
    private=tmp_path/'.local'/('fullflow-'+RUN);private.mkdir(parents=True)
    handoff=tmp_path/'artifacts'/RUN/'live-handoff.json';handoff.parent.mkdir(parents=True)
    handoff.write_text(json.dumps({'collection_stopped':True,'source_origin':'live'}))
    import scripts.cloud_fullflow as module
    link=module.os.link
    def observed(old,new):
        assert json.loads(old.read_text())=={'release':True}
        link(old,new)
    monkeypatch.setattr(module.os,'link',observed)
    publish_local_release(tmp_path,RUN)
    publish_local_release(tmp_path,RUN)
    assert json.loads((private/'release.json').read_text())=={'release':True}
    assert list(private.glob('*.tmp'))==[]


@pytest.mark.parametrize('concurrent',[False,True])
def test_local_conflict_preserved_even_when_created_at_publication(tmp_path,monkeypatch,concurrent):
    private=tmp_path/'.local'/('fullflow-'+RUN);private.mkdir(parents=True)
    handoff=tmp_path/'artifacts'/RUN/'live-handoff.json';handoff.parent.mkdir(parents=True)
    handoff.write_text(json.dumps({'collection_stopped':True,'source_origin':'live'}))
    target=private/'release.json'
    original=b'{"operator":"preserve this concurrent decision"}'
    import scripts.cloud_fullflow as module
    link=module.os.link
    if concurrent:
        def race(old,new):
            assert not new.exists()
            new.write_bytes(original)
            link(old,new)  # Exercise the real OS non-overwrite collision.
        monkeypatch.setattr(module.os,'link',race)
    else:target.write_bytes(original)
    with pytest.raises(ValueError,match='local_release_conflict'):
        publish_local_release(tmp_path,RUN)
    assert target.read_bytes()==original
    assert list(private.glob('*.tmp'))==[]


def test_local_concurrent_matching_publication_is_idempotent(tmp_path,monkeypatch):
    private=tmp_path/'.local'/('fullflow-'+RUN);private.mkdir(parents=True)
    handoff=tmp_path/'artifacts'/RUN/'live-handoff.json';handoff.parent.mkdir(parents=True)
    handoff.write_text(json.dumps({'collection_stopped':True,'source_origin':'live'}))
    import scripts.cloud_fullflow as module
    link=module.os.link
    def race(old,new):
        new.write_bytes(old.read_bytes())
        link(old,new)
    monkeypatch.setattr(module.os,'link',race)
    publish_local_release(tmp_path,RUN)
    assert json.loads((private/'release.json').read_text())=={'release':True}
    assert list(private.glob('*.tmp'))==[]


def test_identified_run_missing_checkpoint_retains_recovery_access(tmp_path):
    checkpoint=tmp_path/'rule-versions.json'
    # This is the cleanup gate before session revocation or stopping the owned
    # TLS/SSH processes. A missing file for a known run requires retention.
    assert remote_recovery_required(RUN,checkpoint.read_bytes)
    checkpoint.write_text(json.dumps({'status':'restored'}))
    assert not remote_recovery_required(RUN,checkpoint.read_bytes)


@pytest.mark.parametrize('content',['not JSON','null','[]','{}','{"status":"active"}','{"status":"blocked"}'])
def test_unconfirmed_checkpoint_never_authorizes_teardown(tmp_path,content):
    checkpoint=tmp_path/'rule-versions.json';checkpoint.write_text(content)
    assert remote_recovery_required(RUN,checkpoint.read_bytes)


def test_no_identified_remote_run_does_not_read_a_checkpoint():
    def unused():raise AssertionError('No remote run was started')
    assert not remote_recovery_required(None,unused)


@pytest.mark.parametrize('run',['../escape','invalid','20261108T000000Z-live-fullflow-abcdef/child'])
def test_release_cannot_escape_local_run(tmp_path,run):
    with pytest.raises(ValueError):publish_local_release(tmp_path,run)


def test_release_without_stopped_handoff_cannot_signal(tmp_path):
    with pytest.raises(ValueError):publish_local_release(tmp_path,RUN)


@pytest.mark.parametrize('path',['/tmp/agent-x','/root/.local/share/hostsec/agent-x/../other','/root/.local/share/hostsec/other'])
def test_remote_root_is_one_explicit_project_directory(path):
    with pytest.raises(ValueError):remote_root(path)
