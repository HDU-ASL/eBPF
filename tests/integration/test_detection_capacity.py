"""Full-history rebuilds remain exact beyond the old raw-count boundary."""
import copy
import json
import os
import time
import tracemalloc
import uuid
from types import SimpleNamespace
from pathlib import Path

import pytest
from sqlalchemy import event as sql_event, func, select

from backend.app.db import Session, engine
from backend.app.domain import projector
from backend.app.domain.contracts import canonical
from backend.app.domain.models import Alert, DetectionTask, Entity, EventRow, Fact, ProcessorState, Snapshot
from backend.app.ingest import ingest
from backend.app.workers import detector
from tests.factory import Stream, batch, fileobj


def queue(events, space):
    keys=[]
    with Session.begin() as db:
        for offset in range(0,len(events),200):
            request=batch(events[offset:offset+200],space=space)
            ingest(db,request,space,replay=True)
            keys.append(space+':'+request['batch_id'])
    return keys


def test_11725_full_history_keeps_ancestor_object_correction_and_snapshot():
    from backend.app.analysis.snapshots import freeze
    space='replay-'+uuid.uuid4().hex
    stream=Stream()
    stream.exec(proc='task-root',exe='/usr/bin/python3',task=True,when=1)
    stream.fork('task-root','download-child',when=2)
    stream.exec(proc='download-child',exe='/usr/bin/python3',when=3)
    stream.net(proc='download-child',when=4)
    stream.io('write',proc='download-child',file='download-object',path='/tmp/lab/downloaded',inode='8001',when=5)
    stream.exec(proc='download-child',exe='/tmp/lab/downloaded',file=fileobj('download-object','/tmp/lab/downloaded','8001'),when=7,seq=2)
    for _ in range(11725-len(stream.events)):
        stream.io('open',proc='baseline',file='noise-object',path='/opt/lab/public/normal.conf',when=10)
    queue(stream.events,space)
    writes=[]
    def record_write(connection,cursor,statement,parameters,context,executemany):
        if statement.startswith('INSERT INTO observed_facts') or statement.startswith('INSERT INTO entity_edges'):
            writes.append({'executemany':executemany,'parameters_per_row':len(context.compiled.params),'statement_bytes':len(statement.encode())})
    sql_event.listen(engine,'before_cursor_execute',record_write)
    tracemalloc.start(1)
    started=time.monotonic()
    try:assert detector.process_one()
    finally:
        current_allocated,peak_allocated=tracemalloc.get_traced_memory()
        tracemalloc.stop()
        sql_event.remove(engine,'before_cursor_execute',record_write)
    elapsed=time.monotonic()-started
    assert writes and all(row['executemany'] for row in writes)
    assert max(row['parameters_per_row'] for row in writes)<=6
    assert max(row['statement_bytes'] for row in writes)<4096
    with Session.begin() as db:
        assert db.scalar(select(func.count()).select_from(EventRow).where(EventRow.space==space))==11725
        assert db.scalar(select(func.count()).select_from(DetectionTask).where(DetectionTask.partition['space'].as_string()==space,DetectionTask.status!='succeeded'))==0
        alert=db.scalar(select(Alert).where(Alert.space==space,Alert.category=='download_execute'))
        assert alert
        assert stream.events[1]['event_id'] in alert.payload['seed_event_ids']
        assert alert.payload['object_ids']==['download-object']
        alert_id,version=alert.id,alert.evidence_version
        snapshot=freeze(db,alert)
        frozen_id,frozen_digest,frozen_content=snapshot.id,snapshot.digest,copy.deepcopy(snapshot.content)
        payload_bytes=sum(len(canonical(row)) for row in db.scalars(select(EventRow.payload).where(EventRow.space==space)))
    # A late write to that same stable object by an independent process must
    # invalidate the old candidate even though all its ancestors are >10k rows
    # behind the tail. A last-N-events workaround fails this assertion.
    stream.io('write',proc='independent',file='download-object',path='/tmp/lab/downloaded',inode='8001',when=6)
    queue([stream.events[-1]],space)
    assert detector.process_one()
    with Session() as db:
        alert=db.get(Alert,alert_id)
        assert alert.payload['match_status']=='invalidated'
        assert alert.evidence_version==version+1
        frozen=db.get(Snapshot,frozen_id)
        assert (frozen.digest,frozen.content)==(frozen_digest,frozen_content)
        assert db.scalar(select(func.count()).select_from(EventRow).where(EventRow.space==space))==11726
    evidence={'verification_mode':'fixture','events_before':11725,'events_after':11726,'payload_canonical_bytes':payload_bytes,'first_rebuild_seconds_instrumented':elapsed,'python_traced_current_bytes':current_allocated,'python_traced_peak_bytes':peak_allocated,'memory_measurement':'Standard-library tracemalloc(1), Python allocations only; includes instrumentation overhead, not native driver buffers or RSS. Synthetic fixture, not live throughput or soak.','writes':{'driver_executemany_calls':len(writes),'max_bound_parameters_per_compiled_row':max(row['parameters_per_row'] for row in writes),'max_statement_bytes':max(row['statement_bytes'] for row in writes)},'ancestor_object_and_late_correction':'pass','frozen_snapshot_immutable':'pass'}
    if os.getenv('EVIDENCE_DIR'):
        (Path(os.environ['EVIDENCE_DIR'])/'detector-capacity-fixture.json').write_text(json.dumps(evidence,indent=2)+'\n',encoding='utf-8')


@pytest.mark.parametrize('resource',['payload','entities','facts','edges'])
def test_resource_overflow_rolls_back_all_derived_state_and_preserves_raw(monkeypatch,resource):
    stream=Stream();stream.exec();stream.io()
    space='replay-'+uuid.uuid4().hex
    queue(stream.events,space)
    if resource=='payload':monkeypatch.setattr(detector,'MAX_REBUILD_PAYLOAD_BYTES',1)
    else:monkeypatch.setattr(projector,{'entities':'MAX_PROJECTED_ENTITIES','facts':'MAX_PROJECTED_FACTS','edges':'MAX_PROJECTED_EDGES'}[resource],0)
    assert detector.process_one()
    with Session() as db:
        task=db.scalar(select(DetectionTask).where(DetectionTask.partition['space'].as_string()==space))
        assert (task.status,task.error_code)==('blocked','partition_rebuild_capacity_exceeded')
        assert len(task.event_ids)==2
        assert db.scalar(select(func.count()).select_from(EventRow).where(EventRow.space==space))==2
        assert not db.scalar(select(Entity.id).where(Entity.space==space))
        assert not db.scalar(select(Fact.id).where(Fact.space==space))
        assert not db.scalar(select(Alert.id).where(Alert.space==space))
        assert not db.get(ProcessorState,':'.join([space,stream.host,stream.boot]))


def test_coalescing_preserves_unseen_blocked_and_future_retry_batches(monkeypatch):
    stream=Stream();stream.exec()
    space='replay-'+uuid.uuid4().hex
    queue(stream.events,space)
    stream.io()
    queue([stream.events[-1]],space)
    with Session.begin() as db:
        tasks=list(db.scalars(select(DetectionTask).where(DetectionTask.partition['space'].as_string()==space).order_by(DetectionTask.id)))
        blocked_id=tasks[-1].id;tasks[-1].status='blocked';tasks[-1].error_code='detector_processing_failed'
    now=time.time_ns()
    clock={'now':now}
    monkeypatch.setattr(detector,'time',SimpleNamespace(time_ns=lambda:clock['now']))
    stream.io(when=3)
    future_key=queue([stream.events[-1]],space)[0]
    stream.io(when=4)
    due_key=queue([stream.events[-1]],space)[0]
    with Session.begin() as db:
        future=db.scalar(select(DetectionTask).where(DetectionTask.batch_key==future_key))
        future_id=future.id;future.status='retry_wait';future.retry_after=now+3600*10**9;future.attempts=2;future.error_code='detector_processing_failed'
        due=db.scalar(select(DetectionTask).where(DetectionTask.batch_key==due_key))
        due_id=due.id;due.status='retry_wait';due.retry_after=now-1;due.attempts=1
    original=detector.partition_rows
    later_id=[]
    def new_arrival(*args):
        rows=original(*args)
        other=Stream();other.exec(proc='later',when=20)
        other.events[0]['sequence']='999999';other.events[0]['event_id']=':'.join([other.host,other.boot,other.events[0]['agent_epoch'],'999999'])
        keys=queue(other.events,space)
        with Session() as db:later_id.append(db.scalar(select(DetectionTask.id).where(DetectionTask.batch_key==keys[0])))
        # Passing a deadline during processing does not retroactively make it
        # eligible in the captured ready-work snapshot.
        clock['now']=now+7200*10**9
        return rows
    monkeypatch.setattr(detector,'partition_rows',new_arrival)
    assert detector.process_one()
    with Session() as db:
        assert db.get(DetectionTask,blocked_id).status=='blocked'
        assert db.get(DetectionTask,later_id[0]).status=='queued'
        future=db.get(DetectionTask,future_id)
        assert (future.status,int(future.retry_after),future.attempts,future.error_code)==('retry_wait',now+3600*10**9,2,'detector_processing_failed')
        due=db.get(DetectionTask,due_id)
        assert (due.status,due.attempts,int(due.retry_after))==('succeeded',2,0)
