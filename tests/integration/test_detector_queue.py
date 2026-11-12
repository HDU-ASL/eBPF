"""Faulty/oversized partitions must not prevent independent hosts progressing."""
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import select, func

from backend.app.db import Session
from backend.app.domain.models import DetectionTask, EventRow, Alert, AuditLog, ProcessorState
from backend.app.ingest import ingest
from backend.app.security import lock
from backend.app.workers import detector
from tests.factory import Stream, batch


def enqueue(stream, prefix="00000000"):
    space="replay-"+uuid.uuid4().hex
    with Session.begin() as s:
        ingest(s,batch(stream.events,space=space),space,replay=True)
        task=s.scalar(select(DetectionTask).where(DetectionTask.partition["space"].as_string()==space))
        task.id=prefix+"-"+uuid.uuid4().hex[:27]
        return task.id,space


def test_poison_task_backoff_blocks_after_limit_without_starving_other_host(monkeypatch):
    broken=Stream();broken.exec();broken.io()
    good=Stream();good.exec();good.io()
    bad_id,bad_space=enqueue(broken)
    good_id,good_space=enqueue(good,"00000001")
    original=detector.RuleEngine
    class FailOnePartition(original):
        def rebuild(self,*,events):
            if events and events[0]["data_space_id"]==bad_space:
                raise RuntimeError("untrusted payload and credential must never be persisted")
            return super().rebuild(events=events)
    monkeypatch.setattr(detector,"RuleEngine",FailOnePartition)
    assert detector.process_one()
    with Session() as s:
        task=s.get(DetectionTask,bad_id)
        assert task.status=="retry_wait" and task.attempts==1
        assert int(task.retry_after)>time.time_ns()
        assert task.error_code=="detector_processing_failed"
        assert not s.scalar(select(Alert).where(Alert.space==bad_space))
        assert not s.get(ProcessorState,":".join([bad_space,broken.host,broken.boot]))
    assert detector.process_one()
    with Session() as s:
        assert s.get(DetectionTask,good_id).status=="succeeded"
        assert s.scalar(select(Alert).where(Alert.space==good_space))
    for attempt in range(2,detector.MAX_ATTEMPTS+1):
        with Session.begin() as s:s.get(DetectionTask,bad_id).retry_after=0
        assert detector.process_one()
        with Session() as s:assert s.get(DetectionTask,bad_id).attempts==attempt
    with Session() as s:
        task=s.get(DetectionTask,bad_id)
        assert task.status=="blocked" and task.event_ids==[e["event_id"] for e in broken.events]


def test_partition_capacity_is_visible_blocked_and_other_partition_succeeds(monkeypatch):
    full=Stream();full.exec()
    for _ in range(3):full.io()
    small=Stream();small.exec();small.io()
    full_id,full_space=enqueue(full)
    small_id,small_space=enqueue(small,"00000001")
    # Admission metadata, payload bytes and derived-state counts are actual
    # resource boundaries; a raw number of 10,000 events is no longer one.
    monkeypatch.setattr(detector,"MAX_ADMISSION_BYTES",700)
    assert detector.process_one()
    assert detector.process_one()
    with Session() as s:
        blocked=s.get(DetectionTask,full_id)
        assert blocked.status=="blocked" and blocked.error_code=="partition_rebuild_capacity_exceeded"
        assert s.scalar(select(func.count()).select_from(EventRow).where(EventRow.space==full_space))==4
        assert s.get(DetectionTask,small_id).status=="succeeded"
        assert s.scalar(select(Alert).where(Alert.space==small_space))


def test_busy_partition_lock_does_not_block_another_host():
    busy=Stream();busy.exec()
    good=Stream();good.exec();good.io()
    busy_id,busy_space=enqueue(busy)
    good_id,_=enqueue(good,"00000001")
    locker=Session();transaction=locker.begin()
    try:
        lock(locker,"detector:"+":".join([busy_space,busy.host,busy.boot]))
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(detector.process_one)
            try:
                assert future.result(timeout=3)
            finally:
                transaction.rollback()
    finally:locker.close()
    with Session() as s:
        assert s.get(DetectionTask,busy_id).status=="queued"
        assert s.get(DetectionTask,good_id).status=="succeeded"
    detector.drain()


def test_more_than_one_candidate_page_of_busy_tasks_does_not_starve_another_host():
    busy = Stream(); busy.exec()
    space = "replay-" + uuid.uuid4().hex
    task_ids = []
    with Session.begin() as s:
        for index in range(101):
            request = batch(busy.events, space=space)
            ingest(s, request, space, replay=True)
            task = s.scalar(select(DetectionTask).where(DetectionTask.batch_key == space + ":" + request["batch_id"]))
            task.id = f"{index:08d}-" + uuid.uuid4().hex[:27]
            task_ids.append(task.id)
    good = Stream(); good.exec(); good.io()
    good_id, good_space = enqueue(good, "99999999")
    locker = Session(); transaction = locker.begin()
    try:
        lock(locker, "detector:" + ":".join([space, busy.host, busy.boot]))
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(detector.process_one)
            try:
                assert future.result(timeout=5)
            finally:
                transaction.rollback()
    finally:
        locker.close()
    with Session() as s:
        assert all(s.get(DetectionTask, task_id).status == "queued" for task_id in task_ids)
        assert s.get(DetectionTask, good_id).status == "succeeded"
        assert s.scalar(select(Alert).where(Alert.space == good_space))
    detector.drain()


def test_queue_status_and_retry_require_admin_reason_and_preserve_raw(client,actors):
    stream=Stream();stream.exec()
    task_id,space=enqueue(stream)
    with Session.begin() as s:
        task=s.get(DetectionTask,task_id);task.status="blocked";task.error_code="detector_processing_failed";task.attempts=5
    url="/api/v1/detection-tasks"
    assert client.get(url,params={"space":space},headers=actors["viewer"]).status_code==403
    listed=client.get(url,params={"space":space,"status":"blocked"},headers=actors["admin"])
    assert listed.status_code==200
    assert listed.json()["items"][0]["error_code"]=="detector_processing_failed"
    retry=url+"/"+task_id+"/retry"
    assert client.post(retry,json={"reason":"resolved"},headers=actors["analyst"]).status_code==403
    assert client.post(retry,json={"reason":" "},headers=actors["admin"]).status_code==422
    assert client.post(retry,json={"reason":"fixed configuration; retry retained evidence"},headers=actors["admin"]).status_code==200
    assert client.post(retry,json={"reason":"repeat"},headers=actors["admin"]).status_code==409
    with Session() as s:
        task=s.get(DetectionTask,task_id)
        assert task.status=="queued" and task.attempts==0 and task.error_code is None
        assert task.event_ids==[e["event_id"] for e in stream.events]
        audit=s.scalar(select(AuditLog).where(AuditLog.action=="retry_detection_task",AuditLog.payload["task_id"].as_string()==task_id))
        assert audit.payload["prior_attempts"]==5
        assert s.scalar(select(func.count()).select_from(EventRow).where(EventRow.space==space))==1
    detector.drain()
