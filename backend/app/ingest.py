import hashlib
import time
from fastapi import HTTPException
from sqlalchemy import select, func

from backend.app.domain.contracts import canonical, validate_batch
from backend.app.domain.models import IngestBatch, EventRow, DetectionTask
from backend.app.security import lock


def ingest(session, batch, space, registered_host=None, replay=False):
    try:
        validate_batch(batch)
    except Exception as e:
        raise HTTPException(422, {"code": "contract_invalid", "details": str(e)[:2048]}) from e
    partitions = {(e["host_id"], e["boot_id"]) for e in batch["events"]}
    if len(partitions) != 1:
        raise HTTPException(422, "one_host_boot_per_batch")
    host, boot = next(iter(partitions))
    if registered_host and host != registered_host:
        raise HTTPException(403, "host_identity_mismatch")
    for event in batch["events"]:
        if event["data_space_id"] != space or event["data_origin"] != ("replay" if replay else "live"):
            raise HTTPException(403, "space_origin_mismatch")
        if not replay and event["source_origin"] != "live":
            raise HTTPException(403, "synthetic_live_forbidden")
        expected = ":".join([event["host_id"], event["boot_id"], event["agent_epoch"], event["sequence"]])
        if event["event_id"] != expected:
            raise HTTPException(422, "unstable_event_id")
    lock(session, "ingest:" + space + ":" + host)
    batch_key = space + ":" + batch["batch_id"]
    batch_digest = hashlib.sha256(canonical(batch)).hexdigest()
    prior = session.get(IngestBatch, batch_key)
    if prior:
        if prior.digest != batch_digest:
            raise HTTPException(409, "batch_content_conflict")
        return prior.ack
    accepted, duplicates, fresh = [], 0, []
    for event in batch["events"]:
        content_digest = hashlib.sha256(canonical(event)).hexdigest()
        old = session.scalar(select(EventRow).where(EventRow.space == space, EventRow.event_id == event["event_id"]))
        if old:
            if old.digest != content_digest:
                raise HTTPException(409, "event_content_conflict")
            duplicates += 1
        else:
            session.add(EventRow(space=space, event_id=event["event_id"], host_id=host, boot_id=boot, proc_uid=event["proc_uid"], event_type=event["event_type"], mono_ns=int(event["event_time_mono_ns"]), sequence=int(event["sequence"]), digest=content_digest, payload=event))
            fresh.append(event["event_id"])
        accepted.append(event["event_id"])
    ack = {"batch_id": batch["batch_id"], "accepted": len(fresh), "duplicates": duplicates, "rejected": 0, "persisted_event_ids": accepted}
    # The host admission lock is held through COMMIT. A strictly increasing
    # logical receive timestamp orders fresh batches even if wall time moves
    # backwards. It never proves that a detector task has finished projection.
    latest = session.scalar(select(func.max(IngestBatch.created_at)).join(DetectionTask, DetectionTask.batch_key == IngestBatch.id).where(IngestBatch.space == space, DetectionTask.partition["host"].as_string() == host))
    admission_time = max(time.time_ns(), int(latest or 0) + 1)
    session.add(IngestBatch(id=batch_key, batch_id=batch["batch_id"], space=space, digest=batch_digest, ack=ack, created_at=admission_time))
    session.flush()
    session.add(DetectionTask(batch_key=batch_key, event_ids=fresh, partition={"space": space, "host": host, "boot": boot}))
    session.flush()
    return ack
