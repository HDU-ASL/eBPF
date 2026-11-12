"""Late contradictory evidence must correct alerts without rewriting history."""
import copy
import uuid
import pytest

from sqlalchemy import select

from backend.app.db import Session
from backend.app.domain.models import Alert, Snapshot, DetectionTask, EventRow, ProcessorState, IngestBatch, RuleVersion
from backend.app.ingest import ingest
from backend.app.workers.detector import drain
from tests.factory import Stream, batch, fileobj


def inject(events, space):
    payload = batch(events, space=space)
    payload["agent_epoch"] = events[0]["agent_epoch"]
    with Session.begin() as db:
        ingest(db, payload, space, replay=True)
    drain()


def download():
    stream = Stream()
    stream.exec(exe="/usr/bin/python3", task=True, when=1)
    stream.net(when=2)
    stream.io("write", path="/tmp/lab/item", inode="8001", when=3)
    stream.exec(exe="/tmp/lab/item", file=fileobj("f1", "/tmp/lab/item", "8001"), seq=2, when=5)
    return stream


def test_late_foreign_overwrite_invalidates_alert_and_preserves_frozen_review(client, actors):
    stream = download()
    space = "replay-" + uuid.uuid4().hex
    inject(stream.events, space)
    with Session() as db:
        row = db.scalar(select(Alert).where(Alert.space == space, Alert.category == "download_execute"))
        alert_id, initial_version = row.id, row.evidence_version
    assert client.post(f"/api/v1/alerts/{alert_id}/feedback", headers=actors["analyst"], json={
        "status": "confirmed", "reason": "initial observations reviewed", "version": 1,
    }).status_code == 200
    key = {**actors["analyst"], "Idempotency-Key": uuid.uuid4().hex}
    response = client.post(f"/api/v1/alerts/{alert_id}/analyses", headers=key, json={})
    assert response.status_code == 202, response.text
    job = response.json()
    with Session() as db:
        snapshot = db.get(Snapshot, job["snapshot_id"])
        frozen = copy.deepcopy(snapshot.content)
        digest = snapshot.digest

    stream.io("write", proc="other", path="/tmp/lab/item", inode="8001", when=4)
    inject([stream.events[-1]], space)
    with Session() as db:
        row = db.get(Alert, alert_id)
        assert row.payload.get("match_status") == "invalidated"
        assert row.payload["correction_reason"] == "rebuild_no_longer_matches"
        assert row.evidence_version == initial_version + 1
        assert row.status == "confirmed" and row.review_version == 2
        snapshot = db.get(Snapshot, job["snapshot_id"])
        assert snapshot.digest == digest and snapshot.content == frozen
    assert client.get("/api/v1/alerts", params={"space": space}, headers=actors["viewer"]).json()["items"] == []
    history = client.get("/api/v1/alerts", params={"space": space, "match_status": "invalidated"}, headers=actors["viewer"]).json()["items"]
    assert [row["id"] for row in history] == [alert_id]
    assert client.get("/api/v1/alerts", params={"space": space, "match_status": "bogus"}, headers=actors["viewer"]).status_code == 422
    detail = client.get(f"/api/v1/alerts/{alert_id}", headers=actors["viewer"]).json()
    assert detail["match_status"] == "invalidated" and detail["status"] == "confirmed"
    analysis = client.get(f"/api/v1/analyses/{job['id']}", headers=actors["viewer"]).json()
    assert analysis["alert_id"] == alert_id and not analysis["evidence_current"]
    assert analysis["snapshot_evidence_version"] == initial_version
    assert analysis["current_evidence_version"] == initial_version + 1
    assert client.post(f"/api/v1/alerts/{alert_id}/analyses", headers={**actors["analyst"], "Idempotency-Key": uuid.uuid4().hex}, json={}).status_code == 409
    # Replaying the original idempotency key still returns the historical job.
    assert client.post(f"/api/v1/alerts/{alert_id}/analyses", headers=key, json={}).json()["id"] == job["id"]
    inject([stream.events[-1]], space)
    with Session() as db:
        assert db.get(Alert, alert_id).evidence_version == initial_version + 1


def test_recalculated_match_can_return_to_previously_seen_evidence(monkeypatch):
    """A distinct-hit history is not a substitute for the current payload."""
    from backend.app.workers import detector
    stream = Stream()
    stream.exec(when=1)
    stream.io(when=2)
    space = "replay-" + uuid.uuid4().hex
    inject(stream.events, space)
    with Session() as db:
        row = db.scalar(select(Alert).where(Alert.space == space))
        alert_id = row.id
        original = copy.deepcopy(row.payload)
        version = row.evidence_version
    real_rebuild = detector.RuleEngine.rebuild
    state = {"mode": "none"}

    def changed(engine, *args, **kwargs):
        result = real_rebuild(engine, *args, **kwargs)
        if state["mode"] == "none":
            result["alerts"] = []
        return result

    monkeypatch.setattr(detector.RuleEngine, "rebuild", changed)
    stream.exec(proc="unrelated", when=3)
    inject([stream.events[-1]], space)
    state["mode"] = "original"
    stream.exec(proc="unrelated", when=4, seq=2)
    inject([stream.events[-1]], space)
    with Session() as db:
        row = db.get(Alert, alert_id)
        assert row.payload.get("match_status") == "matched"
        assert "correction_reason" not in row.payload
        assert row.evidence_version == version + 2
        assert row.payload["seed_event_ids"] == original["seed_event_ids"]
        assert len(row.hits) == 1


def enqueue(events, space, prefix):
    payload = batch(events, space=space)
    with Session.begin() as db:
        ingest(db, payload, space, replay=True)
        task = db.scalar(select(DetectionTask).where(DetectionTask.batch_key == space + ":" + payload["batch_id"]))
        task.id = prefix + uuid.uuid4().hex[8:]
        return task.id


def test_queued_too_old_evidence_is_not_briefly_published_before_its_task():
    from backend.app.workers.detector import process_one
    stream = Stream()
    stream.exec(when=1000)
    space = "replay-" + uuid.uuid4().hex
    inject(stream.events, space)
    stream.io(when=1)
    old_event = stream.events[-1]
    old_id = enqueue([old_event], space, "ffffffff")
    stream.exec(seq=2, when=1001)
    enqueue([stream.events[-1]], space, "00000000")
    assert process_one()
    with Session() as db:
        # The atomic rebuild covers every batch in its captured membership,
        # including late rows; coalesced tasks may be completed together.
        assert db.get(DetectionTask, old_id).status == "succeeded"
        row = db.scalar(select(EventRow).where(EventRow.space == space, EventRow.event_id == old_event["event_id"]))
        assert row.late and not row.evaluated
        assert not db.scalar(select(Alert.id).where(Alert.space == space))
    drain()


def test_previously_admitted_event_is_not_reclassified_by_uuid_task_order():
    from backend.app.workers.detector import process_one
    stream = Stream()
    stream.io(when=1)
    space = "replay-" + uuid.uuid4().hex
    first = stream.events[-1]
    enqueue([first], space, "ffffffff")
    stream.exec(when=1000)
    enqueue([stream.events[-1]], space, "00000000")
    assert process_one()
    drain()
    with Session() as db:
        row = db.scalar(select(EventRow).where(EventRow.space == space, EventRow.event_id == first["event_id"]))
        assert row.evaluated and not row.late
        alert = db.scalar(select(Alert).where(Alert.space == space))
        assert alert.payload.get("match_status") == "matched"
        state = db.get(ProcessorState, ":".join([space, stream.host, stream.boot]))
        assert state.late_not_evaluated == 0


def test_same_batch_uses_one_admission_watermark():
    stream = Stream()
    stream.exec(when=1000)
    stream.io(when=1)
    space = "replay-" + uuid.uuid4().hex
    inject(stream.events, space)
    with Session() as db:
        assert all(row.evaluated and not row.late for row in db.scalars(select(EventRow).where(EventRow.space == space)))


def test_admission_clock_remains_ordered_when_wall_clock_moves_back(monkeypatch):
    import importlib
    from types import SimpleNamespace
    module = importlib.import_module("backend.app.ingest")
    stream = Stream()
    stream.exec(when=1)
    space = "replay-" + uuid.uuid4().hex
    first = batch(stream.events, space=space)
    with Session.begin() as db:
        ingest(db, first, space, replay=True)
    monkeypatch.setattr(module, "time", SimpleNamespace(time_ns=lambda: 1), raising=False)
    stream.exec(seq=2, when=2)
    second = batch([stream.events[-1]], space=space)
    with Session.begin() as db:
        ingest(db, second, space, replay=True)
    with Session() as db:
        assert db.get(IngestBatch, space + ":" + second["batch_id"]).created_at == db.get(IngestBatch, space + ":" + first["batch_id"]).created_at + 1


def test_duplicate_only_batch_does_not_rebuild_partition(monkeypatch):
    from backend.app.workers import detector
    stream = Stream()
    stream.exec(when=1)
    stream.io(when=2)
    space = "replay-" + uuid.uuid4().hex
    inject(stream.events, space)
    duplicate_task = enqueue(stream.events, space, "00000000")
    with Session() as db:
        assert db.get(DetectionTask, duplicate_task).event_ids == []
        alert_id = db.scalar(select(Alert.id).where(Alert.space == space))
    def unexpected(*args, **kwargs):
        raise AssertionError("duplicate-only task attempted a full rebuild")
    monkeypatch.setattr(detector.RuleEngine, "rebuild", unexpected)
    assert detector.process_one()
    with Session() as db:
        assert db.get(DetectionTask, duplicate_task).status == "succeeded"
        assert db.get(Alert, alert_id).evidence_version == 1


@pytest.mark.parametrize("sensitive_correction", [30, 600])
@pytest.mark.parametrize("sensitive_inserted_first", [False, True])
def test_lateness_policy_is_per_rule_and_independent_of_version_row_order(sensitive_correction, sensitive_inserted_first):
    from backend.app.detection.config import DEFAULT
    rule_ids = ["DET-SF-01", "DET-RS-01", "DET-DX-01", "DET-WX-01"]
    if not sensitive_inserted_first:
        rule_ids.reverse()
    ids = []
    with Session.begin() as db:
        previous = list(db.scalars(select(RuleVersion).where(RuleVersion.active.is_(True))))
        previous_ids = [row.id for row in previous]
        for row in previous:
            row.active = False
        for rule_id in rule_ids:
            config = copy.deepcopy(DEFAULT)
            config["correction_seconds"] = sensitive_correction if rule_id == "DET-SF-01" else 630 - sensitive_correction
            version_id = rule_id + ":" + uuid.uuid4().hex
            ids.append(version_id)
            db.add(RuleVersion(id=version_id, rule_id=rule_id, version=1, active=True, config=config, regression={}))
    try:
        stream = Stream()
        stream.exec(when=100)
        space = "replay-" + uuid.uuid4().hex
        inject(stream.events, space)
        stream.io(when=50)
        inject([stream.events[-1]], space)
        with Session() as db:
            raw = db.scalar(select(EventRow).where(EventRow.space == space, EventRow.event_type == "file.read"))
            # The union retains facts usable by at least one rule. It must not
            # silently broaden another rule's configured admission horizon.
            assert raw.evaluated and raw.late
            matched = db.scalar(select(Alert).where(Alert.space == space, Alert.category == "sensitive_file"))
            assert bool(matched) is (sensitive_correction == 600)
    finally:
        with Session.begin() as db:
            for row in db.scalars(select(RuleVersion).where(RuleVersion.id.in_(ids))):
                db.delete(row)
            for row in db.scalars(select(RuleVersion).where(RuleVersion.id.in_(previous_ids))):
                row.active = True


def test_image_tool_does_not_mix_same_exec_sequence_across_agent_restarts():
    from backend.app.analysis.jobs import create_job, claim
    from backend.app.analysis.tools import execute
    stream = Stream()
    stream.exec(exe="/usr/bin/cat", when=1)
    stream.io(when=2)
    old_events = copy.deepcopy(stream.events)
    space = "replay-" + uuid.uuid4().hex
    inject(old_events, space)
    stream.exec(exe="/bin/sh", seq=1, when=3)
    stream.io(seq=1, when=4)
    new_events = stream.events[2:]
    epoch = "44444444-4444-4444-8444-444444444444"
    for sequence, event in enumerate(new_events, 1):
        event.update(agent_epoch=epoch, sequence=str(sequence), event_id=f"{stream.host}:{stream.boot}:{epoch}:{sequence}")
    inject(new_events, space)
    with Session.begin() as db:
        alert = db.scalar(select(Alert).where(Alert.space == space))
        created = create_job(db, alert.id, "epoch-fixture", uuid.uuid4().hex)
        snapshot = db.get(Snapshot, created["snapshot_id"])
        old_image = next(node for node in snapshot.content["entities"] if node["kind"] == "image" and node.get("exe_path") == "/usr/bin/cat")
    with Session.begin() as db:
        item = claim(db, job_id=created["id"])
        result = execute(db, item["id"], item["token"], "query_events", {"entity_id": old_image["id"], "limit": 100})
        assert result["status"] == "ok"
        assert set(result["returned_event_ids"]) == {event["event_id"] for event in old_events}


def test_edge_upsert_repairs_indexed_endpoints_even_if_json_is_unchanged():
    from backend.app.domain.models import Edge, Entity
    stream = Stream()
    stream.exec(when=1)
    stream.io(when=2)
    space = "replay-" + uuid.uuid4().hex
    inject(stream.events, space)
    with Session.begin() as db:
        edge = db.scalar(select(Edge).where(Edge.space == space))
        edge_id = edge.id
        other = db.scalar(select(Entity.id).where(Entity.space == space, Entity.id != edge.source))
        edge.source = other
    stream.exec(proc="unrelated", when=3)
    inject([stream.events[-1]], space)
    with Session() as db:
        edge = db.get(Edge, edge_id)
        assert edge.source == edge.payload["source"] and edge.target == edge.payload["target"]


def test_late_image_context_advances_evidence_without_changing_old_snapshot():
    from backend.app.analysis.snapshots import freeze
    stream = Stream()
    stream.exec(exe="/usr/bin/cat", when=1)
    stream.io(when=2)
    space = "replay-" + uuid.uuid4().hex
    inject([stream.events[-1]], space)
    with Session.begin() as db:
        alert = db.scalar(select(Alert).where(Alert.space == space))
        alert_id, old_version = alert.id, alert.evidence_version
        snapshot = freeze(db, alert)
        snapshot_id, old_digest, old_content = snapshot.id, snapshot.digest, copy.deepcopy(snapshot.content)
    inject([stream.events[0]], space)
    with Session.begin() as db:
        alert = db.get(Alert, alert_id)
        assert alert.evidence_version == old_version + 1
        assert stream.events[0]["event_id"] in alert.payload["seed_event_ids"]
        new = freeze(db, alert)
        assert new.id != snapshot_id
        old = db.get(Snapshot, snapshot_id)
        assert old.digest == old_digest and old.content == old_content
