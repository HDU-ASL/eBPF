import time
import uuid

from sqlalchemy import Boolean, ForeignKey, Index, Integer, JSON, Numeric, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

J = JSON().with_variant(JSONB, "postgresql")


def new_id():
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    pass


class Host(Base):
    __tablename__ = "hosts"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(120))
    heartbeat: Mapped[dict] = mapped_column(J, default=dict)
    last_seen: Mapped[int] = mapped_column(Numeric(20, 0), default=0)


class HostCredential(Base):
    __tablename__ = "host_credentials"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id"))
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)


class SSHHost(Base):
    """Connection metadata only; authentication secrets are never persisted."""
    __tablename__ = "ssh_hosts"
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id"), primary_key=True)
    address: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer)
    username: Mapped[str] = mapped_column(String(128))
    fingerprint: Mapped[str] = mapped_column(String(80))
    created_at: Mapped[int] = mapped_column(Numeric(20, 0), default=time.time_ns)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(120), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(20))
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)


class SSHSavedCredential(Base):
    """Per-admin encrypted credential, separate from public SSH metadata."""
    __tablename__ = "ssh_saved_credentials"
    host_id: Mapped[str] = mapped_column(ForeignKey("hosts.id"), primary_key=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id"), primary_key=True)
    ciphertext: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[int] = mapped_column(Numeric(20, 0), default=time.time_ns)


class UserSession(Base):
    __tablename__ = "user_sessions"
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[int] = mapped_column(Numeric(20, 0))


class IngestBatch(Base):
    __tablename__ = "ingest_batches"
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    batch_id: Mapped[str] = mapped_column(String(36))
    space: Mapped[str] = mapped_column(String(100))
    digest: Mapped[str] = mapped_column(String(64))
    ack: Mapped[dict] = mapped_column(J)
    created_at: Mapped[int] = mapped_column(Numeric(20, 0), default=time.time_ns)


class EventRow(Base):
    __tablename__ = "events"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    space: Mapped[str] = mapped_column(String(100))
    event_id: Mapped[str] = mapped_column(String(256))
    host_id: Mapped[str] = mapped_column(String(36))
    boot_id: Mapped[str] = mapped_column(String(36))
    proc_uid: Mapped[str | None] = mapped_column(String(256))
    event_type: Mapped[str] = mapped_column(String(40))
    mono_ns: Mapped[int] = mapped_column(Numeric(20, 0))
    sequence: Mapped[int] = mapped_column(Numeric(20, 0))
    digest: Mapped[str] = mapped_column(String(64))
    payload: Mapped[dict] = mapped_column(J)
    ingested_at: Mapped[int] = mapped_column(Numeric(20, 0), default=time.time_ns)
    late: Mapped[bool] = mapped_column(Boolean, default=False)
    evaluated: Mapped[bool] = mapped_column(Boolean, default=True)
    __table_args__ = (UniqueConstraint("space", "event_id"), Index("ix_events_partition_time", "space", "host_id", "boot_id", "mono_ns"), Index("ix_events_process_time", "space", "proc_uid", "mono_ns"))


class DetectionTask(Base):
    __tablename__ = "detection_tasks"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    batch_key: Mapped[str] = mapped_column(ForeignKey("ingest_batches.id"), unique=True)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    retry_after: Mapped[int] = mapped_column(Numeric(20, 0), default=0, server_default="0")
    error_code: Mapped[str | None] = mapped_column(String(100))
    event_ids: Mapped[list] = mapped_column(J)
    partition: Mapped[dict] = mapped_column(J)
    __table_args__ = (Index("ix_detection_tasks_ready", "status", "retry_after", "id"),)


class ProcessorState(Base):
    __tablename__ = "processor_state"
    id: Mapped[str] = mapped_column(String(200), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    max_mono_ns: Mapped[int] = mapped_column(Numeric(20, 0), default=0)
    late_not_evaluated: Mapped[int] = mapped_column(Integer, default=0)


class Entity(Base):
    __tablename__ = "entities"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    space: Mapped[str] = mapped_column(String(100))
    entity_uid: Mapped[str] = mapped_column(String(256))
    kind: Mapped[str] = mapped_column(String(30))
    payload: Mapped[dict] = mapped_column(J)


class ProcessInstance(Base):
    __tablename__ = "process_instances"
    id: Mapped[str] = mapped_column(ForeignKey("entities.id"), primary_key=True)
    parent_uid: Mapped[str | None] = mapped_column(String(256))
    payload: Mapped[dict] = mapped_column(J)


class ProcessImage(Base):
    __tablename__ = "process_images"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    process_id: Mapped[str] = mapped_column(ForeignKey("entities.id"))
    exec_seq: Mapped[int | None] = mapped_column(Integer)
    event_id: Mapped[str] = mapped_column(String(256))
    payload: Mapped[dict] = mapped_column(J)


class FileObject(Base):
    __tablename__ = "file_objects"
    id: Mapped[str] = mapped_column(ForeignKey("entities.id"), primary_key=True)
    payload: Mapped[dict] = mapped_column(J)


class Connection(Base):
    __tablename__ = "connections"
    id: Mapped[str] = mapped_column(ForeignKey("entities.id"), primary_key=True)
    payload: Mapped[dict] = mapped_column(J)


class Fact(Base):
    __tablename__ = "observed_facts"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    space: Mapped[str] = mapped_column(String(100))
    payload: Mapped[dict] = mapped_column(J)


class Edge(Base):
    __tablename__ = "entity_edges"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    space: Mapped[str] = mapped_column(String(100))
    source: Mapped[str] = mapped_column(ForeignKey("entities.id"))
    target: Mapped[str] = mapped_column(ForeignKey("entities.id"))
    payload: Mapped[dict] = mapped_column(J)


class RuleVersion(Base):
    __tablename__ = "rule_versions"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    rule_id: Mapped[str] = mapped_column(String(50))
    version: Mapped[int] = mapped_column(Integer)
    config: Mapped[dict] = mapped_column(J)
    active: Mapped[bool] = mapped_column(Boolean, default=False)
    regression: Mapped[dict] = mapped_column(J, default=dict)


class AllowlistVersion(Base):
    __tablename__ = "allowlist_versions"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    config: Mapped[dict] = mapped_column(J)


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    space: Mapped[str] = mapped_column(String(100))
    payload: Mapped[dict] = mapped_column(J)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    space: Mapped[str] = mapped_column(String(100))
    host_id: Mapped[str] = mapped_column(String(36))
    boot_id: Mapped[str] = mapped_column(String(36))
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"))
    category: Mapped[str] = mapped_column(String(50))
    evidence_version: Mapped[int] = mapped_column(Integer, default=1)
    review_version: Mapped[int] = mapped_column(Integer, default=1)
    status: Mapped[str] = mapped_column(String(30), default="new")
    payload: Mapped[dict] = mapped_column(J)
    hits: Mapped[list] = mapped_column(J, default=list)


class Snapshot(Base):
    __tablename__ = "evidence_snapshots"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.id"))
    evidence_version: Mapped[int] = mapped_column(Integer)
    policy_hash: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20))
    digest: Mapped[str] = mapped_column(String(64))
    content: Mapped[dict] = mapped_column(J)
    __table_args__ = (UniqueConstraint("alert_id", "evidence_version", "policy_hash"),)


class SnapshotMember(Base):
    __tablename__ = "snapshot_members"
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("evidence_snapshots.id"))
    event_row_id: Mapped[str] = mapped_column(ForeignKey("events.id", ondelete="RESTRICT"))
    event_id: Mapped[str] = mapped_column(String(256))


class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.id"))
    snapshot_id: Mapped[str] = mapped_column(ForeignKey("evidence_snapshots.id"))
    config_hash: Mapped[str] = mapped_column(String(64))
    replicate_id: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(20), default="queued")
    lease_token: Mapped[int] = mapped_column(Integer, default=0)
    lease_until: Mapped[int] = mapped_column(Numeric(20, 0), default=0)
    first_claim_at: Mapped[int] = mapped_column(Numeric(20, 0), default=0)
    deadline: Mapped[int] = mapped_column(Numeric(20, 0), default=0)
    retry_after: Mapped[int] = mapped_column(Numeric(20, 0), default=0)
    retries: Mapped[int] = mapped_column(Integer, default=0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    error_code: Mapped[str | None] = mapped_column(String(100))
    config: Mapped[dict] = mapped_column(J)
    budget: Mapped[dict] = mapped_column(J, default=dict)
    __table_args__ = (UniqueConstraint("alert_id", "snapshot_id", "config_hash", "replicate_id"),)


class AnalysisAttempt(Base):
    __tablename__ = "analysis_attempts"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("analysis_jobs.id"))
    lease_token: Mapped[int] = mapped_column(Integer)
    served: Mapped[dict] = mapped_column(J, default=dict)
    usage: Mapped[dict] = mapped_column(J, default=dict)


class AnalysisResult(Base):
    __tablename__ = "analysis_results"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("analysis_jobs.id"), unique=True)
    attempt_id: Mapped[str] = mapped_column(ForeignKey("analysis_attempts.id"))
    payload: Mapped[dict] = mapped_column(J)


class ToolAudit(Base):
    __tablename__ = "tool_audit"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    attempt_id: Mapped[str] = mapped_column(ForeignKey("analysis_attempts.id"))
    payload: Mapped[dict] = mapped_column(J)


class Idempotency(Base):
    __tablename__ = "idempotency_keys"
    id: Mapped[str] = mapped_column(String(100), primary_key=True)
    digest: Mapped[str] = mapped_column(String(64))
    job_id: Mapped[str | None] = mapped_column(String(36))


class Feedback(Base):
    __tablename__ = "feedback"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.id"))
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"))
    payload: Mapped[dict] = mapped_column(J)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_id)
    user_id: Mapped[str | None] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(100))
    payload: Mapped[dict] = mapped_column(J)
