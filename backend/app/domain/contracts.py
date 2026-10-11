import json
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from jsonschema import Draft202012Validator, FormatChecker
from pydantic import BaseModel, ConfigDict, model_validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[3]
EVENT_SCHEMA = json.loads((ROOT / "contracts/event.v1.schema.json").read_text())
BATCH_SCHEMA = json.loads((ROOT / "contracts/batch.v1.schema.json").read_text())
REGISTRY = Registry().with_resource(EVENT_SCHEMA["$id"], Resource.from_contents(EVENT_SCHEMA))
EV = Draft202012Validator(EVENT_SCHEMA, format_checker=FormatChecker())
BV = Draft202012Validator(BATCH_SCHEMA, registry=REGISTRY, format_checker=FormatChecker())


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def validate_event(value):
    EV.validate(value)
    if len(canonical(value)) > 16384:
        raise ValueError("event exceeds 16 KiB")
    if int(value["sequence"]) > 18446744073709551615 or int(value["event_time_mono_ns"]) > 18446744073709551615:
        raise ValueError("uint64 overflow")
    if value["exec_seq"] is not None and value["image_resolution_status"] == "image_unknown":
        raise ValueError("unknown image cannot keep old exec sequence")
    kind, result, payload = value["event_type"], value["result"], value["object"]
    if kind in ["file.open", "file.read", "file.write", "process.exec_failed", "net.connect"]:
        rv = int(result["return_value"])
        status, errno = result["status"], result["errno"]
        if rv < 0 and (errno != -rv or status not in ["failed", "denied", "pending"]):
            raise ValueError("negative return and errno/status mismatch")
        if rv >= 0 and (errno is not None or status != "succeeded"):
            raise ValueError("success and errno/status mismatch")
        if status == "pending" and (kind != "net.connect" or errno != 115):
            raise ValueError("pending only for connect EINPROGRESS")
        if kind in ["file.read", "file.write"] and payload["bytes_count"] != max(rv, 0):
            raise ValueError("bytes_count differs from actual return")
        if kind == "file.open" and payload["fd"] != (rv if rv >= 0 else None):
            raise ValueError("open FD differs from return")
        if kind == "process.exec_failed" and rv >= 0:
            raise ValueError("exec failure cannot have successful return")
    if kind in ["process.exec", "process.exec_failed"]:
        if sum(len(a.encode()) + 1 for a in payload["argv"]) != payload["argv_bytes"]:
            raise ValueError("argv byte count mismatch")
    return value


class Event(BaseModel):
    """Typed envelope; discriminated payload contract is generated JSON Schema."""
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: Literal[1]
    event_id: str
    data_space_id: str
    data_origin: Literal["live", "replay"]
    source_origin: Literal["live", "synthetic"]
    host_id: str
    boot_id: str
    agent_epoch: str
    sequence: str
    event_time_mono_ns: str
    event_time_wall: str
    event_type: str
    proc_uid: str | None
    exec_seq: int | None
    image_resolution_status: str
    tgid: int | None
    tid: int | None
    parent_proc_uid: str | None
    uid: int | None
    euid: int | None
    operation: str
    result: dict[str, Any]
    object: dict[str, Any]
    capture_quality: dict[str, Any]

    @model_validator(mode="before")
    @classmethod
    def contract(cls, value):
        try:
            return validate_event(value)
        except Exception as e:
            raise ValueError(str(e)) from e


def validate_batch(value):
    BV.validate(value)
    if len(canonical(value)) > 524288:
        raise ValueError("batch exceeds 512 KiB")
    seen = set()
    for event in value["events"]:
        validate_event(event)
        if event["agent_epoch"] != value["agent_epoch"]:
            raise ValueError("batch epoch mismatch")
        if event["event_id"] in seen:
            raise ValueError("duplicate event_id within batch")
        seen.add(event["event_id"])
    return value
