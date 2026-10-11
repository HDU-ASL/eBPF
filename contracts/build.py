"""Authoritative v1 contract generator; all consumers validate these checked-in schemas."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DEC = {"type": "string", "pattern": "^(0|[1-9][0-9]{0,19})$", "maxLength": 20}
SIGNED = {"type": "string", "pattern": "^-?(0|[1-9][0-9]{0,18})$", "maxLength": 20}
UUID = {"type": "string", "format": "uuid", "pattern": "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"}
ID = {"type": "string", "minLength": 1, "maxLength": 256}
PATH = {"type": ["string", "null"], "maxLength": 4096}
UINT = {"type": "integer", "minimum": 0, "maximum": 4294967295}
PID = {"type": ["integer", "null"], "minimum": 1, "maximum": 4194304}


def obj(properties, required=None):
    return {"type": "object", "properties": properties, "required": list(properties) if required is None else required, "additionalProperties": False}


def nullable(schema):
    return {"anyOf": [schema, {"type": "null"}]}


def strings(limit=100, length=256):
    return {"type": "array", "maxItems": limit, "items": {"type": "string", "maxLength": length}}


quality = obj({"flags": strings(32), "truncated": {"type": "boolean"}, "errors": strings(32), "coverage": ID})
sysresult = obj({"status": {"enum": ["succeeded", "failed", "denied", "pending", "unknown"]}, "return_value": SIGNED, "errno": nullable({"type": "integer", "minimum": 1, "maximum": 4095})})
specialresult = obj({"status": {"enum": ["created", "thread_created", "executed", "thread_exited", "exited", "lifecycle_unknown", "established", "closed", "state_changed", "healthy", "degraded", "unknown"]}})
fileprops = {"file_uid": nullable(ID), "path_raw": PATH, "path_display": PATH, "path_resolution": {"enum": ["kernel_open", "startup_stat", "path_unknown", "raw_only"]}, "dev_major": nullable(UINT), "dev_minor": nullable(UINT), "inode": nullable(DEC), "mount_context": nullable(ID), "lifecycle_quality": {"enum": ["unconfirmed", "partial", "confirmed"]}, "i_generation": nullable(DEC), "observed_write_generation": UINT}
fileobject = obj({**fileprops, "bytes_count": {"type": "integer", "minimum": 0, "maximum": 9007199254740991}, "synchronous": {"const": True}}, list(fileprops) + ["bytes_count", "synchronous"])
openobject = obj({**fileprops, "dirfd": {"type": ["integer", "null"], "minimum": -100, "maximum": 2147483647}, "flags": UINT, "fd": nullable(UINT)}, list(fileprops) + ["dirfd", "flags", "fd"])
image = obj({"exe_path": PATH, "exe_file": nullable(obj(fileprops)), "argv": strings(20, 4096), "argv_bytes": {"type": "integer", "minimum": 0, "maximum": 4096}, "argv_truncated": {"type": "boolean"}, "leader_start_ns": DEC, "kernel_exec_id": nullable(UINT), "old_pid": nullable(UINT), "identity_uncertain": {"type": "boolean"}, "snapshot_source": {"type": "boolean"}, "cwd": PATH, "service": nullable(ID), "task_boundary": {"type": "boolean"}})
fork = obj({"child_proc_uid": ID, "child_tgid": PID, "child_tid": PID, "child_start_ns": DEC, "creation_type": {"enum": ["process", "thread", "unknown"]}})
exitobj = obj({"exit_code": nullable(UINT), "group_dead": {"type": ["boolean", "null"]}})
network = obj({"connection_id": nullable(ID), "family": {"const": "AF_INET"}, "protocol": {"const": "TCP"}, "net_namespace": ID, "socket_generation": DEC, "direction": {"enum": ["active","unknown"]}, "dst_ip": {"type": "string", "format": "ipv4"}, "dst_port": {"type": "integer", "minimum": 1, "maximum": 65535}, "owner_proc_uid": nullable(ID), "owner_exec_seq": nullable(UINT), "owner_quality": {"enum": ["initiation_mapping", "owner_unknown", "identity_uncertain"]}, "old_state": nullable(ID), "new_state": nullable(ID)})
health = obj({"counters": {"type": "object", "additionalProperties": DEC, "maxProperties": 64}, "missing_intervals": {"type": "array", "maxItems": 100, "items": obj({"start_mono_ns": DEC, "end_mono_ns": DEC, "reason": ID})}, "capabilities": strings(100), "agent_version": ID})
kinds = {"process.fork": ("fork", fork, specialresult), "process.exec": ("exec", image, specialresult), "process.exec_failed": ("exec", image, sysresult), "process.thread_exit": ("exit", exitobj, specialresult), "process.exit": ("exit", exitobj, specialresult), "file.open": ("open", openobject, sysresult), "file.read": ("read", fileobject, sysresult), "file.write": ("write", fileobject, sysresult), "net.connect": ("connect", network, sysresult), "net.state": ("state", network, specialresult), "sensor.health": ("health", health, specialresult)}
base = {"schema_version": {"const": 1}, "event_id": ID, "data_space_id": ID, "data_origin": {"enum": ["live", "replay"]}, "source_origin": {"enum": ["live", "synthetic"]}, "host_id": UUID, "boot_id": UUID, "agent_epoch": UUID, "sequence": DEC, "event_time_mono_ns": DEC, "event_time_wall": {"type": "string", "format": "date-time", "pattern": "Z$"}, "event_type": {"enum": list(kinds)}, "proc_uid": nullable(ID), "exec_seq": nullable(UINT), "image_resolution_status": {"enum": ["exec_observed", "snapshot_observed", "image_unknown"]}, "tgid": PID, "tid": PID, "parent_proc_uid": nullable(ID), "uid": nullable(UINT), "euid": nullable(UINT), "operation": ID, "result": {}, "object": {}, "capture_quality": quality}
event = {"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "https://host-security.local/contracts/event.v1.schema.json", "title": "EventV1", **obj(base), "allOf": [{"if": {"properties": {"event_type": {"const": kind}}}, "then": {"properties": {"operation": {"const": op}, "object": payload, "result": result}}} for kind, (op, payload, result) in kinds.items()]}
batch = {"$schema": event["$schema"], "$id": "https://host-security.local/contracts/batch.v1.schema.json", **obj({"batch_id": UUID, "schema_version": {"const": 1}, "agent_epoch": UUID, "events": {"type": "array", "minItems": 1, "maxItems": 200, "items": {"$ref": event["$id"]}}})}
event["allOf"].append({"if":{"properties":{"object":{"required":["direction"],"properties":{"direction":{"const":"unknown"}}}}},"then":{"properties":{"event_type":{"const":"net.state"},"proc_uid":{"type":"null"},"exec_seq":{"type":"null"},"result":{"properties":{"status":{"const":"state_changed"}}},"object":{"properties":{"owner_proc_uid":{"type":"null"},"owner_exec_seq":{"type":"null"},"owner_quality":{"const":"owner_unknown"}}}}}})
analysis = {"$schema": event["$schema"], **obj({"summary": {"type": "string", "maxLength": 4096}, "facts": {"type": "array", "maxItems": 200, "items": obj({"fact_id": ID})}, "timeline_fact_ids": strings(200), "observed_edge_ids": strings(200), "hypotheses": {"type": "array", "maxItems": 20, "items": obj({"text": {"type": "string", "maxLength": 2048}, "supporting_fact_ids": strings(200), "missing_evidence": {"type": "string", "maxLength": 2048}})}, "evidence_gaps": {"type": "array", "maxItems": 50, "items": obj({"code": ID, "description": {"type": "string", "maxLength": 2048}})}, "technique_mappings": {"type": "array", "maxItems": 20, "items": obj({"technique_id": ID, "supporting_fact_ids": strings(200)})}, "recommended_checks": strings(20, 2048), "analysis_status": {"enum": ["succeeded", "partial"]}})}
timerange = {"start_ns": DEC, "end_ns": DEC}
toolargs = {
    "get_alert": obj({}, []),
    "get_process_context": obj({"proc_uid": ID, "depth": {"type": "integer", "minimum": 0, "maximum": 4}, **timerange}, ["proc_uid", "depth"]),
    "query_events": obj({"entity_id": ID, "event_types": {"type": "array", "items": {"enum": list(kinds)}, "maxItems": 11}, **timerange, "cursor": ID, "limit": {"type": "integer", "minimum": 1, "maximum": 100}}, ["entity_id", "limit"]),
    "get_file_history": obj({"file_uid": ID, **timerange, "cursor": ID}, ["file_uid"]),
    "get_connection_context": obj({"connection_id": ID}, ["connection_id"]),
    "get_evidence_subgraph": obj({"seed_ids": strings(20), "hops": {"type": "integer", "minimum": 0, "maximum": 2}, "max_events": {"type": "integer", "minimum": 1, "maximum": 100}}, ["seed_ids", "hops", "max_events"]),
    "lookup_attack_technique": obj({"technique_ids": {"type": "array", "maxItems": 10, "items": {"enum": ["T1059.004", "T1105", "T1552.001"]}}}),
}
for filename, schema in [("event.v1.schema.json", event), ("batch.v1.schema.json", batch), ("analysis.v1.schema.json", analysis), ("tools.v1.schema.json", toolargs)]:
    (ROOT / filename).write_text(json.dumps(schema, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print("generated v1 schemas")
