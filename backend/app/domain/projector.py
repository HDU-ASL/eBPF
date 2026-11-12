import hashlib
import json


# Resource bounds describe derived state, not an arbitrary raw-event cutoff.
# A failed rebuild is rolled back by the worker; no projection is truncated.
MAX_PROJECTED_ENTITIES = 100_000
MAX_PROJECTED_FACTS = 100_000
MAX_PROJECTED_EDGES = 100_000


class ProjectionCapacityExceeded(RuntimeError):
    pass


def stable(prefix, values):
    return prefix + "-" + hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def partition(e):
    return (e["data_space_id"], e["host_id"], e["boot_id"])


def order(e):
    return (int(e["event_time_mono_ns"]), int(e["sequence"]), e["event_id"])


def image_identity(proc, agent_epoch, exec_seq):
    # Observed sequence numbers restart with the Agent, while process
    # instances can remain alive. Hashing also bounds a maximum-length UID.
    return stable("image", [proc, agent_epoch, exec_seq])


def project(events):
    entities, facts, edges = {}, {}, {}
    for e in sorted({(partition(x), x["event_id"]): x for x in events}.values(), key=lambda x: (partition(x), order(x))):
        scope, o, kind, result = partition(e), e["object"], e["event_type"], e["result"]["status"]
        def node(uid, kind, payload=None):
            key = stable("entity", [scope, uid])
            entities[key] = {**entities.get(key, {}), "id": key, "entity_uid": uid, "kind": kind, "space": scope[0], "host_id": scope[1], "boot_id": scope[2], **(payload or {})}
            if len(entities) > MAX_PROJECTED_ENTITIES:
                raise ProjectionCapacityExceeded()
            return key
        def fact(action, source, target, details=None, facet=None):
            key = [scope, e["event_id"], action] + ([facet] if facet else [])
            fid = stable("fact", key)
            facts[fid] = {"fact_id": fid, "subject_id": source, "action": action, "object_id": target, "result": e["result"], "event_ids": [e["event_id"]], "event_time_mono_ns": e["event_time_mono_ns"], "text": f"{source} {action} {target}" + (f" ({o['bytes_count']} bytes)" if action in ["read", "write"] else ""), "version": 1, **(details or {})}
            if len(facts) > MAX_PROJECTED_FACTS:
                raise ProjectionCapacityExceeded()
            return fid
        def edge(action, source, target, facet=None):
            key = [scope, e["event_id"], action] + ([facet] if facet else [])
            eid = stable("edge", key)
            edges[eid] = {"edge_id": eid, "source": source, "target": target, "edge_type": action, "event_ids": [e["event_id"]], "result": e["result"], "event_time_mono_ns": e["event_time_mono_ns"], "version": 1}
            if len(edges) > MAX_PROJECTED_EDGES:
                raise ProjectionCapacityExceeded()
            fact(action, source, target, facet=facet)
        proc = e["proc_uid"]
        if not proc and kind not in ["net.connect", "net.state"]:
            continue
        process = node(proc, "process") if proc else None
        image_uid = image_identity(proc, e["agent_epoch"], e["exec_seq"]) if proc else None
        subject = node(image_uid, "image", {"proc_uid": proc, "agent_epoch": e["agent_epoch"], "exec_seq": e["exec_seq"]}) if proc and e["exec_seq"] is not None else process
        if kind == "process.fork" and o["creation_type"] == "process" and result == "created":
            target = node(o["child_proc_uid"], "process")
            edge("spawn", process, target)
        elif kind == "process.exec" and result == "executed" and not o["snapshot_source"]:
            if e["exec_seq"] is None or o["identity_uncertain"]:
                continue
            subject = node(image_uid, "image", {"proc_uid": proc, "agent_epoch": e["agent_epoch"], "exec_seq": e["exec_seq"], **o})
            exe_file = o.get("exe_file")
            if exe_file and exe_file.get("file_uid"):
                # One exec observes two different relations. Preserve the
                # existing executable-object ID and give the instance/image
                # relation its own facet instead of overwriting the first.
                edge("exec", process, subject, facet="process_image")
                target = node(exe_file["file_uid"], "file", exe_file)
                edge("exec", subject, target)
            else:
                edge("exec", process, subject)
        elif kind == "process.exec_failed":
            fact("exec_failed", process, process)
        elif kind.startswith("file."):
            file_uid = o.get("file_uid")
            target = node(file_uid, "file", o) if file_uid else node("path-attempt:" + e["event_id"], "path_attempt", {"path_raw": o.get("path_raw")})
            if kind == "file.open":
                edge("open", subject, target)
            elif result == "succeeded" and o["bytes_count"] > 0 and file_uid:
                edge(kind.split(".")[1], subject, target)
        elif kind in ["net.connect", "net.state"] and o.get("connection_id"):
            target = node(o["connection_id"], "connection", o)
            owner = o.get("owner_proc_uid")
            if owner and o["owner_quality"] == "initiation_mapping":
                owner_seq = o.get("owner_exec_seq")
                source = node(image_identity(owner, e["agent_epoch"], owner_seq), "image", {"proc_uid": owner, "agent_epoch": e["agent_epoch"], "exec_seq": owner_seq}) if owner_seq is not None else node(owner, "process")
                edge("connect", source, target)
        elif kind == "process.exit" and o.get("group_dead") is True:
            fact("exit", process, process)
    return {"entities": list(entities.values()), "facts": list(facts.values()), "edges": list(edges.values())}
