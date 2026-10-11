import hashlib
import json


def stable(prefix, values):
    return prefix + "-" + hashlib.sha256(json.dumps(values, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:32]


def partition(e):
    return (e["data_space_id"], e["host_id"], e["boot_id"])


def order(e):
    return (int(e["event_time_mono_ns"]), int(e["sequence"]), e["event_id"])


def project(events):
    entities, facts, edges = {}, {}, {}
    for e in sorted({(partition(x), x["event_id"]): x for x in events}.values(), key=lambda x: (partition(x), order(x))):
        scope, o, kind, result = partition(e), e["object"], e["event_type"], e["result"]["status"]
        def node(uid, kind, payload=None):
            key = stable("entity", [scope, uid])
            entities[key] = {**entities.get(key, {}), "id": key, "entity_uid": uid, "kind": kind, "space": scope[0], "host_id": scope[1], "boot_id": scope[2], **(payload or {})}
            return key
        def fact(action, source, target, details=None):
            fid = stable("fact", [scope, e["event_id"], action])
            facts[fid] = {"fact_id": fid, "subject_id": source, "action": action, "object_id": target, "result": e["result"], "event_ids": [e["event_id"]], "event_time_mono_ns": e["event_time_mono_ns"], "text": f"{source} {action} {target}" + (f" ({o['bytes_count']} bytes)" if action in ["read", "write"] else ""), "version": 1, **(details or {})}
            return fid
        def edge(action, source, target):
            eid = stable("edge", [scope, e["event_id"], action])
            edges[eid] = {"edge_id": eid, "source": source, "target": target, "edge_type": action, "event_ids": [e["event_id"]], "result": e["result"], "event_time_mono_ns": e["event_time_mono_ns"], "version": 1}
            fact(action, source, target)
        proc = e["proc_uid"]
        if not proc:
            continue
        process = node(proc, "process")
        image_uid = proc + ":image:" + str(e["exec_seq"])
        subject = node(image_uid, "image", {"proc_uid": proc, "exec_seq": e["exec_seq"]}) if e["exec_seq"] is not None else process
        if kind == "process.fork" and o["creation_type"] == "process" and result == "created":
            target = node(o["child_proc_uid"], "process")
            edge("spawn", process, target)
        elif kind == "process.exec" and result == "executed" and not o["snapshot_source"]:
            if e["exec_seq"] is None or o["identity_uncertain"]:
                continue
            subject = node(image_uid, "image", {"proc_uid": proc, "exec_seq": e["exec_seq"], **o})
            edge("exec", process, subject)
            exe_file = o.get("exe_file")
            if exe_file and exe_file.get("file_uid"):
                target = node(exe_file["file_uid"], "file", exe_file)
                edge("exec", subject, target)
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
                source = node(owner + ":image:" + str(owner_seq), "image", {"proc_uid": owner, "exec_seq": owner_seq}) if owner_seq is not None else node(owner, "process")
                edge("connect", source, target)
        elif kind == "process.exit" and o.get("group_dead") is True:
            fact("exit", process, process)
    return {"entities": list(entities.values()), "facts": list(facts.values()), "edges": list(edges.values())}
