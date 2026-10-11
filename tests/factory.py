"""Synthetic observations only. Truth is maintained separately, never in events."""
import copy
import uuid

HOST = "11111111-1111-4111-8111-111111111111"
BOOT = "22222222-2222-4222-8222-222222222222"
EPOCH = "33333333-3333-4333-8333-333333333333"


class Stream:
    def __init__(self, host=HOST, boot=BOOT):
        self.host, self.boot, self.seq = host, boot, 0
        self.events = []

    def event(self, kind, proc="p1", when=None, payload=None, result=None, parent=None, exe_seq=1):
        self.seq += 1
        when = when if when is not None else self.seq
        operation = kind.split(".")[1].replace("exec_failed", "exec").replace("thread_exit", "exit").replace("state", "state")
        e = {"schema_version": 1, "event_id": f"{self.host}:{self.boot}:{EPOCH}:{self.seq}", "data_space_id": "replay-fixture", "data_origin": "replay", "source_origin": "synthetic", "host_id": self.host, "boot_id": self.boot, "agent_epoch": EPOCH, "sequence": str(self.seq), "event_time_mono_ns": str(int(when * 10**9)), "event_time_wall": f"2026-01-01T00:{int(when)//60:02d}:{int(when)%60:02d}Z", "event_type": kind, "proc_uid": proc, "exec_seq": exe_seq, "image_resolution_status": "exec_observed" if exe_seq is not None else "image_unknown", "tgid": 3201, "tid": 3201, "parent_proc_uid": parent, "uid": 1001, "euid": 1001, "operation": operation, "result": result or {"status": "executed"}, "object": payload or {}, "capture_quality": {"flags": [], "truncated": False, "errors": [], "coverage": "synthetic-scoped-sync-vfs"}}
        self.events.append(e)
        return e

    def exec(self, proc="p1", exe="/bin/sh", when=None, parent=None, seq=1, args=None, task=False, service=None, failed=False, file=None, cwd="/tmp/lab"):
        argv = args or [exe]
        payload = {"exe_path": exe, "exe_file": file, "argv": argv, "argv_bytes": sum(len(x.encode())+1 for x in argv), "argv_truncated": False, "leader_start_ns": "9007199254740993", "kernel_exec_id": seq, "old_pid": None, "identity_uncertain": False, "snapshot_source": False, "cwd": cwd, "service": service, "task_boundary": task}
        return self.event("process.exec_failed" if failed else "process.exec", proc, when, payload, {"status": "failed", "return_value": "-2", "errno": 2} if failed else {"status": "executed"}, parent, seq)

    def fork(self, parent, child, when=None, thread=False):
        return self.event("process.fork", parent, when, {"child_proc_uid": child, "child_tgid": 3202, "child_tid": 3202, "child_start_ns": "9007199254741993", "creation_type": "thread" if thread else "process"}, {"status": "thread_created" if thread else "created"})

    def io(self, kind="read", proc="p1", file="f1", path="/opt/lab/private/demo.conf", rv=64, when=None, inode="9007199254740997", flags=0, seq=1):
        o = fileobj(file, path, inode)
        if kind == "open":
            o.update(dirfd=-100, flags=flags, fd=rv if rv >= 0 else None)
        else:
            o.update(bytes_count=max(0, rv), synchronous=True)
        return self.event("file."+kind, proc, when, o, {"status": "succeeded" if rv >= 0 else "denied" if rv in [-13, -1] else "failed", "return_value": str(rv), "errno": None if rv >= 0 else -rv}, exe_seq=seq)

    def net(self, proc="p1", when=None, state="established", conn="c1", port=45678, owner_seq=1):
        o = {"connection_id": conn, "family": "AF_INET", "protocol": "TCP", "net_namespace": "net-1", "socket_generation": "1", "direction": "active", "dst_ip": "127.0.0.1", "dst_port": port, "owner_proc_uid": proc, "owner_exec_seq": owner_seq, "owner_quality": "initiation_mapping", "old_state": "SYN_SENT", "new_state": "ESTABLISHED" if state == "established" else "CLOSE" if state == "closed" else None}
        if state in ["pending", "failed", "succeeded"]:
            rv = -115 if state == "pending" else -111 if state == "failed" else 0
            return self.event("net.connect", proc, when, o, {"status": state, "return_value": str(rv), "errno": -rv if rv < 0 else None})
        return self.event("net.state", proc, when, o, {"status": state})


def fileobj(uid="f1", path="/tmp/lab/a", inode="8001"):
    return {"file_uid": uid, "path_raw": path, "path_display": path, "path_resolution": "kernel_open", "dev_major": 8, "dev_minor": 1, "inode": inode, "mount_context": "mount-1", "lifecycle_quality": "unconfirmed", "i_generation": None, "observed_write_generation": 0}


def batch(events, space=None, origin="replay", batch_id=None):
    events = copy.deepcopy(events)
    for e in events:
        if space:
            e["data_space_id"] = space
        e["data_origin"] = origin
        e["source_origin"] = "live" if origin == "live" else e["source_origin"]
    return {"batch_id": batch_id or str(uuid.uuid4()), "schema_version": 1, "agent_epoch": EPOCH, "events": events}
