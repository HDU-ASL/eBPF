"""Deterministic result-aware rules, scoped to entity relationships and event time."""
from collections import defaultdict
import hashlib
from pathlib import PurePosixPath

from backend.app.domain.projector import order, partition, project, stable
from backend.app.domain.contracts import canonical
from backend.app.detection.config import DEFAULT


def identity(file):
    if not file or not file.get("file_uid"):
        return None
    fields = [file.get(k) for k in ["file_uid", "mount_context", "dev_major", "dev_minor", "inode"]]
    return tuple(fields) if all(v is not None for v in fields) else None


class Context:
    def __init__(self, events, config):
        self.config = config
        self.images = defaultdict(list)
        self.parents = {}
        self.forks = {}
        for e in events:
            if not e["proc_uid"]:
                continue
            if e["event_type"] == "process.exec" and e["result"]["status"] == "executed" and not e["object"]["identity_uncertain"]:
                self.images[e["proc_uid"]].append(e)
            if e["event_type"] == "process.fork" and e["object"]["creation_type"] == "process":
                child = e["object"]["child_proc_uid"]
                self.parents[child] = e["proc_uid"]
                self.forks[child] = e

    def image(self, proc, time):
        rows = [e for e in self.images[proc] if int(e["event_time_mono_ns"]) <= time]
        return rows[-1] if rows else None

    def image_at_event(self, event):
        if event["exec_seq"] is None:
            return None
        rows = [e for e in self.images[event["proc_uid"]]
                if e["agent_epoch"] == event["agent_epoch"] and e["exec_seq"] == event["exec_seq"] and order(e) <= order(event)]
        return rows[-1] if rows else None

    def web(self, e, observation=None):
        actor = observation if observation is not None else e
        return bool(e and actor and any(e["object"]["exe_path"] == p["exe"] and actor["uid"] == p["uid"] and actor["euid"] == p["uid"] and e["object"]["service"] == p["service"] for p in self.config["web_services"]))

    def branch(self, proc, time):
        current = proc
        evidence = []
        for _ in range(self.config["max_ancestry_depth"]):
            f = self.forks.get(current)
            if not f or int(f["event_time_mono_ns"]) > time:
                break
            evidence.append(f["event_id"])
            parent = self.parents[current]
            # Service identity belongs to the image that created this branch.
            # A later exec in the parent must neither invent nor erase it.
            parent_image = self.image_at_event(f)
            if self.web(parent_image, observation=f):
                if time - int(f["event_time_mono_ns"]) <= self.config["windows"]["web_command"] * 10**9:
                    return current, parent, evidence + [parent_image["event_id"]]
                break
            if parent_image and parent_image["object"]["exe_path"] in self.config["public_roots"]:
                break
            current = parent
        return None

    def key(self, proc, time):
        if not proc:
            return None
        branch = self.branch(proc, time)
        if branch:
            return "web:" + branch[0]
        current = proc
        for _ in range(self.config["max_ancestry_depth"] + 1):
            # A observed short task boundary remains valid across exec images.
            if any(e["object"]["task_boundary"] and int(e["event_time_mono_ns"]) <= time for e in self.images[current]):
                return "task:" + current
            f = self.forks.get(current)
            if not f or int(f["event_time_mono_ns"]) > time:
                break
            parent = self.parents[current]
            image = self.image_at_event(f)
            if image and image["object"]["exe_path"] in self.config["public_roots"]:
                break
            current = parent
        # Shared long-running shell ancestors alone do not form a task.
        return "process:" + proc

    def related(self, a, b, time):
        if not a or not b:
            return False
        if a == b or self.key(a, time) == self.key(b, time):
            return True
        current = b
        for _ in range(self.config["max_ancestry_depth"]):
            f = self.forks.get(current)
            if not f or int(f["event_time_mono_ns"]) > time:
                return False
            parent = self.parents[current]
            image = self.image_at_event(f)
            if image and image["object"]["exe_path"] in self.config["public_roots"]:
                return False
            if parent == a:
                return True
            current = parent
        return False

    def allowed(self, category, proc, time, obj=None, net=None, service_image=None, image_event=None, observation=None):
        # An unknown observation image must not inherit an older approved
        # executable or an image that only appeared later in the same process.
        e = image_event
        if not e:
            return False
        actor = observation if observation is not None else e
        image = e["object"]
        role = service_image["object"].get("service") if service_image else image.get("service")
        for a in self.config["allowlists"]:
            if a["category"] != category or role != a["service"] or actor["uid"] != a["uid"] or actor["euid"] != a["uid"]:
                continue
            if a["exe"] and image["exe_path"] != a["exe"]:
                continue
            if a["cwd_prefix"] and not (image["cwd"] or "").startswith(a["cwd_prefix"]):
                continue
            if a["argv_prefix"] and image["argv"][:len(a["argv_prefix"])] != a["argv_prefix"]:
                continue
            if a["file_prefix"] and (not obj or not (obj.get("path_display") or "").startswith(a["file_prefix"])):
                continue
            if a["dst_ip"] and (not net or net["dst_ip"] != a["dst_ip"] or net["dst_port"] != a["dst_port"]):
                continue
            return True
        return False


class RuleEngine:
    def __init__(self, config=None):
        self.config = config or DEFAULT
        self.config_hash = hashlib.sha256(canonical(self.config)).hexdigest()
        self.events = {}
        self.last = None

    def on_event(self, event, context=None):
        self.events[(partition(event), event["event_id"])] = event
        self.last = self.rebuild()
        return self.last["alerts"]

    def expire(self, event_clock):
        horizon = self.config["correction_seconds"] * 10**9
        self.events = {k: e for k, e in self.events.items() if int(e["event_time_mono_ns"]) >= event_clock-horizon}

    def explain_match(self, candidate):
        return {k: candidate[k] for k in ["matched_conditions", "missing_conditions", "evidence_level"]}

    def rebuild(self, entity_keys=None, time_range=None, events=None):
        groups = defaultdict(list)
        for e in events if events is not None else self.events.values():
            groups[partition(e)].append(e)
        alerts, graph = [], {"entities": [], "facts": [], "edges": []}
        for scope, rows in sorted(groups.items()):
            rows = sorted({e["event_id"]: e for e in rows}.values(), key=order)
            projected = project(rows)
            for key in graph:
                graph[key] += projected[key]
            alerts += self._partition(scope, rows, projected)
        return {"alerts": sorted(alerts, key=lambda a: a["id"]), **graph}

    def _partition(self, scope, events, graph):
        ctx = Context(events, self.config)
        alerts = {}
        byid = {e["event_id"]: e for e in events}
        entities_by_id = {entity["id"]: entity for entity in graph["entities"]}
        execs = [e for e in events if e["event_type"] == "process.exec" and e["result"]["status"] == "executed" and not e["object"]["snapshot_source"] and not e["object"]["identity_uncertain"] and e["exec_seq"] is not None]
        nets = [e for e in events if e["event_type"] == "net.state" and e["result"]["status"] == "established" and e["object"]["new_state"] == "ESTABLISHED" and e["object"]["owner_quality"] == "initiation_mapping" and e["object"]["owner_proc_uid"]]
        def t(e): return int(e["event_time_mono_ns"])
        def emit(category, proc, objids, seeds, matched, missing, state=None, fragment=None):
            seeds = sorted(set(seeds), key=lambda x: order(byid[x]))
            time = max(t(byid[e]) for e in seeds)
            context_id = ctx.key(proc, time)
            aid = stable("alert", [scope, category, self.config["version"], context_id, objids, fragment or seeds[0]])
            seed_set = set(seeds)
            supporting_facts = [f for f in graph["facts"] if set(f["event_ids"]) <= seed_set]
            supporting_edges = [e for e in graph["edges"] if set(e["event_ids"]) <= seed_set]
            facts = [f["fact_id"] for f in supporting_facts]
            edges = [e["edge_id"] for e in supporting_edges]
            nodes = {node for f in supporting_facts for node in [f["subject_id"], f["object_id"]]} | {node for e in supporting_edges for node in [e["source"], e["target"]]}
            fingerprint = hashlib.sha256(canonical({"facts": sorted(supporting_facts, key=lambda f: f["fact_id"]), "edges": sorted(supporting_edges, key=lambda e: e["edge_id"]), "entities": [entities_by_id[node] for node in sorted(nodes)]})).hexdigest()
            gaps = set(missing)
            for eid in seeds:
                gaps.update(byid[eid]["capture_quality"]["flags"])
            alerts[aid] = {"id": aid, "rule_id": "DET-" + {"reverse_shell": "RS", "sensitive_file": "SF", "download_execute": "DX", "web_command": "WX"}[category]+"-01", "rule_version": self.config["version"], "algorithm_version": self.config["algorithm_version"], "service_profile_version": self.config["service_profile_version"], "allowlist_version": self.config["allowlist_version"], "category": category, "context_id": context_id, "subject_ids": [proc], "object_ids": objids, "seed_event_ids": seeds, "supporting_fact_ids": sorted(facts), "supporting_edge_ids": sorted(edges), "matched_conditions": matched, "missing_conditions": sorted(gaps), "severity": "high" if category != "sensitive_file" or state == "read_confirmed" else "medium", "evidence_level": "candidate", "capture_quality_summary": [byid[eid]["capture_quality"] for eid in seeds], "event_time_mono_ns": str(time), "access_state": state, "scope": list(scope)}
            alerts[aid].update(rule_config_sha256=self.config_hash, evidence_fingerprint=fingerprint)

        # Open/denied/content-read are separate states; EOF never creates read evidence.
        sensitive = defaultdict(list)
        for e in events:
            if e["event_type"] not in ["file.open", "file.read"]:
                continue
            o, p = e["object"], e["proc_uid"]
            if not p:
                continue
            if o.get("path_display") not in self.config["sensitive_paths"] and o.get("file_uid") not in self.config["sensitive_objects"]:
                continue
            if ctx.allowed("sensitive_file", p, t(e), o, image_event=ctx.image_at_event(e), observation=e):
                continue
            if e["event_type"] == "file.read" and (e["result"]["status"] != "succeeded" or o["bytes_count"] <= 0):
                continue
            # A pathname cannot substitute for an unavailable object identity.
            sensitive[(p, identity(o) or ("attempt", e["event_id"]), t(e)//(60*10**9))].append(e)
        for (p, _, segment), group in sensitive.items():
            reads = [e for e in group if e["event_type"] == "file.read"]
            success = [e for e in group if e["result"]["status"] == "succeeded"]
            denied = [e for e in group if e["result"]["status"] in ["denied", "failed"]]
            state = "read_confirmed" if reads else "opened" if success else "denied" if denied else "attempted"
            latest = group[-1]["object"]
            missing = [] if state == "read_confirmed" else ["content_read_unobserved"]
            if latest["lifecycle_quality"] != "confirmed": missing.append("lifecycle_unconfirmed")
            if not identity(latest):missing.append("file_identity_incomplete")
            if any(e["uid"] is None or e["euid"] is None for e in group):missing.append("subject_credentials_unobserved")
            images = [ctx.image_at_event(e) for e in group]
            if any(image is None for image in images):missing.append("image_identity_unobserved")
            seeds = [e["event_id"] for e in group] + [image["event_id"] for image in images if image is not None]
            fragment = str(segment) if identity(latest) else group[0]["event_id"]
            emit("sensitive_file", p, [latest.get("file_uid") or "path-attempt:" + group[0]["event_id"]], seeds, ["sensitive_target", "unexpected_subject", state], missing, state, fragment)

        # Three P0 orderings; connection owner image is fixed at initiation.
        for shell in execs:
            if shell["object"]["exe_path"] not in self.config["shells"]:
                continue
            for net in nets:
                owner = net["object"]["owner_proc_uid"]
                time = max(t(shell), t(net))
                if abs(t(shell)-t(net)) > self.config["windows"]["reverse_shell"] * 10**9 or not ctx.related(owner, shell["proc_uid"], time):
                    continue
                if ctx.allowed("reverse_shell", shell["proc_uid"], time, net=net["object"], image_event=shell):
                    continue
                relation = [e["event_id"] for e in ctx.forks.values() if t(e) <= time and ctx.related(owner, e["object"]["child_proc_uid"], time) and ctx.related(e["object"]["child_proc_uid"], shell["proc_uid"], time)]
                emit("reverse_shell", shell["proc_uid"], [net["object"]["connection_id"]], [shell["event_id"], net["event_id"]] + relation, ["shell_executed", "active_tcp_established", "entity_relationship"], ["FD_LINK_UNAVAILABLE", "command_exchange_unobserved"], fragment=shell["event_id"])

        writes = [e for e in events if e["event_type"] == "file.write" and e["result"]["status"] == "succeeded" and e["object"]["bytes_count"] > 0 and identity(e["object"])]
        for execution in execs:
            proc, when, o = execution["proc_uid"], t(execution), execution["object"]
            paths = [(o.get("exe_file"), execution, False)] if identity(o.get("exe_file")) else []
            if o["exe_path"] in self.config["interpreters"]:
                for read in events:
                    if read["proc_uid"] == proc and read["event_type"] == "file.read" and read["exec_seq"] == execution["exec_seq"] and read["object"]["bytes_count"] > 0 and order(read) >= order(execution) and 0 <= t(read) - when <= self.config["windows"]["download_execute"] * 10**9 and read["object"].get("path_display") in o["argv"][1:]:
                        paths.append((read["object"], read, True))
            for file, obj_event, script in paths:
                observed_until = t(obj_event) if script else when
                for write in writes:
                    if identity(write["object"]) != identity(file) or not 0 < when-t(write) <= self.config["windows"]["download_execute"] * 10**9:
                        continue
                    key = ctx.key(proc, when)
                    if ctx.key(write["proc_uid"], t(write)) != key:
                        continue
                    overwritten = any(t(write) < t(e) <= observed_until and identity(e["object"]) == identity(file) and ctx.key(e["proc_uid"], t(e)) != key for e in writes)
                    truncated = any(e["event_type"] == "file.open" and e["result"]["status"] == "succeeded" and e["object"]["flags"] & 512 and identity(e["object"]) == identity(file) and t(write) < t(e) <= observed_until for e in events)
                    if overwritten or truncated:
                        continue
                    candidates = [n for n in nets if ctx.key(n["object"]["owner_proc_uid"], t(n)) == key and abs(t(n)-when) <= self.config["windows"]["download_execute"] * 10**9]
                    if not candidates:
                        continue
                    net = candidates[0]
                    risk = (file.get("path_display") or "").startswith("/tmp/") or ctx.branch(proc, when) or net["object"]["dst_port"] not in [443, 45680]
                    if not risk or ctx.allowed("download_execute", proc, when, file, net["object"], image_event=execution):
                        continue
                    seeds = [write["event_id"], execution["event_id"], net["event_id"], obj_event["event_id"]]
                    seeds += [f["event_id"] for child, f in ctx.forks.items() if ctx.key(child, when) == key]
                    emit("download_execute", proc, [file["file_uid"]], seeds, ["same_observation_key", "write_before_execute", "task_bound_outbound", "risk_context", "interpreter_object_read" if script else "observed_executable_object"], ["network_content_origin_unproven"] + (["lifecycle_unconfirmed"] if file["lifecycle_quality"] != "confirmed" else []), fragment=execution["event_id"])

        for e in execs:
            branch = ctx.branch(e["proc_uid"], t(e))
            if not branch:
                continue
            root, worker, relations = branch
            if ctx.allowed("web_command", e["proc_uid"], t(e),
                           service_image=ctx.image_at_event(ctx.forks[root]), image_event=e):
                continue
            # All unexpected command images in new branches are reviewed, not worker itself.
            emit("web_command", e["proc_uid"], [], [e["event_id"]]+relations, ["actual_worker_identity", "new_spawned_branch", "unexpected_command"], ["HTTP_ENTRY_UNOBSERVED", "persistent_webshell_unproven"], fragment=root)
        return list(alerts.values())
