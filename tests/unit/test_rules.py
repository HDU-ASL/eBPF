import copy
import json
import random
from pathlib import Path
import pytest

from backend.app.detection.engine import RuleEngine
from backend.app.detection.config import DEFAULT
from backend.app.domain.projector import project
from tests.factory import Stream, fileobj

ROOT=Path(__file__).resolve().parents[2]
CASES=json.loads((ROOT/"tests/truth/fixture.v1.json").read_text())
CATALOG=json.loads((ROOT/"tests/fixtures/catalog.json").read_text())


@pytest.mark.parametrize("case",CASES,ids=lambda c:c["description"])
def test_independent_truth(case):
    events=[json.loads(l) for l in (ROOT/CATALOG[case["dataset_id"]]["path"]).read_text().splitlines()]
    result=RuleEngine().rebuild(events=events)
    assert sorted({a["category"] for a in result["alerts"]})==sorted(case["expected_categories"])
    if case["expected_access_state"]:
        assert result["alerts"][0]["access_state"]==case["expected_access_state"]
    for a in result["alerts"]:
        assert set(a["seed_event_ids"])<= {e["event_id"] for e in events}
        assert set(a["supporting_fact_ids"])<= {f["fact_id"] for f in result["facts"]}
        assert a["evidence_level"]=="candidate"
    doubled=events+copy.deepcopy(events);random.Random(42).shuffle(doubled)
    assert RuleEngine().rebuild(events=doubled)==result


def test_open_eof_and_failed_exec_no_content_or_exec_edges():
    s=Stream();s.exec(failed=True);s.io("open",rv=3);s.io("read",rv=0)
    result=project(s.events)
    assert {e["edge_type"] for e in result["edges"]}=={"open"}
    assert not any(f["action"]=="read" for f in result["facts"])


def test_cross_host_boot_space_never_join():
    s=Stream();s.exec();s.net()
    for field,new in [("host_id","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),("boot_id","bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),("data_space_id","other")]:
        events=copy.deepcopy(s.events);events[-1][field]=new
        assert not RuleEngine().rebuild(events=events)["alerts"]


def test_callback_current_never_becomes_owner():
    s=Stream();s.exec("p1");state=s.net("p2");state["proc_uid"]="p1"
    assert not RuleEngine().rebuild(events=s.events)["alerts"]
    graph=project(s.events)
    edge=next(e for e in graph["edges"] if e["edge_type"]=="connect")
    node=next(n for n in graph["entities"] if n["id"]==edge["source"])
    assert node["proc_uid"]=="p2"


def test_every_edge_has_endpoints_and_raw_reference():
    s=Stream();s.exec();s.fork("p1","p2");s.io();s.net()
    graph=project(s.events);nodes={n["id"] for n in graph["entities"]};ids={e["event_id"] for e in s.events}
    for edge in graph["edges"]:
        assert edge["source"] in nodes and edge["target"] in nodes
        assert set(edge["event_ids"]) <= ids


def test_exec_keeps_both_instance_image_and_executable_object_relations():
    stream = Stream()
    event = stream.exec(file=fileobj("exe-object", "/bin/sh", "9001"))
    graph = project(stream.events)
    nodes = {node["id"]: node for node in graph["entities"]}
    pairs = {(nodes[edge["source"]]["kind"], nodes[edge["target"]]["kind"]) for edge in graph["edges"]}
    assert pairs == {("process", "image"), ("image", "file")}
    assert len(graph["facts"]) == 2 and len(graph["edges"]) == 2
    assert all(edge["event_ids"] == [event["event_id"]] for edge in graph["edges"])


@pytest.mark.parametrize("kind", ["exec", "read", "write", "fork"])
def test_valid_missing_process_identity_does_not_break_partition(kind):
    from backend.app.domain.contracts import validate_event
    stream = Stream()
    event = stream.exec() if kind == "exec" else stream.fork("p1", "child") if kind == "fork" else stream.io(kind)
    event.update(proc_uid=None, exec_seq=None, image_resolution_status="image_unknown")
    validate_event(event)
    result = RuleEngine().rebuild(events=stream.events)
    assert result["alerts"] == []
    assert result["facts"] == []


def test_unknown_callback_process_keeps_known_connection_initiator_relation():
    from backend.app.domain.contracts import validate_event
    stream = Stream()
    stream.exec(when=1)
    event = stream.net(when=2)
    event.update(proc_uid=None, exec_seq=None, image_resolution_status="image_unknown")
    validate_event(event)
    result = RuleEngine().rebuild(events=stream.events)
    assert any(row["category"] == "reverse_shell" for row in result["alerts"])
    connect = [edge for edge in result["edges"] if edge["edge_type"] == "connect"]
    assert len(connect) == 1 and connect[0]["event_ids"] == [event["event_id"]]
    nodes = {node["id"]: node for node in result["entities"]}
    assert nodes[connect[0]["source"]]["proc_uid"] == "p1"
    assert all(node["entity_uid"] is not None for node in nodes.values())


@pytest.mark.parametrize("new_exec_observed", [False, True])
def test_agent_restart_scopes_image_sequence_and_backup_exemption(new_exec_observed):
    from backend.app.domain.contracts import validate_event
    stream = Stream()
    stream.exec(exe="/usr/sbin/lab-backup", service="backup", cwd="/opt/lab", when=1)
    epoch = "44444444-4444-4444-8444-444444444444"
    if new_exec_observed:
        stream.exec(exe="/bin/sh", when=2, seq=1)
    stream.io(when=3, seq=1)
    new_events = stream.events[1:]
    for sequence, event in enumerate(new_events, 1):
        event.update(agent_epoch=epoch, sequence=str(sequence), event_id=f"{stream.host}:{stream.boot}:{epoch}:{sequence}")
        validate_event(event)
    result = RuleEngine().rebuild(events=stream.events)
    assert any(row["category"] == "sensitive_file" for row in result["alerts"])
    images = [node for node in result["entities"] if node["kind"] == "image"]
    assert len(images) == 2 and {node["agent_epoch"] for node in images} == {stream.events[0]["agent_epoch"], epoch}
    old = next(node for node in images if node["agent_epoch"] != epoch)
    assert old["exe_path"] == "/usr/sbin/lab-backup"


def test_denied_paths_without_object_identity_do_not_overwrite_each_other():
    from backend.app.domain.contracts import validate_event
    stream = Stream()
    stream.exec(exe="/usr/bin/cat", when=1)
    attempted = []
    for when, path in [(2, "/opt/lab/private/demo.conf"), (3, "/opt/lab/private/other.conf")]:
        event = stream.io("open", path=path, rv=-13, when=when)
        for field in ["file_uid", "dev_major", "dev_minor", "inode", "mount_context"]:
            event["object"][field] = None
        validate_event(event)
        attempted.append(event["event_id"])
    config = copy.deepcopy(DEFAULT)
    config["sensitive_paths"].append("/opt/lab/private/other.conf")
    alerts = RuleEngine(config).rebuild(events=stream.events)["alerts"]
    assert len(alerts) == 2 and len({row["id"] for row in alerts}) == 2
    assert set(attempted) <= {event_id for row in alerts for event_id in row["seed_event_ids"]}
    assert all(row["access_state"] == "denied" for row in alerts)


def test_incomplete_file_identity_does_not_merge_reads_by_path():
    stream = Stream()
    stream.exec(exe="/usr/bin/cat", when=1)
    for file_uid, when in [("first-object", 2), ("second-object", 3)]:
        event = stream.io(file=file_uid, when=when)
        event["object"]["inode"] = None
    alerts = RuleEngine().rebuild(events=stream.events)["alerts"]
    assert len(alerts) == 2
    assert {tuple(row["object_ids"]) for row in alerts} == {("first-object",), ("second-object",)}


@pytest.mark.parametrize("uid,euid", [(1002, 1002), (1001, 0), (1001, None)])
def test_file_allowlist_uses_operation_identity_after_in_process_credential_change(uid, euid):
    stream = Stream()
    stream.exec(exe="/usr/sbin/lab-backup", service="backup", cwd="/opt/lab", when=1)
    event = stream.io(when=2)
    event.update(uid=uid, euid=euid)
    assert any(row["category"] == "sensitive_file" for row in RuleEngine().rebuild(events=stream.events)["alerts"])


@pytest.mark.parametrize("fork_uid", [1001, 1002])
def test_web_service_uid_is_the_worker_identity_at_fork(fork_uid):
    stream = Stream()
    stream.exec("worker", exe="/usr/bin/gunicorn", service="web", when=1)
    fork = stream.fork("worker", "child", when=2)
    fork.update(uid=fork_uid, euid=fork_uid)
    stream.exec("child", when=3)
    alerts = RuleEngine().rebuild(events=stream.events)["alerts"]
    assert any(row["category"] == "web_command" for row in alerts) is (fork_uid == 1001)


@pytest.mark.parametrize("exe,service", [("/usr/sbin/sshd", None), ("/usr/bin/gunicorn", "web")])
def test_public_root_connection_is_not_borrowed_by_spawned_shell(exe, service):
    stream = Stream()
    stream.exec("public", exe=exe, service=service, when=1)
    stream.net("public", when=2)
    stream.fork("public", "child", when=3)
    stream.exec("child", when=4)
    alerts = RuleEngine().rebuild(events=stream.events)["alerts"]
    assert not any(row["category"] == "reverse_shell" for row in alerts)
    assert any(row["category"] == "web_command" for row in alerts) is (service == "web")


@pytest.mark.parametrize("worker_at_fork", [False, True])
def test_web_worker_identity_is_resolved_at_branch_creation(worker_at_fork):
    s = Stream()
    worker = {"exe": "/usr/bin/gunicorn", "service": "web"}
    ordinary = {"exe": "/usr/bin/python3", "service": None}
    parent_image = s.exec("parent", when=1, **(worker if worker_at_fork else ordinary))
    fork = s.fork("parent", "child", when=2)
    s.exec("parent", seq=2, when=3, **(ordinary if worker_at_fork else worker))
    child = s.exec("child", when=4)
    result = RuleEngine().rebuild(events=s.events)
    alerts = [a for a in result["alerts"] if a["category"] == "web_command"]
    assert bool(alerts) is worker_at_fork
    if alerts:
        assert set(alerts[0]["seed_event_ids"]) == {parent_image["event_id"], fork["event_id"], child["event_id"]}


def test_web_helper_allowlist_keeps_service_identity_from_fork():
    s = Stream()
    s.exec("worker", exe="/usr/bin/gunicorn", service="web", when=1)
    s.fork("worker", "helper", when=2)
    s.exec("worker", exe="/usr/bin/python3", seq=2, when=3)
    s.exec("helper", exe="/usr/bin/convert", cwd="/opt/app",
           args=["convert", "input.png", "output.png"], when=4)
    assert not any(a["category"] == "web_command" for a in RuleEngine().rebuild(events=s.events)["alerts"])


@pytest.mark.parametrize("fork_seq", [None, 2])
def test_web_worker_image_gap_does_not_reuse_old_service(fork_seq):
    s = Stream()
    s.exec("parent", exe="/usr/bin/gunicorn", service="web", when=1)
    fork = s.fork("parent", "child", when=2)
    fork["exec_seq"] = fork_seq
    fork["image_resolution_status"] = "image_unknown" if fork_seq is None else "exec_observed"
    s.exec("child", when=3)
    assert not any(a["category"] == "web_command" for a in RuleEngine().rebuild(events=s.events)["alerts"])


def test_web_fork_and_later_exec_at_same_time_keep_event_order():
    s = Stream()
    worker = s.exec("parent", exe="/usr/bin/gunicorn", service="web", when=1)
    fork = s.fork("parent", "child", when=2)
    s.exec("parent", exe="/usr/bin/python3", seq=2, when=2)
    child = s.exec("child", when=3)
    alerts = [a for a in RuleEngine().rebuild(events=s.events)["alerts"] if a["category"] == "web_command"]
    assert len(alerts) == 1
    assert set(alerts[0]["seed_event_ids"]) == {worker["event_id"], fork["event_id"], child["event_id"]}


@pytest.mark.parametrize("read_seq", [None, 2])
def test_unknown_or_unseen_image_cannot_borrow_backup_allowlist(read_seq):
    stream = Stream()
    stream.exec(exe="/usr/sbin/lab-backup", service="backup", cwd="/opt/lab", when=1)
    event = stream.io(seq=read_seq, when=2)
    if read_seq is None:
        event["image_resolution_status"] = "image_unknown"
    alerts = RuleEngine().rebuild(events=stream.events)["alerts"]
    assert [row["category"] for row in alerts] == ["sensitive_file"]


def test_later_maintenance_image_does_not_allowlist_earlier_shell():
    stream = Stream()
    old = stream.exec(when=1)
    stream.exec(seq=2, service="maintenance", cwd="/opt/maintenance", when=2)
    stream.net(port=45679, owner_seq=1, when=3)
    alerts = RuleEngine().rebuild(events=stream.events)["alerts"]
    reverse = [row for row in alerts if row["category"] == "reverse_shell"]
    assert len(reverse) == 1 and old["event_id"] in reverse[0]["seed_event_ids"]


@pytest.mark.parametrize("public_at_fork", [False, True])
def test_task_branches_keep_public_root_boundary_from_fork_image(public_at_fork):
    from backend.app.detection.engine import Context
    stream = Stream()
    stream.exec("parent", exe="/usr/sbin/sshd" if public_at_fork else "/usr/bin/python3", task=not public_at_fork, when=1)
    stream.fork("parent", "left", when=2)
    stream.fork("parent", "right", when=3)
    stream.exec("parent", exe="/usr/bin/python3" if public_at_fork else "/usr/sbin/sshd", task=public_at_fork, seq=2, when=4)
    context = Context(stream.events, DEFAULT)
    assert (context.key("left", 5 * 10**9) == context.key("right", 5 * 10**9)) is (not public_at_fork)


@pytest.mark.parametrize("read_when,foreign_write", [(305.1, False), (7, True)])
def test_interpreter_read_is_bounded_and_foreign_overwrite_checked_until_read(read_when, foreign_write):
    stream = Stream()
    stream.exec(exe="/usr/bin/python3", task=True, when=1)
    stream.net(when=2)
    stream.io("write", file="script", path="/tmp/lab/a.py", inode="8001", when=3)
    stream.exec(exe="/usr/bin/python3", args=["/usr/bin/python3", "/tmp/lab/a.py"], seq=2, when=5)
    if foreign_write:
        stream.io("write", proc="foreign", file="script", path="/tmp/lab/a.py", inode="8001", when=6)
    stream.io("read", file="script", path="/tmp/lab/a.py", inode="8001", seq=2, when=read_when)
    assert not any(row["category"] == "download_execute" for row in RuleEngine().rebuild(events=stream.events)["alerts"])
