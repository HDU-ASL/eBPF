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
