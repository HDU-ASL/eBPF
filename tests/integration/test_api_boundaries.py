"""Authentication admission and query validation use actual API/PostgreSQL."""
import base64
import hashlib
import json
import uuid
import copy
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi import HTTPException
from backend.app.api import main
from backend.app.api.auth_limits import LoginLimits
from backend.app.db import Session
from backend.app.domain.models import User,Host,RuleVersion
from backend.app.detection.config import DEFAULT
from backend.app.security import lock
from sqlalchemy import select,delete
from backend.app.ingest import ingest
from backend.app.security import hash_password
from tests.factory import Stream,batch,fileobj


@pytest.fixture(autouse=True)
def isolated_login_admission(monkeypatch):
    monkeypatch.setattr(main,"login_limits",LoginLimits())


def cursor(identity,filters=None):
    binding=hashlib.sha256(json.dumps(filters or {},sort_keys=True).encode()).hexdigest()[:16]
    return base64.urlsafe_b64encode(json.dumps({"q":binding,"id":identity}).encode()).decode()


def test_login_rejects_cross_site_simple_content_type(client):
    response=client.post("/api/v1/auth/session",content=json.dumps({"username":"fixture","password":"fixture-only"}),headers={"Content-Type":"text/plain","Origin":"https://fixture.invalid"})
    assert response.status_code==415 and response.json()["error"]["code"]=="json_content_type_required"
    assert "set-cookie" not in response.headers


@pytest.mark.parametrize("username",[None,{},"","x"*121,"\u0000","\ud800"])
def test_login_input_types_are_rejected_without_database_errors(client,username):
    # ASCII escapes keep even the deliberately invalid Unicode on the wire.
    response=client.post("/api/v1/auth/session",content=json.dumps({"username":username,"password":"fixture-only"}),headers={"Content-Type":"application/json"})
    expected="invalid_json" if username=="\u0000" or username=="\ud800" else "login_parameters_invalid"
    assert response.status_code==422 and response.json()["error"]["code"]==expected


def test_login_client_limit_cannot_be_bypassed_by_random_usernames(client):
    prefix=uuid.uuid4().hex
    for index in range(30):
        response=client.post("/api/v1/auth/session",json={"username":prefix+str(index),"password":"fixture-only"})
        assert response.status_code==401
    for index in range(30,60):
        response=client.post("/api/v1/auth/session",json={"username":prefix+str(index),"password":"fixture-only"})
        assert response.status_code==429
    assert len(main.login_limits.buckets)==31


def test_login_admission_capacity_retains_protection_until_expiry():
    limits=LoginLimits(max_buckets=4)
    limits.admit("client-a","account-a",now=0)
    limits.admit("client-b","account-b",now=0)
    with pytest.raises(HTTPException) as error:limits.admit("client-c","account-c",now=1)
    assert error.value.detail=="login_capacity_limited" and len(limits.buckets)==4
    for _ in range(4):limits.admit("client-a","account-a",now=2)
    with pytest.raises(HTTPException) as error:limits.admit("client-a","account-a",now=3)
    assert error.value.detail=="login_rate_limited"
    limits.admit("client-c","account-c",now=63)
    assert len(limits.buckets)==2


def test_json_login_retains_cookie_auth_and_logout(client,monkeypatch):
    monkeypatch.setenv("COOKIE_SECURE","true")
    username="login-fixture-"+uuid.uuid4().hex
    password="Fixture-only-long-passphrase"
    with Session.begin() as s:s.add(User(username=username,password_hash=hash_password(password),role="viewer"))
    response=client.post("/api/v1/auth/session",json={"username":username,"password":password})
    assert response.status_code==200
    flags=response.headers.get("set-cookie","").lower()
    correct_flags=all(value in flags for value in ["httponly","secure","samesite=strict"])
    assert correct_flags
    assert client.get("/api/v1/auth/session").json()["username"]==username
    assert client.delete("/api/v1/auth/session").status_code==200
    assert client.get("/api/v1/auth/session").status_code==401


@pytest.mark.parametrize("identity",[None,0,{},[],True,"\u0000","\ud800","x"*37])
def test_cursor_id_types_are_422_not_database_503(client,actors,identity):
    response=client.get("/api/v1/hosts",params={"cursor":cursor(identity)},headers=actors["viewer"])
    assert response.status_code==422 and response.json()["error"]["code"]=="cursor_invalid"


def test_cursor_success_and_filter_binding_remain_valid(client,actors):
    with Session.begin() as s:s.add_all([Host(name="cursor-fixture-a"),Host(name="cursor-fixture-b")])
    first=client.get("/api/v1/hosts",params={"limit":1},headers=actors["viewer"]).json()
    assert first["next_cursor"]
    second=client.get("/api/v1/hosts",params={"limit":1,"cursor":first["next_cursor"]},headers=actors["viewer"])
    assert second.status_code==200 and second.json()["items"][0]["id"]!=first["items"][0]["id"]
    assert client.get("/api/v1/events",params={"cursor":first["next_cursor"]},headers=actors["viewer"]).status_code==422


def test_object_filter_includes_executed_file_identity(client,actors):
    stream=Stream();stream.io("write",file="executed-object",path="/tmp/lab/item",inode="8001",when=1)
    stream.exec(exe="/tmp/lab/item",file=fileobj("executed-object","/tmp/lab/item","8001"),when=2)
    stream.io("open",file="unrelated-object",path="/tmp/lab/other",inode="8002",when=3)
    space="replay-"+uuid.uuid4().hex
    with Session.begin() as s:ingest(s,batch(stream.events,space=space),space,replay=True)
    response=client.get("/api/v1/events",params={"space":space,"object_id":"executed-object"},headers=actors["viewer"])
    assert response.status_code==200
    assert {event["event_type"] for event in response.json()["items"]}=={"file.write","process.exec"}


def test_reversed_event_time_bounds_are_invalid(client,actors):
    response=client.get("/api/v1/events",params={"start_ns":"20","end_ns":"10"},headers=actors["viewer"])
    assert response.status_code==422 and response.json()["error"]["code"]=="time_bounds_invalid"


@pytest.mark.parametrize("depth",[65,5000])
def test_deep_json_is_rejected_with_bounded_error_before_auth(client,depth):
    body=b'{"nested":'*depth+b'0'+b'}'*depth
    assert len(body)<524288
    response=client.post("/api/v1/auth/session",content=body,headers={"Content-Type":"application/json"})
    assert response.status_code==422 and response.json()["error"]["code"]=="json_nesting_exceeded"
    assert response.json()["error"]["request_id"]


def test_nonstandard_nan_json_is_rejected_before_auth(client):
    response=client.post("/api/v1/auth/session",content=b'{"username":"fixture","password":"fixture-only","unused":NaN}',headers={"Content-Type":"application/json"})
    assert response.status_code==422 and response.json()["error"]["code"]=="invalid_json"


@pytest.fixture
def rule_versions():
    rule_id="CAS-"+uuid.uuid4().hex
    ids=[rule_id+":"+str(n) for n in [1,2,3]]
    config=copy.deepcopy(DEFAULT)
    regression={"status":"pass","config_hash":hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()}
    with Session.begin() as s:
        for number,identity in enumerate(ids,1):s.add(RuleVersion(id=identity,rule_id=rule_id,version=number,config=config,active=number==1,regression=regression))
    try:yield rule_id,ids
    finally:
        with Session.begin() as s:s.execute(delete(RuleVersion).where(RuleVersion.id.in_(ids)))


def test_rule_activation_compare_and_swap_preserves_user_change(client,actors,rule_versions):
    rule_id,ids=rule_versions
    def activate(target,expected):return client.post("/api/v1/rule-versions/"+target+"/activate",headers=actors["admin"],json={"reason":"fixture controlled activation","expected_active_version_id":expected})
    assert activate(ids[1],ids[0]).status_code==200
    conflict=activate(ids[2],ids[0])
    assert conflict.status_code==409 and conflict.json()["error"]["code"]=="active_rule_version_conflict"
    with Session() as s:assert list(s.scalars(select(RuleVersion.id).where(RuleVersion.rule_id==rule_id,RuleVersion.active.is_(True))))==[ids[1]]
    assert activate(ids[0],ids[1]).status_code==200
    # Existing UI callers omit the optional precondition and remain compatible.
    assert client.post("/api/v1/rule-versions/"+ids[2]+"/activate",headers=actors["admin"],json={"reason":"fixture UI-compatible activation"}).status_code==200


def test_concurrent_rule_activation_has_one_cas_winner(client,actors,rule_versions):
    rule_id,ids=rule_versions
    def activate(identity):return client.post("/api/v1/rule-versions/"+identity+"/activate",headers=actors["admin"],json={"reason":"fixture concurrent activation","expected_active_version_id":ids[0]}).status_code
    with ThreadPoolExecutor(max_workers=2) as pool:statuses=list(pool.map(activate,ids[1:]))
    assert sorted(statuses)==[200,409]
    with Session() as s:assert len(list(s.scalars(select(RuleVersion.id).where(RuleVersion.rule_id==rule_id,RuleVersion.active.is_(True)))))==1


def test_activation_refreshes_target_after_waiting_for_rule_lock(client,actors,rule_versions,monkeypatch):
    rule_id,ids=rule_versions;entered=threading.Event();original=main.lock
    def observed(s,key):
        if key=="rule:"+rule_id:entered.set()
        return original(s,key)
    monkeypatch.setattr(main,"lock",observed)
    locker=Session();transaction=locker.begin()
    with ThreadPoolExecutor(max_workers=1) as pool:
        try:
            lock(locker,"rule:"+rule_id)
            future=pool.submit(client.post,"/api/v1/rule-versions/"+ids[0]+"/activate",headers=actors["admin"],json={"reason":"fixture restore after competing change","expected_active_version_id":ids[1]})
            assert entered.wait(2)
            locker.get(RuleVersion,ids[0]).active=False
            locker.get(RuleVersion,ids[1]).active=True
            transaction.commit()
        finally:
            if transaction.is_active:transaction.rollback()
            locker.close()
        assert future.result(timeout=3).status_code==200
    with Session() as s:assert list(s.scalars(select(RuleVersion.id).where(RuleVersion.rule_id==rule_id,RuleVersion.active.is_(True))))==[ids[0]]


@pytest.mark.parametrize("invalid",[None,True,{},""])
def test_rule_activation_cas_precondition_is_typed(client,actors,rule_versions,invalid):
    _,ids=rule_versions
    response=client.post("/api/v1/rule-versions/"+ids[1]+"/activate",headers=actors["admin"],json={"reason":"fixture","expected_active_version_id":invalid})
    assert response.status_code==422 and response.json()["error"]["code"]=="expected_active_version_invalid"
