import base64
import hashlib
import json
import os
import secrets
import time
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select, text,or_
from sqlalchemy.exc import SQLAlchemyError
from starlette.middleware.base import BaseHTTPMiddleware

from backend.app.db import Session, engine
from backend.app.domain.models import *
from backend.app.domain.contracts import EVENT_SCHEMA, BATCH_SCHEMA
from backend.app.security import check_password, digest, user, host, lock, token
from backend.app.ingest import ingest
from backend.app.api.auth_limits import LoginLimits
from backend.app.json_bounds import loads as load_json,JSONNestingError
from backend.app import ssh_connections

app = FastAPI(title="Linux Host Evidence API", version="0.1.0")
app.include_router(ssh_connections.router)
app.add_event_handler("shutdown", lambda: ssh_connections.manager.close_all())
login_limits = LoginLimits()


class BoundsMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        request.state.request_id = str(uuid.uuid4())
        if request.method in ["POST","PUT","PATCH"]:
            size = 0
            chunks = []
            async for chunk in request.stream():
                size += len(chunk)
                if size > 524288:
                    return error(request, 413, "request_too_large")
                chunks.append(chunk)
            request._body = b"".join(chunks)
            if request._body:
                try:
                    body=load_json(request._body)
                    if not isinstance(body,dict):return error(request,422,"json_object_required")
                except JSONNestingError:return error(request,422,"json_nesting_exceeded")
                except (ValueError,UnicodeDecodeError):return error(request,422,"invalid_json")
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response


app.add_middleware(BoundsMiddleware)


def error(request, status, code, details=None):
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": code.replace("_", " "), "request_id": getattr(request.state, "request_id", "unknown"), "details": details}})


@app.exception_handler(HTTPException)
async def http_error(request, exc):
    if isinstance(exc.detail, dict):
        return error(request, exc.status_code, exc.detail["code"], exc.detail.get("details"))
    return error(request, exc.status_code, str(exc.detail))


@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    return error(request, 422, "request_invalid", [{"loc": e["loc"], "type": e["type"]} for e in exc.errors()])


@app.exception_handler(SQLAlchemyError)
async def db_error(request, exc):
    # Never return database connection strings or exception repr with parameters.
    return error(request, 503, "database_unavailable")

@app.exception_handler(json.JSONDecodeError)
async def json_error(request,exc):
    return error(request,422,"invalid_json")


@app.get("/api/v1/healthz")
def health():
    return {"status": "alive", "version": "0.1.0"}


@app.get("/api/v1/readyz")
@app.get("/readyz")
def ready():
    with engine.connect() as c:
        revision = c.execute(text("SELECT version_num FROM alembic_version")).scalar()
        if revision != "0004":
            raise HTTPException(503, "migration_required")
    return {"status": "ready", "migration": revision}


@app.post("/api/v1/auth/session")
async def login(request: Request):
    if request.headers.get("content-type","").split(";",1)[0].strip().lower()!="application/json":
        raise HTTPException(415,"json_content_type_required")
    body = await request.json()
    username=body.get("username");password=body.get("password")
    if not isinstance(username,str) or not 1<=len(username)<=120 or not isinstance(password,str) or not 1<=len(password)<=4096:
        raise HTTPException(422,"login_parameters_invalid")
    try:
        username.encode("utf-8");password.encode("utf-8")
        if any(ord(c)<32 or ord(c)==127 for c in username):raise ValueError()
    except ValueError:raise HTTPException(422,"login_parameters_invalid")
    login_limits.admit(request.client.host if request.client else "unknown",username)
    with Session.begin() as s:
        actor = s.scalar(select(User).where(User.username == username))
        if not actor or actor.disabled or not check_password(password, actor.password_hash):
            raise HTTPException(401, "login_failed")
        raw = secrets.token_urlsafe(32)
        s.add(UserSession(id=digest(raw), user_id=actor.id, expires_at=time.time_ns() + 8 * 3600 * 10**9))
        response = JSONResponse({"role": actor.role, "username": actor.username, "expires_in": 28800})
        response.set_cookie("hostsec_session", raw, httponly=True, secure=os.getenv("COOKIE_SECURE", "true") == "true", samesite="strict", max_age=28800)
        return response


@app.delete("/api/v1/auth/session")
def logout(request: Request):
    from backend.app.security import token
    with Session.begin() as s:
        old = s.get(UserSession, digest(token(request)))
        if old:
            s.delete(old)
    ssh_connections.manager.close_auth(digest(token(request)))
    response = JSONResponse({"status": "logged_out"})
    response.delete_cookie("hostsec_session")
    return response


@app.get("/api/v1/auth/session")
def whoami(request: Request):
    with Session() as s:
        actor = user(request, s)
        return {"username": actor.username, "role": actor.role}


@app.post("/api/v1/admin/hosts")
async def register(request: Request):
    body = await request.json()
    name = str(body.get("name", "")).strip()[:120]
    if not name:
        raise HTTPException(422, "name_required")
    with Session.begin() as s:
        actor = user(request, s, "admin")
        row = Host(name=name)
        s.add(row)
        s.flush()
        raw = secrets.token_urlsafe(48)
        s.add(HostCredential(id=digest(raw), host_id=row.id))
        s.add(AuditLog(user_id=actor.id, action="register_host", payload={"host_id": row.id}))
        return {"host_id": row.id, "credential": raw, "shown_once": True}


@app.post("/api/v1/admin/hosts/{host_id}/revoke")
def revoke(host_id: str, request: Request):
    with Session.begin() as s:
        actor = user(request, s, "admin")
        lock(s, "host-credentials:" + host_id)
        for record in s.scalars(select(HostCredential).where(HostCredential.host_id == host_id)):
            record.revoked = True
        s.add(AuditLog(user_id=actor.id, action="revoke_host", payload={"host_id": host_id}))
    return {"status": "revoked"}


@app.post("/api/v1/agent/events/batch")
async def agent_events(request: Request):
    try:
        body = await request.json()
    except ValueError as e:
        raise HTTPException(422, "invalid_json") from e
    with Session.begin() as s:
        identity = host(request, s)
        ack = ingest(s, body, "live", registered_host=identity)
    # Context manager commits before this response can be emitted.
    return ack


@app.post("/api/v1/agent/heartbeat")
async def heartbeat(request: Request):
    body = await request.json()
    if len(json.dumps(body)) > 16384 or set(body) - {"mode", "capabilities", "counters", "missing_intervals", "agent_version", "environment"}:
        raise HTTPException(422, "heartbeat_invalid")
    if body.get("mode") != "live":
        raise HTTPException(422, "live_heartbeat_required")
    with Session.begin() as s:
        identity = host(request, s)
        row = s.get(Host, identity)
        row.heartbeat = body
        row.last_seen = time.time_ns()
    return {"status": "persisted"}


def paged(s, query, model, cursor, limit, filters):
    if not 1 <= limit <= 100:
        raise HTTPException(422, "page_limit_invalid")
    binding = hashlib.sha256(json.dumps(filters, sort_keys=True).encode()).hexdigest()[:16]
    if cursor:
        try:
            if len(cursor)>1024:raise ValueError()
            decoded = json.loads(base64.b64decode(cursor,altchars=b"-_",validate=True).decode())
            if not isinstance(decoded,dict) or set(decoded)!={"q","id"} or decoded["q"] != binding:
                raise ValueError()
            identity=decoded["id"]
            if not isinstance(identity,str) or not 1<=len(identity)<=model.id.type.length or any(ord(c)<32 or ord(c)==127 for c in identity):raise ValueError()
            identity.encode("utf-8")
            query = query.where(model.id > decoded["id"])
        except (ValueError, KeyError, TypeError):
            raise HTTPException(422, "cursor_invalid")
    rows = list(s.scalars(query.order_by(model.id).limit(limit + 1)))
    more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = base64.urlsafe_b64encode(json.dumps({"q": binding, "id": rows[-1].id}).encode()).decode() if more else None
    return rows, {"next_cursor": next_cursor, "truncated": more, "applied_filters": filters}


@app.get("/api/v1/hosts")
def hosts(request: Request, cursor: str | None = None, limit: int = 50):
    with Session() as s:
        actor = user(request, s)
        rows, paging = paged(s, select(Host), Host, cursor, limit, {})
        profiles = {p.host_id: p for p in s.scalars(select(SSHHost).where(SSHHost.host_id.in_([h.id for h in rows])))} if rows else {}
        saved_ids = set(s.scalars(select(SSHSavedCredential.host_id).where(SSHSavedCredential.owner_id == actor.id, SSHSavedCredential.host_id.in_([h.id for h in rows])))) if rows else set()
        # SSH availability and Agent health are independent observations.
        connected = ssh_connections.manager.connected_host_ids(actor.id, digest(token(request)))
        items = []
        for h in rows:
            profile = profiles.get(h.id)
            ssh = {"address": profile.address, "port": profile.port, "username": profile.username, "fingerprint": profile.fingerprint, "connected": h.id in connected, "credential_saved": h.id in saved_ids} if profile else None
            items.append({"id": h.id, "name": h.name, "last_seen": str(h.last_seen), "mode": h.heartbeat.get("mode", "not_reported"), "status": "offline" if time.time_ns() - int(h.last_seen) > 30 * 10**9 else "degraded" if h.heartbeat.get("missing_intervals") else "collecting", "health": h.heartbeat, "ssh": ssh})
        return {"items": items, **paging}


@app.get("/api/v1/detection-tasks")
def detection_tasks(request: Request, space: str = "live", host_id: str | None = None, status: str | None = None, cursor: str | None = None, limit: int = 50):
    if status and status not in ["queued", "retry_wait", "blocked", "succeeded"]:
        raise HTTPException(422, "detection_task_status_invalid")
    filters = {"space": space, "host_id": host_id, "status": status}
    with Session() as s:
        user(request, s, "admin")
        q = select(DetectionTask).where(DetectionTask.partition["space"].as_string() == space)
        if host_id:
            q = q.where(DetectionTask.partition["host"].as_string() == host_id)
        if status:
            q = q.where(DetectionTask.status == status)
        rows, paging = paged(s, q, DetectionTask, cursor, limit, filters)
        return {"items": [{"id": row.id, "partition": row.partition, "status": row.status, "attempts": row.attempts, "retry_after": str(row.retry_after), "error_code": row.error_code, "event_count": len(row.event_ids)} for row in rows], **paging}


@app.post("/api/v1/detection-tasks/{task_id}/retry")
async def retry_detection_task(task_id: str, request: Request):
    body = await request.json()
    reason = body.get("reason")
    if set(body) != {"reason"} or not isinstance(reason, str) or not 1 <= len(reason.strip()) <= 2048:
        raise HTTPException(422, "retry_reason_required")
    with Session.begin() as s:
        actor = user(request, s, "admin")
        row = s.scalar(select(DetectionTask).where(DetectionTask.id == task_id).with_for_update())
        if not row:
            raise HTTPException(404, "detection_task_not_found")
        if row.status not in ["blocked", "retry_wait"]:
            raise HTTPException(409, "detection_task_not_retryable")
        s.add(AuditLog(user_id=actor.id, action="retry_detection_task", payload={"task_id": row.id, "partition": row.partition, "prior_status": row.status, "prior_error_code": row.error_code, "prior_attempts": row.attempts, "reason": reason.strip()}))
        row.status = "queued"; row.attempts = 0; row.retry_after = 0; row.error_code = None
        return {"id": row.id, "status": row.status}


@app.get("/api/v1/events")
def events(request: Request, space: str = "live", host_id: str | None = None, proc_uid: str | None = None, event_type: str | None = None, result: str | None = None, event_id: str | None = None, object_id: str | None = None, start_ns: str | None = None, end_ns: str | None = None, cursor: str | None = None, limit: int = 50):
    filters = {"space": space, "host_id": host_id, "proc_uid": proc_uid, "event_type": event_type, "result": result, "event_id": event_id, "object_id": object_id, "start_ns": start_ns, "end_ns": end_ns}
    with Session() as s:
        user(request, s)
        q = select(EventRow).where(EventRow.space == space)
        for col, value in [(EventRow.host_id, host_id), (EventRow.proc_uid, proc_uid), (EventRow.event_type, event_type), (EventRow.event_id, event_id)]:
            if value:
                q = q.where(col == value)
        if result:
            q = q.where(EventRow.payload["result"]["status"].as_string() == result)
        if object_id:
            from sqlalchemy import or_
            q = q.where(or_(EventRow.payload["object"]["file_uid"].as_string() == object_id, EventRow.payload["object"]["connection_id"].as_string() == object_id,EventRow.payload["object"]["exe_file"]["file_uid"].as_string()==object_id))
        for value, lower in [(start_ns, True), (end_ns, False)]:
            if value:
                if not value.isdecimal() or len(value) > 20:
                    raise HTTPException(422, "time_invalid")
                q = q.where(EventRow.mono_ns >= int(value) if lower else EventRow.mono_ns <= int(value))
        if start_ns and end_ns and int(start_ns)>int(end_ns):raise HTTPException(422,"time_bounds_invalid")
        rows, paging = paged(s, q, EventRow, cursor, limit, filters)
        return {"items": [{**r.payload, "ingested_at": str(r.ingested_at), "late": r.late, "evaluated": r.evaluated} for r in rows], **paging}


@app.get("/api/v1/alerts")
def alerts(request: Request, space: str = "live", host_id: str | None=None, category: str | None = None, status: str | None = None, severity: str | None = None, evidence_level: str | None = None, match_status: str = "matched", cursor: str | None = None, limit: int = 50):
    if match_status not in ["matched", "invalidated", "all"]:
        raise HTTPException(422, "alert_match_status_invalid")
    filters = dict(space=space,host_id=host_id, category=category, status=status, severity=severity, evidence_level=evidence_level, match_status=match_status)
    with Session() as s:
        user(request, s)
        q = select(Alert).where(Alert.space == space)
        if match_status == "matched":
            q = q.where(or_(Alert.payload["match_status"].as_string().is_(None), Alert.payload["match_status"].as_string() == "matched"))
        elif match_status == "invalidated":
            q = q.where(Alert.payload["match_status"].as_string() == "invalidated")
        for col, value in [(Alert.category, category), (Alert.status, status),(Alert.host_id,host_id)]:
            if value:
                q = q.where(col == value)
        for key, value in [("severity", severity), ("evidence_level", evidence_level)]:
            if value:
                q = q.where(Alert.payload[key].as_string() == value)
        rows, paging = paged(s, q, Alert, cursor, limit, filters)
        return {"items": [alert_view(r) for r in rows], **paging}


def alert_view(r):
    return {**r.payload, "match_status": r.payload.get("match_status", "matched"), "id": r.id, "space": r.space, "host_id": r.host_id, "boot_id": r.boot_id, "incident_id": r.incident_id, "status": r.status, "review_version": r.review_version, "evidence_version": r.evidence_version, "hits": r.hits}


@app.get("/api/v1/alerts/{alert_id}")
def alert_detail(alert_id: str, request: Request):
    with Session() as s:
        user(request, s)
        row = s.get(Alert, alert_id)
        if not row:
            raise HTTPException(404, "alert_not_found")
        result = alert_view(row)
        ids = row.payload["supporting_fact_ids"]
        result["facts"] = [r.payload for r in s.scalars(select(Fact).where(Fact.id.in_(ids)))]
        result["analyses"] = [{"id": j.id, "status": j.status, "snapshot_id": j.snapshot_id} for j in s.scalars(select(AnalysisJob).where(AnalysisJob.alert_id == row.id))]
        return result


@app.get("/api/v1/incidents/{incident_id}/graph")
def graph(incident_id: str, request: Request, max_nodes: int = 100, hops: int = 2):
    if not 1 <= max_nodes <= 200 or not 0 <= hops <= 2:
        raise HTTPException(422, "graph_bounds_invalid")
    with Session() as s:
        user(request, s)
        incident = s.get(Incident, incident_id)
        if not incident:
            raise HTTPException(404, "incident_not_found")
        alerts = list(s.scalars(select(Alert).where(Alert.incident_id == incident_id)))
        eids = {eid for a in alerts for eid in a.payload["supporting_edge_ids"]}
        seed_edges=list(s.scalars(select(Edge).where(Edge.id.in_(eids),Edge.space==incident.space).order_by(Edge.id).limit(1001)))
        edges={e.id:e for e in seed_edges[:1000]};seeds={n for e in edges.values() for n in [e.source,e.target]};nodes=set(seeds);cut=len(seed_edges)>1000
        for _ in range(hops):
            neighboring=list(s.scalars(select(Edge).where(Edge.space==incident.space,or_(Edge.source.in_(nodes),Edge.target.in_(nodes))).order_by(Edge.id).limit(1001)))
            cut |=len(neighboring)>1000
            for e in neighboring[:1000]:edges[e.id]=e
            nodes|={n for e in neighboring[:1000] for n in [e.source,e.target]}
            if len(nodes)>200:cut=True;break
        ordered=(sorted(seeds)+sorted(nodes-seeds))[:max_nodes]
        visible=[e for e in sorted(edges.values(),key=lambda e:e.id) if e.source in ordered and e.target in ordered]
        return {"items": [r.payload | {"id": r.id, "kind": r.kind} for r in s.scalars(select(Entity).where(Entity.id.in_(ordered)))], "edges": [e.payload for e in visible[:1000]], "truncated": cut or len(nodes)>max_nodes or len(visible)>1000, "applied_filters": {"incident_id": incident_id, "hops": hops,"max_nodes":max_nodes,"max_edges":1000}, "next_cursor": None, "hypotheses": []}


@app.post("/api/v1/replay-runs", status_code=202)
async def replay(request: Request):
    from backend.app.replay import replay_dataset
    body = await request.json()
    if set(body) - {"dataset_id", "run_id"}:
        raise HTTPException(422, "replay_parameters_invalid")
    with Session.begin() as s:
        actor = user(request, s, "analyst")
        result = replay_dataset(s, body.get("dataset_id"), body.get("run_id"))
        s.add(AuditLog(user_id=actor.id, action="replay", payload=result))
    return result


@app.get("/api/v1/replay-datasets")
def replay_datasets(request: Request):
    from backend.app.replay import ROOT
    with Session() as s:
        user(request, s)
    catalog=json.loads((ROOT/"tests/fixtures/catalog.json").read_text())
    return {"items":[{"dataset_id":key,"source_origin":meta["source_origin"],"sha256":meta["sha256"]} for key,meta in catalog.items()],"next_cursor":None,"truncated":False,"applied_filters":{}}


@app.post("/api/v1/alerts/{alert_id}/feedback")
async def feedback(alert_id: str, request: Request):
    body = await request.json()
    if not str(body.get("reason", "")).strip() or len(str(body.get("reason"))) > 2048 or body.get("status") not in ["new", "triaged", "confirmed", "false_positive", "archived"]:
        raise HTTPException(422, "feedback_invalid")
    with Session.begin() as s:
        actor = user(request, s, "analyst")
        row = s.scalar(select(Alert).where(Alert.id == alert_id).with_for_update())
        if not row:
            raise HTTPException(404, "alert_not_found")
        if body.get("version") != row.review_version:
            raise HTTPException(409, "review_version_conflict")
        row.status = body["status"]
        row.review_version += 1
        s.add(Feedback(alert_id=row.id, user_id=actor.id, payload=body | {"new_version": row.review_version}))
        s.add(AuditLog(user_id=actor.id, action="feedback", payload={"alert_id": row.id, **body}))
        return alert_view(row)


@app.get("/api/v1/rules")
def rules(request: Request, cursor: str | None = None, limit: int = 50):
    with Session() as s:
        user(request, s)
        rows, paging = paged(s, select(RuleVersion), RuleVersion, cursor, limit, {})
        return {"items": [{"id": r.id, "rule_id": r.rule_id, "version": r.version, "active": r.active, "config": r.config, "regression": r.regression} for r in rows], **paging}


@app.post("/api/v1/rules/{rule_id}/versions")
async def rule_candidate(rule_id: str, request: Request):
    from backend.app.detection.config import validate_config
    config = await request.json()
    validate_config(config)
    with Session.begin() as s:
        actor = user(request, s, "admin")
        lock(s, "rule:" + rule_id)
        versions = list(s.scalars(select(RuleVersion).where(RuleVersion.rule_id == rule_id)))
        if not versions:
            raise HTTPException(404, "rule_not_found")
        version = max(r.version for r in versions) + 1
        row = RuleVersion(id=f"{rule_id}:{version}", rule_id=rule_id, version=version, config=config, active=False, regression={"status": "not_run"})
        s.add(row)
        s.add(AuditLog(user_id=actor.id, action="candidate_rule", payload={"version_id": row.id}))
        return {"id": row.id, "regression": row.regression}


@app.post("/api/v1/rule-versions/{version_id}/replays", status_code=202)
async def rule_replay(version_id: str, request: Request):
    from backend.app.detection.regression import run_regression
    with Session.begin() as s:
        actor = user(request, s, "analyst")
        row = s.get(RuleVersion, version_id)
        if not row:
            raise HTTPException(404, "rule_not_found")
        row.regression = run_regression(row.config)
        s.add(AuditLog(user_id=actor.id, action="rule_replay", payload={"version_id": row.id, "result": row.regression}))
        return row.regression


@app.post("/api/v1/rule-versions/{version_id}/activate")
async def activate_rule(version_id: str, request: Request):
    body = await request.json()
    reason=body.get("reason")
    if set(body)-{"reason","expected_active_version_id"} or not isinstance(reason,str) or not 1<=len(reason.strip())<=2048:
        raise HTTPException(422, "reason_required")
    expected=body.get("expected_active_version_id")
    if "expected_active_version_id" in body and (not isinstance(expected,str) or not 1<=len(expected)<=100):raise HTTPException(422,"expected_active_version_invalid")
    with Session.begin() as s:
        actor = user(request, s, "admin")
        row = s.get(RuleVersion, version_id)
        if not row:
            raise HTTPException(404, "rule_not_found")
        lock(s, "rule:" + row.rule_id)
        s.refresh(row)
        if expected is not None:
            active=list(s.scalars(select(RuleVersion.id).where(RuleVersion.rule_id==row.rule_id,RuleVersion.active.is_(True))))
            if active!=[expected]:raise HTTPException(409,"active_rule_version_conflict")
        if row.regression.get("status") != "pass" or row.regression.get("config_hash") != hashlib.sha256(json.dumps(row.config, sort_keys=True).encode()).hexdigest():
            raise HTTPException(409, "regression_gate_not_passed")
        for r in s.scalars(select(RuleVersion).where(RuleVersion.rule_id == row.rule_id)):
            r.active = r.id == row.id
        s.add(AuditLog(user_id=actor.id, action="activate_rule", payload={"version_id": row.id, "reason": reason.strip()}))
    return {"status": "activated", "id": version_id}


@app.post("/api/v1/alerts/{alert_id}/analyses", status_code=202)
async def create_analysis(alert_id: str, request: Request):
    from backend.app.analysis.jobs import create_job
    key = request.headers.get("Idempotency-Key", "")
    if not 1 <= len(key) <= 200:
        raise HTTPException(422, "idempotency_key_required")
    with Session.begin() as s:
        actor = user(request, s, "analyst")
        return create_job(s, alert_id, actor.id, key)


@app.get("/api/v1/analyses/{job_id}")
def analysis_detail(job_id: str, request: Request):
    with Session() as s:
        user(request, s)
        row = s.get(AnalysisJob, job_id)
        if not row:
            raise HTTPException(404, "job_not_found")
        result = s.scalar(select(AnalysisResult).where(AnalysisResult.job_id == job_id))
        attempts = list(s.scalars(select(AnalysisAttempt).where(AnalysisAttempt.job_id == job_id)))
        audit = list(s.scalars(select(ToolAudit).where(ToolAudit.attempt_id.in_([a.id for a in attempts]))))
        snapshot = s.get(Snapshot, row.snapshot_id)
        alert = s.get(Alert, row.alert_id)
        evidence_current = snapshot.evidence_version == alert.evidence_version and alert.payload.get("match_status", "matched") == "matched"
        return {"id": row.id, "alert_id": row.alert_id, "status": row.status, "error_code": row.error_code, "snapshot_id": row.snapshot_id, "snapshot_evidence_version": snapshot.evidence_version, "current_evidence_version": alert.evidence_version, "evidence_current": evidence_current, "budget": row.budget, "provider_mode": row.config["provider_mode"], "model": row.config["model"], "result": result.payload if result else None, "tool_audit": [a.payload for a in audit], "template_facts": snapshot.content.get("facts", []) if row.status == "failed" else []}


@app.post("/api/v1/analyses/{job_id}/cancel")
def cancel_analysis(job_id: str, request: Request):
    from backend.app.analysis.jobs import cancel
    with Session.begin() as s:
        user(request, s, "analyst")
        return cancel(s, job_id)


@app.get("/api/v1/contracts")
def contracts():
    return {"event": EVENT_SCHEMA, "batch": BATCH_SCHEMA}
