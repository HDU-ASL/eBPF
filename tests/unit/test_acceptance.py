"""Acceptance aggregation reads saved evidence, never keys or an actual model."""
import csv
import json
from pathlib import Path
import runpy

import pytest


SOURCE = Path(__file__).resolve().parents[2] / "scripts/acceptance.py"


def run_acceptance(tmp_path, monkeypatch, execution=None, detail=None, raw=None, *, live_executions=None, supplemental=None, supplemental_detail=None, attempts=None, live_metadata=None, flow_execution=None, flow_detail=None, flow_bundles=None):
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    (root / "progress").mkdir()
    (root / "scripts/acceptance.py").write_bytes(SOURCE.read_bytes())
    executions = {"live-model": execution} if execution is not None else {}
    executions.update(live_executions or {})
    stage={"executions":executions}
    if supplemental is not None:stage["supplemental_verification"]={"cloud_live_model":supplemental}
    if flow_execution is not None:stage.setdefault("supplemental_verification",{})["cloud_live_flow"]=flow_execution
    (root / "progress/stages.yaml").write_text(
        json.dumps({"stages": [stage]}), encoding="utf-8")
    artifact = root / "artifacts/latest/real-model-results.json"
    artifact.parent.mkdir(parents=True)
    if detail is not None:
        artifact.write_text(json.dumps(detail), encoding="utf-8")
    if raw is not None:
        artifact.write_text(raw, encoding="utf-8")
    if supplemental_detail is not None:
        cloud=root/"artifacts/cloud-model/results.json"
        cloud.parent.mkdir(parents=True,exist_ok=True)
        cloud.write_text(json.dumps(supplemental_detail),encoding="utf-8")
        if attempts is not None:(cloud.parent/"attempts.json").write_text(json.dumps(attempts),encoding="utf-8")
    if flow_detail is not None:
        flow=root/"artifacts/live-flow/real-model-results.json"
        flow.parent.mkdir(parents=True,exist_ok=True)
        flow.write_text(json.dumps(flow_detail),encoding="utf-8")
        for name,bundle in (flow_bundles or {}).items():(flow.parent/name).write_text(json.dumps(bundle),encoding="utf-8")
        contracts=root/"contracts";contracts.mkdir()
        (contracts/"analysis.v1.schema.json").write_bytes((SOURCE.parents[1]/"contracts/analysis.v1.schema.json").read_bytes())
    for target,metadata in (live_metadata or {}).items():
        folder=root/"artifacts"/target
        folder.mkdir(parents=True,exist_ok=True)
        for filename,document in metadata.items():(folder/filename).write_text(json.dumps(document),encoding="utf-8")
    monkeypatch.delenv("EVIDENCE_DIR", raising=False)
    with pytest.raises(SystemExit) as outcome:
        runpy.run_path(str(root / "scripts/acceptance.py"), run_name="__main__")
    # This fixture has no other DoD gates; model connectivity cannot finish P0.
    assert outcome.value.code == 3
    return json.loads((root / "progress/final_acceptance.json").read_text(encoding="utf-8"))


def execution(status="fail", evidence="artifacts/latest", mode="real_model"):
    return {"status": status, "mode": mode, "evidence": evidence}


def model_detail(status="fail"):
    return {"status": status, "verification_mode": "real_model", "run_id": "fixture-saved-run",
            "scope": "Real provider on development replay cases; not live sensor qualification",
            "evidence_origin": "synthetic_replay", "database_cleanup": "completed",
            "reports": [{"category": "download_execute", "status": status,
                         "error_code": "round_input_exceeded" if status == "fail" else None,
                         "provider_response_recorded": True, "network_call_status": "response_recorded"}]}


def test_acceptance_no_model_execution_is_not_run(tmp_path, monkeypatch):
    # Current-process credentials neither prove a call nor change old evidence.
    monkeypatch.setenv("MODEL_API_KEY", "fixture-no-network-canary")
    result = run_acceptance(tmp_path, monkeypatch)
    summary = result["verification_modes"]["real_model"]
    assert summary["status"] == "not_run" and summary["reason"] == "no_recorded_execution"
    assert next(row for row in result["cases"] if row["case_id"] == "C17")["real_model"] == "not_run"
    assert "fixture-no-network-canary" not in json.dumps(result)


@pytest.mark.parametrize("status", ["fail", "pass"])
def test_acceptance_preserves_actual_model_outcome_and_replay_scope(tmp_path, monkeypatch, status):
    monkeypatch.delenv("MODEL_API_KEY", raising=False)
    detail = model_detail(status)
    detail["MODEL_API_KEY"] = "fixture-never-copy-private-fields"
    detail["reports"][0]["tools"] = [{"unrelated_text": "fixture-never-copy-private-fields"}]
    result = run_acceptance(tmp_path, monkeypatch, execution(status), detail)
    summary = result["verification_modes"]["real_model"]
    assert summary["status"] == status and summary["execution_status"] == status
    assert summary["scope"] == detail["scope"] and summary["evidence_origin"] == "synthetic_replay"
    assert summary["evidence"] == "artifacts/latest/real-model-results.json"
    assert summary["provider_response_recorded"] is True
    assert summary["reports"][0]["error_code"] == detail["reports"][0]["error_code"]
    assert "fixture-never-copy-private-fields" not in json.dumps(result)
    assert "MODEL_API_KEY absent" not in json.dumps(result)
    assert result["groups"]["ANALYSIS"]["targets"]["live-model"]["status"] == status
    c17 = next(row for row in result["cases"] if row["case_id"] == "C17")
    assert c17["real_model"] == ("partial" if status == "pass" else status)
    assert c17["real_model_target_status"] == status
    assert c17["real_model_evidence_origin"] == "synthetic_replay"
    assert result["P0_complete"] is False


def test_acceptance_blocked_records_only_observed_missing_variable_names(tmp_path, monkeypatch):
    detail = {"status": "blocked", "verification_mode": "real_model", "code": "BLOCKED_MODEL",
              "missing_variables": ["MODEL_API_KEY"], "no_real_calls_performed": True, "reports": []}
    result = run_acceptance(tmp_path, monkeypatch, execution("blocked"), detail)
    summary = result["verification_modes"]["real_model"]
    assert summary["status"] == "blocked" and summary["missing_variables"] == ["MODEL_API_KEY"]
    assert summary["no_real_calls_performed"] is True and summary["provider_response_recorded"] is False


def test_acceptance_missing_latest_evidence_does_not_fall_back_to_old_success(tmp_path, monkeypatch):
    # A different old success exists, but latest points to an absent directory.
    result = run_acceptance(tmp_path, monkeypatch, execution("pass", "artifacts/missing"), model_detail("pass"))
    summary = result["verification_modes"]["real_model"]
    assert summary["status"] == "unknown" and summary["reason"] == "model_evidence_missing_or_invalid"
    assert result["groups"]["ANALYSIS"]["status"] == "unknown"
    assert next(row for row in result["cases"] if row["case_id"] == "C17")["real_model"] == "unknown"


@pytest.mark.parametrize("fault", ["json", "mode", "status", "reports", "empty_pass", "unconfirmed_pass"])
def test_acceptance_invalid_model_evidence_cannot_qualify(tmp_path, monkeypatch, fault):
    detail = model_detail("pass")
    raw = None
    if fault == "json":
        raw = "{unfinished"
    elif fault == "mode":
        detail["verification_mode"] = "fixture"
    elif fault == "status":
        detail["status"] = "fail"
    elif fault == "reports":
        detail["reports"] = {}
    elif fault == "empty_pass":
        detail["reports"] = []
    else:
        detail["reports"][0]["provider_response_recorded"] = False
    result = run_acceptance(tmp_path, monkeypatch, execution("pass"), detail, raw)
    summary = result["verification_modes"]["real_model"]
    assert summary["status"] == "unknown"
    assert result["groups"]["ANALYSIS"]["targets"]["live-model"]["status"] == "unknown"


@pytest.mark.parametrize("entry", [execution("pass", mode="fixture"), execution("pass", "../private")])
def test_acceptance_rejects_fixture_mode_or_non_artifact_path(tmp_path, monkeypatch, entry):
    # This outside directory deliberately resembles a valid result: it must not
    # become the evidence source just because progress points outside artifacts.
    private = tmp_path / "private"
    private.mkdir()
    (private / "real-model-results.json").write_text(json.dumps(model_detail("pass")), encoding="utf-8")
    result = run_acceptance(tmp_path, monkeypatch, entry, model_detail("pass"))
    assert result["verification_modes"]["real_model"]["status"] == "unknown"


def recorded_live():
    return {name:{"mode":"live","status":"pass","evidence":"artifacts/"+name}
            for name in ["doctor-live","live-process","live-file","live-tcp","live-ingest","live-detection"]}


def live_model_entry(**changes):
    return {"mode":"real_model","status":"fail","evidence":"artifacts/cloud-model/results.json",**changes}


def live_model_failure(**changes):
    return {"verification_mode":"real_model","evidence_origin":"live","status":"failed",
            "create_http_status":202,"provider_mode":"real","model":"deepseek-flash",
            "error_code":"round_input_exceeded",**changes}


def provider_metadata():
    return [{"usage":{"provider_mode":"real","usage_known":True,"last_finish_reason":"tool_calls",
                      "last_usage":{"prompt_tokens":2183,"completion_tokens":17,"total_tokens":2200}},
             "served":{"events":["fixture-do-not-copy-ledger"]},"unrelated":"fixture-private-raw"}]


def test_dynamic_live_summary_uses_recorded_target_versions_without_windows_blocker(tmp_path, monkeypatch):
    sha="a"*64
    metadata={"live-process":{"manifest.json":{"source_sha256":sha,"agent_version":"0.1.0","verification_mode":"live"},
                              "kernel-environment.json":{"environment_id":"linux-fixture-host","system":"Linux-6.8.0-fixture",
                                                         "architecture":"x86_64","btf_sha256":"b"*64,
                                                         "arbitrary":"fixture-never-copy-environment-secrets"}}}
    result=run_acceptance(tmp_path,monkeypatch,live_executions=recorded_live(),live_metadata=metadata)
    summary=result["verification_modes"]["live"]
    assert summary["status"]=="pass" and len(summary["targets"])==6
    target=next(row for row in summary["environments"] if row["target"]=="live-process")
    assert target["system"]=="Linux-6.8.0-fixture" and target["source_sha256"]==sha and target["architecture"]=="x86_64"
    assert "fixture-never-copy-environment-secrets" not in json.dumps(summary)
    assert "Windows" not in json.dumps(summary)
    limits=" ".join(result["known_implementation_limits"])
    assert "No actual kernel" not in limits and "have not been executed" not in limits
    assert "10,000" in limits and "fresh Docker" in limits
    assert result["groups"]["RESEARCH"]["status"]=="blocked" and result["overall"]=="blocked"
    c04=next(row for row in result["cases"] if row["case_id"]=="C04")
    assert c04["live"]=="partial" and c04["live_target_status"]=="pass"
    assert c04["observed_live_scope"]==["Nonleader exec event contains old_pid different from tgid"]
    assert any("continuity" in check for check in c04["missing_live_checks"])


@pytest.mark.parametrize("mode,status", [("live","blocked"),("fixture","unknown")])
def test_live_qualification_never_uses_fixture_status_or_ignores_recorded_blocker(tmp_path, monkeypatch, mode, status):
    live=recorded_live()
    live["live-file"].update(mode=mode,status="blocked" if mode=="live" else "pass")
    result=run_acceptance(tmp_path,monkeypatch,live_executions=live)
    assert result["verification_modes"]["live"]["status"]==status
    assert result["groups"]["SENSOR"]["status"]==status
    assert "qualification incomplete" in " ".join(result["known_implementation_limits"])


def test_cloud_model_failure_is_separate_from_development_replay_and_fails_analysis_and_c23(tmp_path, monkeypatch):
    cloud=live_model_failure()
    cloud["MODEL_API_KEY"]="fixture-private-provider-key"
    result=run_acceptance(tmp_path,monkeypatch,execution("pass"),model_detail("pass"),
                          live_executions=recorded_live(),supplemental=live_model_entry(),
                          supplemental_detail=cloud,attempts=provider_metadata())
    replay=result["verification_modes"]["real_model"]
    smoke=result["verification_modes"]["real_model_live_smoke"]
    assert replay["status"]=="pass" and replay["evidence_origin"]=="synthetic_replay"
    assert smoke["status"]=="fail" and smoke["job_status"]=="failed" and smoke["error_code"]=="round_input_exceeded"
    assert smoke["provider_response_metadata_recorded"] is True
    assert smoke["provider_response_recorded"] is False and smoke["raw_provider_response_recorded"] is False
    assert smoke["attempt_usage_metadata"]==[{"prompt_tokens":2183,"completion_tokens":17,"total_tokens":2200,"last_finish_reason":"tool_calls"}]
    assert result["groups"]["ANALYSIS"]["status"]=="fail"
    assert result["groups"]["ANALYSIS"]["targets"]["live-model"]["status"]=="pass"
    c23=next(row for row in result["cases"] if row["case_id"]=="C23")
    assert c23["live"]=="pass" and c23["real_model"]=="fail" and c23["overall"]=="fail"
    assert "round_input_exceeded" in c23["scope"] and "real-model-results.json" not in smoke["evidence"]
    assert result["P0_complete"] is False and result["overall"]=="blocked"
    encoded=json.dumps(result)
    for private in ["fixture-private-provider-key","fixture-private-raw","fixture-do-not-copy-ledger"]:
        assert private not in encoded


def test_no_supplemental_run_never_invents_a_completed_real_event_model_loop(tmp_path, monkeypatch):
    result=run_acceptance(tmp_path,monkeypatch,execution("pass"),model_detail("pass"),live_executions=recorded_live())
    assert result["verification_modes"]["real_model_live_smoke"]["status"]=="not_run"
    assert result["groups"]["ANALYSIS"]["targets"]["live-model"]["status"]=="pass"
    assert "cloud-live-model-smoke" not in result["groups"]["ANALYSIS"]["targets"]
    c23=next(row for row in result["cases"] if row["case_id"]=="C23")
    assert c23["real_model"]=="not_run" and c23["overall"]!="pass"


@pytest.mark.parametrize("entry,detail,reason", [
    (live_model_entry(mode="fixture"),live_model_failure(),"live_model_execution_mode_invalid"),
    (live_model_entry(),live_model_failure(evidence_origin="synthetic_replay"),"live_model_evidence_mode_invalid"),
    (live_model_entry(),live_model_failure(provider_mode="fake"),"live_model_evidence_mode_invalid"),
    (live_model_entry(status="pass"),live_model_failure(),"live_model_evidence_status_mismatch"),
    (live_model_entry(),live_model_failure(create_http_status=401),"live_model_job_not_created"),
    (live_model_entry(status="pass"),live_model_failure(status="pass"),"live_model_pass_unconfirmed"),
])
def test_cloud_model_invalid_metadata_is_not_qualified(tmp_path, monkeypatch, entry, detail, reason):
    result=run_acceptance(tmp_path,monkeypatch,supplemental=entry,supplemental_detail=detail)
    smoke=result["verification_modes"]["real_model_live_smoke"]
    assert smoke["status"]=="unknown" and smoke["reason"]==reason


def test_supplemental_evidence_path_cannot_read_outside_artifacts(tmp_path, monkeypatch):
    private=tmp_path/"private"
    private.mkdir()
    (private/"results.json").write_text(json.dumps(live_model_failure()),encoding="utf-8")
    result=run_acceptance(tmp_path,monkeypatch,supplemental=live_model_entry(evidence="../private/results.json"))
    smoke=result["verification_modes"]["real_model_live_smoke"]
    assert smoke["status"]=="unknown" and smoke["reason"]=="live_model_evidence_missing_or_invalid"
    assert "evidence" not in smoke


def test_live_environment_metadata_cannot_read_outside_artifacts(tmp_path, monkeypatch):
    private=tmp_path/"private"
    private.mkdir()
    (private/"kernel-environment.json").write_text(json.dumps({"system":"fixture-never-read-outside-artifacts"}),encoding="utf-8")
    live=recorded_live()
    live["live-process"]["evidence"]="../private"
    result=run_acceptance(tmp_path,monkeypatch,live_executions=live)
    summary=result["verification_modes"]["live"]
    assert "fixture-never-read-outside-artifacts" not in json.dumps(summary)
    context=next(row for row in summary["environments"] if row["target"]=="live-process")
    assert "system" not in context


def fixture_target_records():
    targets = ["contracts-check", "test-agent", "test-projector", "test-file-identity",
               "test-integration", "test-spool", "resilience", "test-rules", "replay-all",
               "test-snapshots", "test-tools", "test-jobs", "test-analysis",
               "test-analysis-security", "web-e2e"]
    return {name: {"mode": "fixture", "status": "pass", "evidence": "artifacts/" + name}
            for name in targets}


def case(result, identity):
    return next(row for row in result["cases"] if row["case_id"] == identity)


def test_live_process_command_does_not_qualify_real_pid_reuse_or_image_continuity(tmp_path, monkeypatch):
    # Legacy records intentionally have no new coverage fields. A basic command
    # pass must remain readable without inferring unexecuted identity controls.
    records = {**fixture_target_records(), **recorded_live()}
    result = run_acceptance(tmp_path, monkeypatch, live_executions=records)
    assert result["groups"]["SENSOR"]["status"] == "pass"
    assert result["groups"]["SENSOR"]["targets"]["live-process"]["status"] == "pass"
    assert result["groups"]["SENSOR"]["qualification"] == "target_assertions_only"
    for identity in ["C02", "C03", "C04"]:
        row = case(result, identity)
        assert row["fixture"] == "pass" and row["live_target_status"] == "pass"
        assert row["live"] == "partial" and row["overall"] == "partial"
        assert row["observed_live_scope"] and row["missing_live_checks"]
    assert any("PID reuse" in item for item in case(result, "C02")["missing_live_checks"])
    assert any("subsequent" in item for item in case(result, "C03")["missing_live_checks"])
    assert any("alias continuity" in item for item in case(result, "C04")["missing_live_checks"])
    assert result["case_matrix_complete"] is False and result["P0_complete"] is False


def test_live_ingestion_does_not_qualify_conflict_outage_overflow_or_cross_host_controls(tmp_path, monkeypatch):
    result = run_acceptance(tmp_path, monkeypatch, live_executions={**fixture_target_records(), **recorded_live()})
    assert result["groups"]["PIPELINE"]["status"] == "pass"
    assert result["groups"]["PIPELINE"]["targets"]["live-ingest"]["status"] == "pass"
    for identity in ["C08", "C09", "C15"]:
        row = case(result, identity)
        assert row["live_target_status"] == "pass" and row["live"] == "partial"
        assert row["overall"] == "partial" and row["missing_live_checks"]
    c08 = " ".join(case(result, "C08")["missing_live_checks"]).lower()
    c09 = " ".join(case(result, "C09")["missing_live_checks"]).lower()
    assert "network interruption" in c08 and "conflicting duplicate" in c08 and "commit failure" in c08
    assert "overflow" in c09 and "kernel drops" in c09 and "crash recovery" in c09
    assert any("cross-host" in item for item in case(result, "C15")["missing_live_checks"])


def test_positive_four_class_detection_does_not_complete_live_negative_controls(tmp_path, monkeypatch):
    result = run_acceptance(tmp_path, monkeypatch, live_executions={**fixture_target_records(), **recorded_live()})
    assert result["groups"]["DETECTION"]["status"] == "pass"
    assert result["groups"]["DETECTION"]["targets"]["live-detection"]["status"] == "pass"
    for identity in ["C11", "C12", "C13", "C14"]:
        row = case(result, identity)
        assert row["live"] == "partial" and row["overall"] == "partial"
        assert row["observed_live_scope"]
        assert any("negative controls" in item for item in row["missing_live_checks"])
    assert any("permission-denied" in item for item in case(result, "C12")["missing_live_checks"])
    assert any("normal-CI" in item for item in case(result, "C13")["missing_live_checks"])


@pytest.mark.parametrize("target,identity", [("live-process", "C02"), ("live-file", "C05"), ("live-tcp", "C07"), ("live-ingest", "C09"), ("live-detection", "C11")])
@pytest.mark.parametrize("status", ["fail", "blocked", "unknown", "not_run"])
def test_case_scope_never_upgrades_a_nonpassed_live_command(tmp_path, monkeypatch, target, identity, status):
    records = {**fixture_target_records(), **recorded_live()}
    records[target]["status"] = status
    result = run_acceptance(tmp_path, monkeypatch, live_executions=records)
    row = case(result, identity)
    assert row["live"] == status and row["live_target_status"] == status
    assert row["overall"] == status and row["observed_live_scope"] == []


def test_model_replay_pass_remains_historical_without_qualifying_fault_or_adversarial_cases(tmp_path, monkeypatch):
    result = run_acceptance(tmp_path, monkeypatch, execution("pass"), model_detail("pass"),
                            live_executions=fixture_target_records())
    summary = result["verification_modes"]["real_model"]
    assert summary["status"] == "pass" and summary["evidence_origin"] == "synthetic_replay"
    assert result["groups"]["ANALYSIS"]["targets"]["live-model"]["status"] == "pass"
    for identity in ["C17", "C18", "C19", "C21"]:
        row = case(result, identity)
        assert row["real_model_target_status"] == "pass" and row["real_model"] == "partial"
        assert row["real_model_evidence_origin"] == "synthetic_replay"
        assert row["observed_real_model_scope"] and row["missing_real_model_checks"]
    c20 = case(result, "C20")
    assert c20["real_model_target_status"] == "pass" and c20["real_model"] == "not_run"
    assert c20["observed_real_model_scope"] == []
    assert any("429" in item for item in c20["missing_real_model_checks"])
    assert case(result, "C23")["real_model"] == "not_run"


@pytest.mark.parametrize("status", ["fail", "blocked"])
def test_model_scope_never_upgrades_a_recorded_failure_or_blocker(tmp_path, monkeypatch, status):
    detail = model_detail(status) if status == "fail" else {
        "verification_mode": "real_model", "status": "blocked", "reports": [],
        "no_real_calls_performed": True, "missing_variables": ["MODEL_API_KEY"]}
    result = run_acceptance(tmp_path, monkeypatch, execution(status), detail,
                            live_executions=fixture_target_records())
    for identity in ["C17", "C18", "C19", "C20", "C21"]:
        row = case(result, identity)
        assert row["real_model"] == status and row["real_model_target_status"] == status
        assert row["overall"] == status and row["observed_real_model_scope"] == []


def test_case_csv_retains_machine_readable_coverage_lists(tmp_path, monkeypatch):
    result = run_acceptance(tmp_path, monkeypatch, live_executions={**fixture_target_records(), **recorded_live()})
    with (tmp_path / "repo/progress/acceptance_cases.csv").open(encoding="utf-8", newline="") as stream:
        rows = {row["case_id"]: row for row in csv.DictReader(stream)}
    assert rows["C09"]["live"] == "partial"
    assert json.loads(rows["C09"]["observed_live_scope"]) == case(result, "C09")["observed_live_scope"]
    assert json.loads(rows["C09"]["missing_live_checks"]) == case(result, "C09")["missing_live_checks"]
    assert json.loads(rows["C01"]["observed_live_scope"]) == []


@pytest.mark.parametrize("origin", [None, "live", "synthetic_replay"])
def test_case_model_origin_comes_from_saved_metadata_without_invention(tmp_path, monkeypatch, origin):
    detail = model_detail("pass")
    detail["scope"] = "Recorded provider run; input scope is separately declared"
    if origin is None:
        detail.pop("evidence_origin")
    else:
        detail["evidence_origin"] = origin
    result = run_acceptance(tmp_path, monkeypatch, execution("pass"), detail,
                            live_executions=fixture_target_records())
    for identity in ["C17", "C18", "C19", "C20", "C21"]:
        row = case(result, identity)
        assert row["real_model_evidence_origin"] == (origin or "unknown")
        assert not any("synthetic" in item for item in row["observed_real_model_scope"])


def recorded_flow(context_version=1):
    """Saved fixture-shaped proofs only; never DB, HTTP or provider calls."""
    import copy
    from scripts import live_model
    from tests.unit.test_live_model_flow import make_bundle
    document={"host_id":"host-fixture","boot_id":"boot-fixture","event_ids":["event-fixture"],"rule_versions":["fixture-v2"]}
    reports=[];bundles={}
    for category in live_model.CATEGORIES:
        bundle=make_bundle(document,category)
        bundle["job"]["config"]["tool_context_version"]=context_version
        bundle["job"]["config_hash"]=live_model._digest(bundle["job"]["config"])
        bundle["attempts"][0]["usage"]["tool_context_version"]=context_version
        for audit in bundle["attempts"][0]["tools"]:audit["tool_context_version"]=context_version
        report={"category":category,"alert_id":bundle["alert"]["id"],"job_id":bundle["job"]["id"],"snapshot_id":bundle["snapshot"]["id"],
                "job_status":"partial","error_code":None,"evidence":"live-model-"+category+".json"}
        report.update(live_model.validate_live_bundle(bundle,{"id":bundle["alert"]["id"],"category":category},document,submitted_ns=100))
        bundle=copy.deepcopy(bundle);bundle["job"]["config"].pop("provider_url")
        bundle.update(config_sha256_verified=True,provider_endpoint_omitted=True)
        bundles[report["evidence"]]=bundle;reports.append(report)
    detail={"status":"pass","verification_mode":"real_model","evidence_origin":"live","technical_completed":True,
            "strict_complete":False,"evidence_complete":False,"analysis_evidence_status":"partial","reports":reports}
    entry={"mode":"real_model","status":"pass","evidence":"artifacts/live-flow/real-model-results.json"}
    return entry,detail,bundles


@pytest.mark.parametrize("context_version",[1,2,3,4])
def test_live_flow_technical_pass_keeps_partial_evidence_and_historical_failure(tmp_path,monkeypatch,context_version):
    entry,detail,bundles=recorded_flow(context_version)
    detail["private"]="fixture-never-copy-flow-private"
    detail["raw_provider_response_recorded"]=True  # Unsupported claims do not become proof.
    for bundle in bundles.values():bundle["private"]="fixture-never-copy-flow-private"
    result=run_acceptance(tmp_path,monkeypatch,execution("pass"),model_detail("pass"),
                          live_executions={**fixture_target_records(),**recorded_live()},
                          supplemental=live_model_entry(),supplemental_detail=live_model_failure(),attempts=provider_metadata(),
                          flow_execution=entry,flow_detail=detail,flow_bundles=bundles)
    flow=result["verification_modes"]["real_model_live_flow"]
    assert flow["technical_status"]=="pass" and flow["technical_completed"] is True
    assert flow["status"]=="partial" and flow["analysis_evidence_status"]=="partial"
    assert flow["strict_complete"] is False and flow["evidence_complete"] is False
    assert flow["provider_response_metadata_recorded"] is True and flow["raw_provider_response_recorded"] is False
    assert len(flow["reports"])==4
    old=result["verification_modes"]["real_model_live_smoke"]
    assert old["status"]=="fail" and old["error_code"]=="round_input_exceeded"
    assert result["groups"]["ANALYSIS"]["status"]=="partial"
    assert result["groups"]["ANALYSIS"]["historical_live_smoke"]==old
    c23=case(result,"C23")
    assert c23["real_model"]==c23["overall"]=="partial" and c23["real_model_technical_status"]=="pass"
    assert c23["historical_live_smoke_status"]=="fail" and c23["observed_real_model_scope"] and c23["missing_real_model_checks"]
    assert "cloud-live-model-smoke" not in result["groups"]["ANALYSIS"]["targets"]
    assert result["P0_complete"] is False and result["case_matrix_complete"] is False and result["overall"]=="blocked"
    assert "fixture-never-copy-flow-private" not in json.dumps(result)


@pytest.mark.parametrize("fault",["three_categories","duplicate_category","duplicate_job","missing_bundle","fake_origin","fixture_mode","status_mismatch","context_limited","audit_context_limited","missing_usage","forged_reference","non_live_event","forged_complete","forged_report_complete","fake_provider","seed_not_served"])
def test_live_flow_bad_saved_proofs_never_qualify(tmp_path,monkeypatch,fault):
    entry,detail,bundles=recorded_flow();report=detail["reports"][0];bundle=bundles[report["evidence"]]
    if fault=="three_categories":detail["reports"].pop()
    elif fault=="duplicate_category":detail["reports"][1]["category"]=report["category"]
    elif fault=="duplicate_job":detail["reports"][1]["job_id"]=report["job_id"]
    elif fault=="missing_bundle":bundles.pop(report["evidence"])
    elif fault=="fake_origin":detail["evidence_origin"]="synthetic_replay"
    elif fault=="fixture_mode":entry["mode"]="fixture"
    elif fault=="status_mismatch":entry["status"]="fail"
    elif fault=="context_limited":report["tool_context_limited"]=True
    elif fault=="audit_context_limited":bundle["attempts"][0]["tools"][0]["context_limited"]=True
    elif fault=="missing_usage":bundle["attempts"][0]["usage"]["last_usage"].pop("completion_tokens")
    elif fault=="forged_reference":bundle["published"]["payload"]["facts"][0]["fact_id"]="fact-not-served"
    elif fault=="non_live_event":bundle["snapshot"]["content"]["events"][0]["source_origin"]="synthetic"
    elif fault=="forged_complete":detail.update(strict_complete=True,evidence_complete=True)
    elif fault=="forged_report_complete":report.update(strict_complete=True,evidence_complete=True)
    elif fault=="fake_provider":bundle["job"]["config"]["provider_mode"]="fake"
    elif fault=="seed_not_served":report["seed_events_served"]=False
    result=run_acceptance(tmp_path,monkeypatch,execution("pass"),model_detail("pass"),
                          live_executions={**fixture_target_records(),**recorded_live()},
                          flow_execution=entry,flow_detail=detail,flow_bundles=bundles)
    flow=result["verification_modes"]["real_model_live_flow"]
    assert flow["status"]=="unknown" and flow["technical_completed"] is False
    assert case(result,"C23")["real_model"]=="unknown" and not case(result,"C23")["observed_real_model_scope"]
    assert result["groups"]["ANALYSIS"]["status"]=="unknown" and result["P0_complete"] is False


@pytest.mark.parametrize("status",["fail","blocked"])
def test_new_flow_failure_never_falls_back_to_old_success(tmp_path,monkeypatch,status):
    entry,detail,bundles=recorded_flow();entry["status"]=detail["status"]=status
    detail.update(technical_completed=False,analysis_evidence_status="unpublished",reports=[])
    old=live_model_failure(status="pass",provider_response_recorded=True)
    result=run_acceptance(tmp_path,monkeypatch,execution("pass"),model_detail("pass"),
                          live_executions={**fixture_target_records(),**recorded_live()},
                          supplemental=live_model_entry(status="pass"),supplemental_detail=old,
                          flow_execution=entry,flow_detail=detail,flow_bundles=bundles)
    assert result["verification_modes"]["real_model_live_smoke"]["status"]=="pass"
    assert result["verification_modes"]["real_model_live_flow"]["status"]==status
    assert case(result,"C23")["real_model"]==status and result["groups"]["ANALYSIS"]["status"]==status
    assert result["P0_complete"] is False


def test_live_flow_missing_new_artifact_never_falls_back(tmp_path,monkeypatch):
    entry,_,_=recorded_flow();entry["evidence"]="artifacts/missing/real-model-results.json"
    result=run_acceptance(tmp_path,monkeypatch,execution("pass"),model_detail("pass"),flow_execution=entry)
    assert result["verification_modes"]["real_model_live_flow"]["status"]=="unknown"
    assert case(result,"C23")["real_model"]=="unknown" and result["P0_complete"] is False
