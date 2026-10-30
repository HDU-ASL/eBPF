"""Report every required DoD gate. Incomplete P0 returns exit 3, never success."""
import csv,json,os
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
stages=json.loads((ROOT/"progress/stages.yaml").read_text())["stages"]
executions={name:entry for stage in stages for name,entry in stage["executions"].items()}
def gate(targets):
    values=[executions.get(t,{"status":"not_run"})["status"] for t in targets]
    status="fail" if "fail" in values else "blocked" if "blocked" in values else "not_run" if "not_run" in values else "pass"
    return {"status":status,"targets":{t:executions.get(t,{"status":"not_run"}) for t in targets}}
docs=["README.md","docs/api.md","docs/openapi.json","docs/operations.md","docs/architecture.md","docs/capabilities.json","docs/experiments.md","docs/linux-cloud-deployment.md","progress/requirements.csv","progress/HANDOFF.md"]
groups={"DOC":{"status":"pass" if all((ROOT/p).is_file() for p in docs) else "fail","files":docs},"SENSOR":gate(["live-process","live-file","live-tcp"]),"PIPELINE":gate(["test-integration","test-agent","test-spool","resilience","live-ingest"]),"DETECTION":gate(["test-rules","replay-all","live-detection"]),"ANALYSIS":gate(["test-snapshots","test-tools","test-jobs","test-analysis","test-analysis-security","live-model"]),"UI":gate(["web-check","web-e2e"]),"OPS":gate(["ci","deploy-check","resilience","loadtest","soak","test-deploy","test-release","release-package","cloud-preflight","deploy-build"]),"RESEARCH":gate(["experiment","evaluate"])}
groups["RESEARCH"].update(status="blocked",reason="33 developmental synthetic cases only; independent live template splits, normal host-hours, model baselines and three Linux performance groups unverified")
cases=[
 ("C01","64位契约、非法版本与枚举",["contracts-check"],[],[],"tests/contracts/test_contracts.py; Go record and TypeScript/AJV golden cases"),
 ("C02","PID复用与进程实例",["test-agent"],["live-process"],[],"identity.TestPIDReuseAndBoot"),
 ("C03","成功及失败exec与映像历史",["test-agent","test-projector"],["live-process"],[],"normalize.TestExecAndFailedDoesNotAdvance; test_open_eof_and_failed_exec_no_content_or_exec_edges"),
 ("C04","非主线程exec连续性",["test-agent"],["live-process"],[],"normalize.TestNonleaderExecAliasPersistsForFutureEvents; actual kernel continuity unqualified"),
 ("C05","open/denied/EOF/正数字节",["contracts-check","test-agent","test-projector"],["live-file"],[],"normalize.TestO_RDONLYAndEOF; independent fixture truth"),
 ("C06","文件对象与候选上下文",["test-file-identity"],["live-file"],[],"identity.TestObjectAndSocketGenerations; unconfirmed lifecycle remains visible"),
 ("C07","TCP结果及发起映像",["test-agent","test-projector"],["live-tcp"],[],"unknown callback ownership diagnostic; independent pending/failure/exec fixtures"),
 ("C08","原子ACK、重复、冲突及失败",["test-integration","test-spool"],["live-ingest"],[],"test_ack_atomic_dedupe_and_conflicts; test_commit_failure_has_no_success_ack; TestACKLossRetryStableIDs"),
 ("C09","落盘恢复、队列满及丢失",["test-spool"],["live-ingest"],[],"spool.TestCrashRecoveryAndOverflow; actual kernel loss still requires live"),
 ("C10","重复与乱序回放确定性",["test-rules","replay-all"],[],[],"test_out_of_order_late_rebuild_dedupe_and_image_history; controlled replay isolation"),
 ("C11","反向Shell候选与对照",["test-rules","replay-all"],["live-detection"],[],"independent RS order/failure/maintenance fixtures"),
 ("C12","敏感访问分级与合法主体",["test-rules","replay-all"],["live-detection"],[],"independent SF open/read/eof/denied/allowlist fixtures"),
 ("C13","同对象下载执行与正常CI",["test-rules","replay-all"],["live-detection"],[],"independent DX object/sibling/script/overwrite/CI fixtures"),
 ("C14","实际worker关联与独立分支",["test-rules","replay-all"],["live-detection"],[],"independent WX worker/allowed helper/sibling fixtures"),
 ("C15","行为去重与host/boot/space隔离",["test-integration","test-rules"],["live-ingest"],[],"test_cross_host_boot_space_never_join; incident/replay and credential scopes"),
 ("C16","不可变快照及迟到重算",["test-snapshots"],[],[],"test_snapshot_immutable_after_late_event; test_building_snapshot_not_consumed"),
 ("C17","工具范围、已提供ID及边校验",["test-tools","test-analysis-security"],[],["live-model"],"test_tool_strict_scope_sql_unknown_and_no_file_content; test_unserved_and_forged_fact_rejected_even_when_in_snapshot"),
 ("C18","租约并发与唯一发布",["test-jobs","test-analysis"],[],["live-model"],"test_lease_reclaim_fences_old_worker_and_preserves_budget; test_result_unique_and_review_status_unchanged"),
 ("C19","取消、超时及持久预算",["test-jobs","test-analysis"],[],["live-model"],"test_cancel_requires_no_lease_and_never_publishes; test_budget_reservation_survives_worker_loss_and_deadline"),
 ("C20","429、非法JSON及不可用降级",["test-analysis"],[],["live-model"],"fake provider fault tests; no real-provider reliability claim"),
 ("C21","模型越权及前端文本不执行",["test-analysis-security","web-e2e"],[],["live-model"],"strict tools/result validation and browser stored HTML-text assertion"),
 ("C22","角色、理由、复核版本持久化",["test-integration","test-analysis","web-e2e"],[],[],"three roles; browser review reload; analysis cannot overwrite review"),
 ("C23","真实事件至模型解释完整闭环",["web-e2e"],["live-detection","live-ingest"],["live-model"],"browser/API fixture path passes; real event and model combined demo blocked"),
 ("C24","研究冻结输入与同口径复算",["experiment","evaluate"],[],[],"developmental fixture reproduction only; complete research requires independent real runs"),
]
case_rows=[]
for case_id,description,fixture,live,model,scope in cases:
    modes={name:gate(targets) if targets else {"status":"not_applicable","targets":{}} for name,targets in [("fixture",fixture),("live",live),("real_model",model)]}
    status=gate(fixture+live+model)["status"]
    if case_id=="C24":status="blocked"
    case_rows.append({"case_id":case_id,"description":description,"fixture":modes["fixture"]["status"],"live":modes["live"]["status"],"real_model":modes["real_model"]["status"],"overall":status,"scope":scope,"evidence_paths":";".join(x["evidence"] for mode in modes.values() for x in mode["targets"].values() if "evidence" in x)})
with (ROOT/"progress/acceptance_cases.csv").open("w",newline="",encoding="utf-8") as f:
    writer=csv.DictWriter(f,fieldnames=list(case_rows[0]));writer.writeheader();writer.writerows(case_rows)
complete=all(g["status"]=="pass" for g in groups.values())
result={"definition_of_done_version":"guide-v1.0-section-13","overall":"complete" if complete else "blocked","P0_complete":complete,"groups":groups,"verification_modes":{"fixture":"see target-specific executions; CI covers engineering invariants","live":"blocked: Windows and WSL HCS_E_HYPERV_NOT_INSTALLED","real_model":"blocked: MODEL_BASE_URL, MODEL_ID, MODEL_API_KEY absent"},"known_implementation_limits":["No actual kernel verifier/load/attach or behavior qualification.","Kernel BTF signatures, thread/group exit, object cache path and helper compatibility still require the locked Linux host.","Live four-class scenario helpers and temporary rule activation have not been executed; target-host behavior and matched raw IDs remain required.","Process cwd/service identity needs target-host coverage before live allowlist claims.","Detector blocks a partition above 10,000 events; durable failure isolation protects other hosts, but no rolling checkpoints or automatic retention support continuous production monitoring.","No real-model accuracy, semantic review, normal-host-hour false positive rate or sensor overhead measurement.","Container configuration exists; fresh Docker build/start not executed on this host."]}
result["cases"]=case_rows
(ROOT/"progress/final_acceptance.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
if os.getenv("EVIDENCE_DIR"):(Path(os.environ["EVIDENCE_DIR"])/"final_acceptance.json").write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding="utf-8")
print(json.dumps({"overall":result["overall"],"P0_complete":complete,"groups":{name:value["status"] for name,value in groups.items()},"report":"progress/final_acceptance.json"},ensure_ascii=False))
raise SystemExit(0 if complete else 3)
