import csv,json,os,random,statistics,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
run_id=next((a.split("=",1)[1] for a in sys.argv[1:] if a.startswith("RUN=")),None) or json.loads((ROOT/"experiments/results/latest.json").read_text())["run_id"]
if Path(run_id).name!=run_id:raise RuntimeError("registered run_id required")
out=ROOT/"experiments/results"/run_id;raw=json.loads((out/"raw-counts.json").read_text());manifest=json.loads((out/"manifest.json").read_text())
def score(rows,category):
    tp=sum(category in r["expected"] and category in r["predicted"] for r in rows)
    fp=sum(category not in r["expected"] and category in r["predicted"] for r in rows)
    fn=sum(category in r["expected"] and category not in r["predicted"] for r in rows)
    precision=tp/(tp+fp) if tp+fp else 0;recall=tp/(tp+fn) if tp+fn else 0
    return {"TP":tp,"FP":fp,"FN":fn,"precision":precision,"recall":recall,"F1":2*precision*recall/(precision+recall) if precision+recall else 0}
metrics=[]
for group in sorted({r["group"] for r in raw}):
    rows=[r for r in raw if r["group"]==group]
    for category in manifest["categories"]:metrics.append({"group":group,"category":category,"cases":len(rows),**score(rows,category),"deleted_events":sum(r["deleted_events"] for r in rows)})
with (out/"detection-metrics.csv").open("w",newline="",encoding="utf-8") as f:
    w=csv.DictWriter(f,fieldnames=list(metrics[0]));w.writeheader();w.writerows(metrics)
macro={group:statistics.mean(m["F1"] for m in metrics if m["group"]==group) for group in sorted({m["group"] for m in metrics})}
report={"run_id":run_id,"mode":"fixture","source_origin":"synthetic","case_count":manifest["case_count"],"macro_F1":macro,"metrics":metrics,"failed_cases":[r for r in raw if r["missing_original_categories"] or r["extra_categories"]],"limits":["All cases are development cases, with no held-out validation or test claims.","No Linux sensor performance or real-model accuracy has been measured.","Small independent semantic fixtures are not 120 independent attack runs.","Deletion preserves original truth denominator; effective deletion counts are reported.","T0 is backend fact formatting; no synthetic model-quality scores.","Normal host-hours and human semantic review remain not_run."],"real_research":"blocked"}
(out/"evaluation.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")
lines=[f"# Fixture 工程实验 {run_id}","",f"33 个开发案例，{len(raw)} 次方法/删减运行。全部为 synthetic，held-out=0。", "", "| 组别 | 宏 F1（开发数据） |", "|---|---:|"]+[f"| {g} | {v:.4f} |" for g,v in macro.items()]+["","真实模型 B2/B2G/B3、模型消融、正常主机小时与三组 Linux 开销均未运行。不得由本表推断真实检出率、模型增益或性能目标。","","原始类别分母在 1%/5%/10% 及突发删减后保持不变。每组实际丢失数量、失败案例、源事件 ID 见 raw-counts.json；逐类 TP/FP/FN 见 detection-metrics.csv。"]
(out/"report.md").write_text("\n".join(lines),encoding="utf-8")
if os.getenv("EVIDENCE_DIR"):(Path(os.environ["EVIDENCE_DIR"])/"evaluation.json").write_text(json.dumps(report,ensure_ascii=False,indent=2),encoding="utf-8")
print(json.dumps({"run_id":run_id,"macro_F1":macro,"real_research":"blocked"}))
