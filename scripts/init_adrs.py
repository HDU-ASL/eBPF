from pathlib import Path

root = Path(__file__).resolve().parents[1] / "docs/adr"
root.mkdir(parents=True, exist_ok=True)
decisions = [
    ("固定 Linux 基准和挂点", "候选为 x86_64 Ubuntu 24.04 / Linux 6.8。当前 Windows + WSL 启动失败；实际基准未验证。具体加载、BTF 原型、verifier 和行为助手结果缺一不可。不能以 CO-RE 声称任意内核兼容。"),
    ("C 探针与 Go Agent", "C 只做有界元数据采集与轻量关联。Go 1.24.7、cilium/ebpf 0.19.0 和 bpf2go 负责加载、解码、身份、脱敏、spool、TLS 上报；复杂检测与模型独立在管理节点。"),
    ("PostgreSQL 任务表与独立 Worker", "采用 PostgreSQL 16、SQLAlchemy、Alembic。事件、批次和 detection_tasks 同事务提交后 ACK；独立 detector/analyzer 用租约和 fencing token，分析网络请求不占 HTTP 请求或数据库长事务。不引入 Redis/Kafka/图数据库。"),
    ("实体身份与映像历史", "proc_uid = host/boot/TGID/leader_start_ns 的摘要；exec 不替换历史映像。file_uid 包含 mount/dev/inode 与观测生命周期，默认 unconfirmed，身份冲突降低证据。connection_id 含 namespace/socket 代次，端点不是身份。未知映像 exec_seq=null。"),
    ("操作结果与证据分级", "open 不等于 read，EOF 不生成内容读事实，connect EINPROGRESS 只为 pending。连接成功需 TCP 状态，回调 current 不作为 owner。P0 反向 Shell 为 candidate；强证据需要已实现 FD 关系。路径与时近不升级为强关联。"),
    ("冻结快照与只读模型工具", "ready 快照固定事件、事实和边及显式成员摘要；迟到更新生成新版本。七个只读工具严格 schema、任务范围、served-ID 账本与持久预算。模型只选择后端事实和观测边，summary/hypotheses 单列来源。Fake 仅工程验证，真实模型另验收。"),
    ("live 与 replay 隔离", "主机凭据只进入 live；受控 dataset_id 和 analyst 入口生成独立 replay 空间。source_origin 保留 synthetic/live。默认 UI 为 live，不从 fixture 伪造在线主机；回放清理仅本次空间。"),
    ("事件时间和迟到修正", "按 monotonic_ns、sequence、event_id 排序，分区含 space/host/boot。2 秒乱序范围和 10 分钟迟到修正，超过范围只保留历史并累计 late_not_evaluated。有证据立即判断，不固定等待 2 秒；迟到重算不改变旧快照。"),
]
for i, (title, body) in enumerate(decisions, 1):
    p = root / f"ADR-{i:03d}.md"
    if not p.exists():
        p.write_text(f"# ADR-{i:03d} {title}\n\n日期：2026-10-11。状态：架构采纳；环境及行为验收以 progress 为准。\n\n{body}\n\n依据：执行指南 v1.0 第 2、5、6、7、8 章。验证：对应 scripts/run.py 目标与 artifacts 清单，未经验证部分不得写为已通过。\n", encoding="utf-8")
