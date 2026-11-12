# Linux eBPF 主机安全原型

项目依据执行指南 v1.0，采用 C CO-RE 探针、Go Agent、FastAPI、PostgreSQL 16、独立检测与分析 Worker、Vue 3 平台。管理端当前运行在 Windows 本机；2026-11-08 已在一台获授权的 Ubuntu 24.04.2 / Linux 6.8.0-63-generic / amd64 云主机上实际运行原生 Agent，通过加载挂载、进程、文件、TCP、入库及四类受控检测验收。结果仅适用于各证据记录的目标、BTF 和源码版本，不代表所有 Linux 或长期生产能力。部署过程见[云端采集回传本机记录](docs/cloud-agent-local-backhaul.md)。

本轮通过的是受控基本 target 的脚本断言；完整 case 的真实 PID 复用、权限拒绝、ACK 故障、队列满、跨主机负例及各类合法对照仍有未验子项。逐项范围以 `progress/acceptance_cases.csv` 为准。

验收与运行命令使用 `python scripts/run.py <target>`；`make <target>` 委托同一入口。当前 Windows 使用项目 `.venv/Scripts/python.exe`，Linux 使用 `.venv/bin/python`。最终状态见 [progress/final_acceptance.json](progress/final_acceptance.json)。**总体 P0 仍 blocked**：真实云告警的大模型解释因 `round_input_exceeded` 失败；单分区超过 10,000 事件后检测任务实际阻塞，尚无滚动检查点；容器首启与独立研究仍未完成。

本次全部已捕获的 11,725 个原始事件 ID 与数据库集合一致，missing/extra 均为 0；旧 spool 的 171 批也已逐批 ACK，剩余及隔离批次均为 0。这只证明已记录事件成功入库，不能证明未知内核缓冲无丢失或全部事件已完成检测。云端 Agent、本机额外 TLS 与反向隧道已停止，没有留下持续采集服务；原 Web/API/数据库/Worker 保留。当前容量限制不支持把本次受控部署当作持续防护上线。

2026-11-08 固定源码 `68eb517af1a10b4614b61eb50d4e7a98859e38f89252e2bf51601d04ca593ebf` 的[CI记录](artifacts/20261108T073041Z-ci-31df5b)为757项Python通过、1项跳过，另有Go、115项契约及构建通过；不追溯替代先前或其他源码验收。[本次总验收](artifacts/20261108T073229Z-acceptance-afe3bb)中DOC/SENSOR/PIPELINE/DETECTION/UI通过，ANALYSIS失败，OPS/RESEARCH仍blocked。

原始 Word 文档只读，提取文本与 SHA256 位于 docs/sources。progress 记录实际阶段状态；artifacts 记录实际运行证据。合成样例明确 source_origin=synthetic、data_origin=replay。

2026-10-30持续复核：补强批次接纳与迟到纠正、跨Agent epoch映像、告警失效/旧分析提示、采集与spool恢复、模型输入预算、部署归属和本轮真实调用门槛；扩展浏览器竞态回归、独立PG长跑和有界fuzz。实际时长、修复前失败与最终结果见[持续复核记录](progress/REVIEW_20261030.md)。这些工程检查不替代真实Linux、Docker、模型或生产容量验收。

2026-10-29复核：已修复批次确认、spool损坏、TCP历史映像、忙任务分页、Web分支身份及模型预算/超时边界；综合CI的271项Python测试、Go/契约/构建及浏览器回归通过。详情见[本轮问题与证据](progress/REVIEW_20261029.md)。验收用`replay-smoke`/`replay-all`使用一次性数据库，`demo`保留回放数据供平台查看；既有开发库不因验收被迁移或清理。

2026-10-23续接（历史）：已补Linux云主机预检、可重复tar发布包、原生Agent退出/身份/HTTPS约束、检测任务持久退避与admin恢复、0001→0002保留数据迁移、非root容器secret/TLS路径。云主机部署按[Linux云端指南](docs/linux-cloud-deployment.md)；`python scripts/run.py release-package`实际构建并打包Linux amd64 Agent/BPF及管理端源码，`deploy-build`构建管理镜像。该日暂无Linux云主机和Docker环境，尚无真实部署证据；云端原生Agent的后续限定验收见本文当前状态，Docker门槛仍未完成。

本机直接启动：`.venv/Scripts/python.exe scripts/run.py dev-start`。平台在 http://127.0.0.1:5173，只绑定回环。首次随机账号保存在受保护 `.local/dev-admin.json`，不进入日志或提交。启动后核对 API、detector、analyzer 与 Web 的进程及处理状态；仅 API 返回 200 不能证明 Worker 存活。`dev-status` 已修复为逐项检查创建身份与HTTP，[本轮实际检查](artifacts/20261108T071725Z-dev-status-db1eea)通过，队列容量阻塞仍需单独判断。`dev-stop` 只停止本项目进程，数据库保留。本机已有 `.venv`、固定 `.tools`、数据库和前端依赖；克隆到新环境时按下列步骤准备。

```text
python -m venv .venv
# 激活该虚拟环境后：
python -m pip install -r backend/requirements.lock
pnpm --dir web install --frozen-lockfile
python scripts/run.py doctor
python scripts/run.py contracts-check
python scripts/run.py ci
python scripts/run.py web-e2e
```

Windows工具可用 `scripts/bootstrap.py` 下载到项目 .tools，不修改全局服务。其他开发机需 Python3.12、Go1.24.7、Node24.19.0、pnpm11.25.0、PostgreSQL16及具备BPF后端的Clang；数据库连接通过 DATABASE_URL 或隔离测试 TEST_DATABASE_URL。详细启动、迁移、TLS、用户、备份和停机步骤见 [操作说明](docs/operations.md)。新Linux实验环境使用部署配置与systemd示例；本机没有 Docker，Compose实际启动仍 blocked。

工程验收入口：contracts-check、test-integration、test-agent、agent-build、test-spool、test-file-identity、test-rules、replay-all、test-snapshots、test-tools、test-jobs、test-analysis、test-analysis-security、web-check、web-e2e、resilience、loadtest、soak、ci。`python scripts/run.py soak --duration 6100 --interval 10` 使用一次性PG库做低速持久正确性检查；`make soak ARGS="--duration 6100 --interval 10"` 委托相同入口。每个target写 artifacts/<run_id>/manifest.json、results.json 和日志；历史失败保留，后续通过不覆盖live/real_model阻塞。

真实入口：doctor-live、live-process、live-file、live-tcp、live-ingest、live-detection、live-model。前六项已在上述云主机完成限定验收，证据位于 `artifacts/20261108T062417Z-cloud-deploy/remote-evidence`；初次启动竞态及上报未排空的失败证据也保留。2026-11-05 的四类合成冻结回放已调用真实 DeepSeek，结果均为 partial；2026-11-08 的单次真实云告警解释确有首轮用量及工具调用元数据，但随后超出每轮输入预算而失败，不能宣称模型闭环完成。密钥仅在私有文件或环境变量提供，缺资源仍明确 blocked，绝不静默回退 fixture。

回放入口：replay-smoke、replay-all、demo（make支持 MODE=replay/live）。已登记33个中性fixture，四类规则、身份/结果边界和受控乱序断言独立维护。GUI“回放”进入隔离空间；默认LIVE空间保持真实采集入口，不用replay充填。

研究入口：experiment、evaluate、acceptance、evidence-bundle。当前实验是33个开发案例的B0/B1/T0、5个消融和4个删减组，共363次运行；原始计数与报告见 experiments/results。模型接口与云端受控行为验收不构成独立研究成绩；留出集、正常主机小时及Linux传感器开销仍未验证。详见 [实验口径](docs/experiments.md)。

阅读 [架构](docs/architecture.md)、[API](docs/api.md)、[能力矩阵](docs/capabilities.json)、[C01–C24 验收映射](progress/acceptance_cases.csv)、[演示脚本](docs/demo.md) 和 [续接交接](progress/HANDOFF.md)。detector当前每分区10,000条硬上限，缺少滚动检查点；文件生命周期默认unconfirmed。P1增强FD/PTY、mmap/io_uring、HTTP请求归因及自动阻断均不在P0交付。
