# Linux eBPF 主机安全原型

项目依据执行指南 v1.0，采用 C CO-RE 探针、Go Agent、FastAPI、PostgreSQL 16、独立检测与分析 Worker、Vue 3 平台。当前宿主是 Windows；WSL2 启动错误阻塞真实内核验收，不能以回放替代。

验收与运行命令使用 `python scripts/run.py <target>`；`make <target>` 委托同一入口。当前 Windows 使用项目 `.venv/Scripts/python.exe`，Linux 使用 `.venv/bin/python`。最终状态见 [progress/final_acceptance.json](progress/final_acceptance.json)，真实内核、真实模型、容器部署和完整研究门槛未通过，不称 P0 全部完成。

原始 Word 文档只读，提取文本与 SHA256 位于 docs/sources。progress 记录实际阶段状态；artifacts 记录实际运行证据。合成样例明确 source_origin=synthetic、data_origin=replay。

2026-10-30持续复核：补强批次接纳与迟到纠正、跨Agent epoch映像、告警失效/旧分析提示、采集与spool恢复、模型输入预算、部署归属和本轮真实调用门槛；扩展浏览器竞态回归、独立PG长跑和有界fuzz。实际时长、修复前失败与最终结果见[持续复核记录](progress/REVIEW_20261030.md)。这些工程检查不替代真实Linux、Docker、模型或生产容量验收。

2026-10-29复核：已修复批次确认、spool损坏、TCP历史映像、忙任务分页、Web分支身份及模型预算/超时边界；综合CI的271项Python测试、Go/契约/构建及浏览器回归通过。详情见[本轮问题与证据](progress/REVIEW_20261029.md)。验收用`replay-smoke`/`replay-all`使用一次性数据库，`demo`保留回放数据供平台查看；既有开发库不因验收被迁移或清理。

2026-10-23续接：已补Linux云主机预检、可重复tar发布包、原生Agent退出/身份/HTTPS约束、检测任务持久退避与admin恢复、0001→0002保留数据迁移、非root容器secret/TLS路径。云主机部署按[Linux云端指南](docs/linux-cloud-deployment.md)；`python scripts/run.py release-package`实际构建并打包Linux amd64 Agent/BPF及管理端源码，`deploy-build`构建管理镜像。暂无Linux云主机和Docker环境，真实云端部署保持未验证。**10,000事件分区上限意味着当前仅适合受控短期试验，不支持长期生产持续检测。**

本机直接启动：`.venv/Scripts/python.exe scripts/run.py dev-start`。平台在 http://127.0.0.1:5173，只绑定回环。首次随机账号保存在受保护 `.local/dev-admin.json`，不进入日志或提交。`dev-status` 检查就绪，`dev-stop` 只停止本项目进程，数据库保留。本机已有 `.venv`、固定 `.tools`、数据库和前端依赖；克隆到新环境时按下列步骤准备。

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

真实入口：doctor-live、live-process、live-file、live-tcp、live-ingest、live-detection、live-model。Windows的WSL返回 HCS_E_HYPERV_NOT_INSTALLED；未启用虚拟化。真实模型缺少 MODEL_BASE_URL、MODEL_ID、MODEL_API_KEY。缺资源退出3并记录具体blocked，绝不静默回退fixture。

回放入口：replay-smoke、replay-all、demo（make支持 MODE=replay/live）。已登记33个中性fixture，四类规则、身份/结果边界和受控乱序断言独立维护。GUI“回放”进入隔离空间；默认LIVE空间保持真实采集入口，不用replay充填。

研究入口：experiment、evaluate、acceptance、evidence-bundle。当前实验是33个开发案例的B0/B1/T0、5个消融和4个删减组，共363次运行；原始计数与报告见 experiments/results。没有真实模型成绩、留出集成绩、正常主机小时或Linux传感器开销。详见 [实验口径](docs/experiments.md)。

阅读 [架构](docs/architecture.md)、[API](docs/api.md)、[能力矩阵](docs/capabilities.json)、[C01–C24 验收映射](progress/acceptance_cases.csv)、[演示脚本](docs/demo.md) 和 [续接交接](progress/HANDOFF.md)。detector当前每分区10,000条硬上限，缺少滚动检查点；文件生命周期默认unconfirmed。P1增强FD/PTY、mmap/io_uring、HTTP请求归因及自动阻断均不在P0交付。
