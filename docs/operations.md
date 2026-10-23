# 运行与恢复

当前 Windows 开发数据库已初始化，只绑定 127.0.0.1:55432。项目 .venv/.tools/.local 均不提交，未安装全局服务。以 README 的统一入口执行验收，每次命令自动保存 artifacts/<run_id> 的命令、退出值、源码摘要、环境、日志和进度。

本地启动：先运行 `.venv/Scripts/python.exe scripts/localdb.py` 和 `scripts/run.py migrate`。首次用户通过环境变量 ADMIN_USERNAME、ADMIN_PASSWORD 执行 `.venv/Scripts/python.exe -m backend.app.cli`，不要将密码写入命令行或证据；CLI不覆盖已有用户密码，并登记四个默认规则。开发 HTTP 设置进程环境 COOKIE_SECURE=false，生产部署保持 true。

分别启动 `.venv/Scripts/python.exe -m uvicorn backend.app.api.main:app --host 127.0.0.1 --port 8000`、`-m backend.app.workers.detector`、`-m backend.app.workers.analyzer` 和 `scripts/tool.py web dev`。Web 位于 http://127.0.0.1:5173。模型未配置时，analyzer 明确保存 provider_unconfigured 和后端事实模板，规则照常运行。需模型时，仅设置 MODEL_BASE_URL、MODEL_ID、MODEL_API_KEY，不将密钥提交到配置。base URL 不接受 userinfo/query/fragment；非回环服务需HTTPS。

Compose 仅供有 Docker 的本地 Linux 实验环境：`python scripts/prepare_deploy.py` 在 .local/deploy 创建随机口令和30天本地证书，然后 `python scripts/run.py up`；浏览器 https://localhost:8443，localhost.crt仅用于本次实验信任。不要禁用 Agent TLS 校验。参考 Compose secrets 的文件挂载约定：[Docker 官方说明](https://docs.docker.com/compose/how-tos/use-secrets/)。默认无 PostgreSQL 对外端口、无公网绑定。当前未执行容器构建/启动，镜像 digest 要在实际 pull/build 后保存；固定版本标签不等于不可变 digest。

Linux Agent：锁定 x86_64、BTF、tracefs 及具体 kernel 版本；`python scripts/run.py agent-build` 生成制品；Linux可另执行 `(cd agent && go generate ./internal/collector)` 运行 bpf2go。在同一主机运行 doctor-live 和 live-process/file/tcp/ingest。AGENT_CONFIG 指向受保护 config.json，LIVE_VIEW_TOKEN 提供检索会话，LIVE_ADMIN_TOKEN仅用于 live-detection 的临时规则配置；API必须为实验回环，证书由 SSL_CERT_FILE 提供信任。三个 syscall 助手和四类无害场景只接回环、读模拟敏感文件、传送 /usr/bin/true、派生固定输出 shell。live-detection 保存临时版本与原始事件，结束恢复原生效版本；这条路线尚未真实运行。Agent selftest支持 process/file/tcp，需当前仓库和环境资源。systemd文件仅配置示例，本机未安装。

Agent spool：256 MiB、TTL24h，保留旧未确认批次，满时拒绝新批次并累计缺失区间；health有独立16 KiB槽，隔离队列≤主队列1/8。ACK丢失重新确认相同不可变批次；413有界拆批保留 event_id，401/403暂停事件发送，422/409隔离，网络错误指数退避。重启读取落盘旧epoch，不给旧事件重新编号。kernel reserve、过滤、map错误、owner缺失/过期分别计数。

检测 Worker 异常事务回滚后独立保存retry_wait和有界退避，5次失败后blocked；容量超限立即blocked，其他主机仍可处理。admin在“检测队列”查看失败，说明理由后重试并留审计。迁移0002保留已有事件/事实/任务，升级前先备份；readyz要求0002。超过10,000事件分区需要后续滚动检查点设计，不能删除旧快照引用的事实来绕开。analyzer沿用原始60秒截止，预算未知用量保守保留，旧租约/取消/超时拒绝发布。

普通Linux云主机的发布包、私网/SSH隧道、secret权限、Agent-only路线和分项验收见[Linux云主机部署指南](linux-cloud-deployment.md)，完整性边界见[功能复核](functional-completeness.md)。本轮没有安装系统服务、创建云资源或部署公网。

备份示例：使用 PostgreSQL16 `pg_dump -Fc --no-owner --no-acl`，凭据仅通过 PGPASSWORD 或受保护 pgpass；备份可能包含口令摘要和会话哈希，不进入公开证据。还原到新建的独立数据库，用 `pg_restore --no-owner --no-acl`，核对迁移、事实行数与快照引用，再决定切换连接。resilience 已实际 dump/restore 一次测试数据库并验证行数；不清空原数据库。

停止开发窗口中的API/Worker/Web，再运行 `scripts/localdb.py stop`。`make down`或`run.py down`仅停止Compose，保留卷。不得默认删除数据卷、启用虚拟化或安装服务。
