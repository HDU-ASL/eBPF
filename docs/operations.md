# 运行与恢复

当前 Windows 开发数据库已初始化，只绑定 127.0.0.1:55432。项目 .venv/.tools/.local 均不提交，未安装全局服务。以 README 的统一入口执行验收，每次命令自动保存 artifacts/<run_id> 的命令、退出值、源码摘要、环境、日志和进度。

2026-11-08已在一台Ubuntu24.04.2 / Linux6.8.0-63-generic / amd64云主机实际加载原生Agent并完成受控process/file/TCP/ingest及四类检测；范围仅属于该目标、BTF和各次源码。云端采集经SSH反向回环通道调用本机TLS API，没有开放管理API或数据库公网端口。完整过程见[云端回传实录](cloud-agent-local-backhaul.md)；本轮结束时原生采集、本机额外TLS及反向链路均已停止，原本地开发栈保留。

`dev-start`只使用经过host/port/database/user校验的`.local/runtime.json`本地绑定，不继承`DATABASE_URL`或`TEST_DATABASE_URL`去迁移其他数据库。开发和隔离验收入口只接受锁定的`postgresql+psycopg`驱动，并拒绝全部URL query参数，避免host/port/dbname/user覆盖已校验的地址。`dev-stop`按保存的创建身份核对进程：Windows记录FILETIME且持有进程handle完成停机；Linux记录boot/start_ticks并使用pidfd。旧PID记录缺少身份时不盲停，会保留记录并给出人工核对指引。Windows临时子进程已有工程验证；当前环境的Linux pidfd停机仅作协议mock回归，未完成真实Linux验证。

API的`readyz`只证明数据库与迁移就绪，不能单独证明detector/analyzer存活。本轮发现旧detector进程已退出，原因未确定；仅恢复该项目进程并核对创建身份，保留其他服务和数据。旧`dev-status`曾只凭API成功给出pass，该问题已修复：`artifacts/20261108T071725Z-dev-status-db1eea`逐项验证API/detector/analyzer/Web创建身份与两个HTTP检查；部署回归结果见对应test-deploy记录。以后仍须同时检查Worker处理状态与队列错误，不能将API200当作任务完成。

普通`doctor`只做环境inventory，不启动WSL或执行bpftool特征探测/程序加载；具体load/attach仅由显式`doctor-live`执行。统一验收子进程固定`PYTHONOPTIMIZE=0`，避免继承优化环境后跳过验收assert，调用方环境保持不变。

为避免libpq环境默认值绕过URL地址，`dev-start`仅从子进程环境移除`PGHOSTADDR`、`PGSERVICE`、`PGSERVICEFILE`和`PGSYSCONFDIR`；隔离验收、浏览器验收和直接`localdb.py`启动发现这些变量时提前拒绝，只报告变量名，调用方环境不改写。

本地启动：先运行 `.venv/Scripts/python.exe scripts/localdb.py` 和 `scripts/run.py migrate`。首次用户通过环境变量 ADMIN_USERNAME、ADMIN_PASSWORD 执行 `.venv/Scripts/python.exe -m backend.app.cli`，不要将密码写入命令行或证据；CLI不覆盖已有用户密码，并登记四个默认规则。开发 HTTP 设置进程环境 COOKIE_SECURE=false，生产部署保持 true。

分别启动 `.venv/Scripts/python.exe -m uvicorn backend.app.api.main:app --host 127.0.0.1 --port 8000`、`-m backend.app.workers.detector`、`-m backend.app.workers.analyzer` 和 `scripts/tool.py web dev`。Web 位于 http://127.0.0.1:5173。模型未配置时，analyzer 明确保存 provider_unconfigured 和后端事实模板，规则照常运行。需模型时，给 API 和 analyzer 同时设置 MODEL_BASE_URL、MODEL_ID、MODEL_API_KEY，不将密钥提交到配置。MODEL_PROTOCOL 默认 openai；DeepSeek 显式设为 deepseek，步骤见[DeepSeek 接入](deepseek-setup.md)。配置随任务冻结，改变配置需重启进程并新建任务；base URL 不接受 userinfo/query/fragment，非回环服务需HTTPS。

Compose 仅供有 Docker 的本地 Linux 实验环境：`python scripts/prepare_deploy.py` 在 .local/deploy 创建随机口令和30天本地证书，然后 `python scripts/run.py up`；浏览器 https://localhost:8443，localhost.crt仅用于本次实验信任。不要禁用 Agent TLS 校验。参考 Compose secrets 的文件挂载约定：[Docker 官方说明](https://docs.docker.com/compose/how-tos/use-secrets/)。默认无 PostgreSQL 对外端口、无公网绑定。当前未执行容器构建/启动，镜像 digest 要在实际 pull/build 后保存；固定版本标签不等于不可变 digest。

脚本固定Compose项目名并核对已有容器的working_dir/config_files归属，不能通过继承`COMPOSE_PROJECT_NAME`接管别的checkout。保留数据卷却遗失本目录原DB/admin凭据时会blocked，不生成无法匹配该卷的新口令；先从受保护备份恢复配套凭据。secret读取仅移除末尾LF，空格和CR保留，与PostgreSQL镜像file_env一致。`release-package`要求build.json源码摘要匹配当前源码；旧build或构建期间变化需重建，tar写失败保留此前完整包。最新工程结果及外部门槛见`progress`，不由这些静态配置推断fresh部署成功。

Linux Agent：锁定 x86_64、BTF、tracefs 及具体 kernel 版本；`python scripts/run.py agent-build` 生成制品；Linux可另执行 `(cd agent && go generate ./internal/collector)` 运行 bpf2go。在同一目标主机依次运行 doctor-live、live-process/file/tcp/ingest。AGENT_CONFIG指向受保护配置，LIVE_VIEW_TOKEN提供检索会话，LIVE_ADMIN_TOKEN仅用于临时规则配置；实验API为回环HTTPS，SSL_CERT_FILE提供公共CA信任。三个syscall助手和四类无害场景只接回环、读模拟文件、传送/usr/bin/true、派生固定输出shell。本次已实际运行并按本轮event_id核对；它们不等于任意业务覆盖。Agent selftest支持process/file/tcp，systemd文件仍仅为示例，未安装服务。

探针加载和挂载可能明显超过一秒。live脚本等待当前Agent写出完整、匹配PID/host/epoch的ready文件，确认所有挂点及ring reader就绪后才运行助手；超时或提前退出保留失败证据。Agent在挂载前设置自身TGID排除，避免日志/spool文件操作反馈成持续采集洪流；自身过滤计数可查看，不能因此推断其他内核缺口的精确数量。

Web服务角色需在Agent的`service_profiles`与生效候选规则的`web_services`中保持真实exe/UID/service三者一致；Agent配置工具不会自动修改规则。`live-detection`使用分页规则清单、激活前后持久checkpoint及CAS恢复，保留同期管理员新版本；本轮告警在恢复前按确切配置版本捕获，结束后以原始event_id校验。本次受控四类检测与规则恢复已通过。若其他运行恢复未完成，用原CA信任及环境中的LIVE_ADMIN_TOKEN运行`python scripts/run.py live-rule-recovery --checkpoint artifacts/<run_id>/rule-versions.json --api-url https://localhost:8443`；新结果进入新run目录，原checkpoint保留，不能覆盖管理员新规则。

Agent spool：256 MiB、TTL24h，保留旧未确认批次，满时拒绝新批次并累计缺失条件；health有独立16 KiB槽，隔离队列≤主队列1/8。ACK丢失重新确认相同不可变批次。413拆分时保留原父批，子ID确定且沿用父批TTL；部分子ACK后重启可从父批幂等恢复，不另分配event_id。全确认才删父批；409/422及无法再拆的413将父批与结构化拒绝报告隔离，保留已确认和实际拒绝范围，错误正文不进入报告。401/403在当前进程内同时暂停事件与心跳请求；修复token文件后重启再试，积压仍受容量约束。transport暂停/重试和loss条件计数保存在本地metrics，未知内核缺口不作为精确丢失量。

积压恢复先正常停止采集，保持TLS及回传链路可达，再执行 `./host-agent flush --config <原私有配置> --timeout 300s`，并保持相同SSL_CERT_FILE信任。flush默认90秒、最大10分钟，不加载BPF、不创建epoch或重新分配event_id，仅复用原Go传输的严格ACK。恢复模式不淘汰过期或损坏原批次，不写新Put；永久拒绝仍保留隔离原文及结构化报告，隔离非零、超时或失败均非零退出。失败后保留原私有配置、凭据与未确认spool，修复原因再重试；不能通过删缓存换取成功。当前没有跨进程spool锁，同一spool不得并发run与flush。

live脚本每run使用独立私有spool，先停探针并flush，再做API检索/检测断言，以免等待网络期间继续采集背景负载。该目录隔离不改变检测host/boot/live分区。本次旧spool最终171批全部确认，pending/quarantine为0；所有已落盘原始事件ID与数据库11,725条集合一致，缺少/额外均为0。对应证据为 `artifacts/20261108T062417Z-cloud-deploy/recover-original-spool-070742-a93f.json` 和 `captured-facts-reconciliation.json`，不是未知内核缓冲无损证明。

模型快照目前没有关联告警窗口的历史sensor丢失区间，当前心跳不代表窗口无丢失。Agent的cwd始终null、task_boundary始终false，不能将相关fixture允许条目或跨进程任务测试当作实际采集覆盖。

`live-model`只将本轮新claim的attempt作为真实模型验收：配置/响应标记必须为real，本轮只读取证工具确有返回ID，发布结果必须引用同一attempt与租约token。自然键复用已有终态任务或另一worker已持有任务时返回`blocked_requires_fresh_attempt`，旧结果不计入本轮通过；随机幂等键不绕过replicate=0。缺凭据或未claim才声明本轮未调用；runner进入后失败但没有持久响应时，网络调用状态保持unknown。该门槛的注入runner回归属于fixture，不证明真实模型可用。

真实模型当前不是“缺凭据未调用”：2026-11-05的四个合成冻结回放已完成真实接口/工具校验但均partial；本次单个真实云告警首轮记录输入2183/输出17 token和tool_calls，`get_alert`工具返回8473字节，下一轮因`round_input_exceeded`失败。仅有用量/工具元数据，没有完整provider原始响应体，完整解释闭环未验收。汇总把此live smoke与旧development replay独立呈现，不把一次失败改成未调用，也不把旧成功当作当前真实事件成功。

检测 Worker 异常事务回滚后独立保存retry_wait和有界退避，5次失败后blocked；容量超限立即blocked，其他主机仍可处理。admin在“检测队列”查看失败，说明理由后重试并留审计。迁移0002保留已有事件/事实/任务，0003增加SSH连接资料表，0004增加加密凭据表，升级前先备份；readyz要求0004。超过10,000事件分区需要后续滚动检查点设计，不能删除旧快照引用的事实来绕开。analyzer沿用原始60秒截止，预算未知用量保守保留，旧租约/取消/超时拒绝发布。

本次保留全部11,725个事件后，恢复的detector实际记录118个`partition_rebuild_capacity_exceeded`任务和141个成功任务，见 `artifacts/20261108T062417Z-cloud-deploy/capacity-status.json`。ACK只证明入库，任务成功才涉及检测；该分区不能继续声称持续检测可用。不要删除原始事实、改host/boot/space或无条件反复重试来绕过上限。

普通Linux云主机的发布包、私网/SSH隧道、secret权限、Agent-only路线和分项验收见[Linux云主机部署指南](linux-cloud-deployment.md)，完整性边界见[功能复核](functional-completeness.md)。本轮没有安装系统服务、创建云资源或部署公网。

收尾已按创建身份停止本次额外TLS API和反向链路，云端确认无本轮原生Agent常驻、无18443反向监听；临时验收会话注销后返回401，临时会话文件删除。原生配置/主机上报令牌等恢复材料仍在云端私有目录，不进入发布包；原Web/API/数据库及Worker保留。重新采集前先处理已知容量阻塞，不能仅重启Agent来声称恢复。

备份示例：使用 PostgreSQL16 `pg_dump -Fc --no-owner --no-acl`，凭据仅通过 PGPASSWORD 或受保护 pgpass；备份可能包含口令摘要和会话哈希，不进入公开证据。还原到新建的独立数据库，用 `pg_restore --no-owner --no-acl`，核对迁移、事实行数与快照引用，再决定切换连接。resilience 已实际 dump/restore 一次测试数据库并验证行数；不清空原数据库。

停止开发窗口中的API/Worker/Web，再运行 `scripts/localdb.py stop`。`make down`或`run.py down`仅停止Compose，保留卷。不得默认删除数据卷、启用虚拟化或安装服务。

网页SSH仅对admin开放，可选按当前管理员加密保存登录凭据，明文密码与终端内容不写入数据库、日志或审计。会话与当前登录token绑定，关闭/登出/失效释放连接；闲置10分钟或最长1小时关闭。最多8个会话、每人2个，最多4个并发握手，无等待队列。OS DNS无法强制取消，超时后保留受限工作槽直到真实返回并清理，不宣称其已被取消。

SSH使用API进程内会话，当前仅支持单API实例；API重启会断开终端，资料与加密凭据保留后可重新连接。部署Nginx已配置WebSocket Upgrade；`SSH_ALLOWED_ORIGINS`配置允许的前端origin，默认使用本机回环地址，明确部署其他受信入口时才增加准确的scheme/host/port。不开放公网，也不把SSH登录成功作为采集或检测验收。

迁移0004只新增按管理员隔离的SSH密文表，0001至0003保持不变；readyz要求0004。API从`SSH_VAULT_KEY`或`SSH_VAULT_KEY_FILE`读取预先准备的Fernet主密钥，开发默认文件为`.local/ssh-vault.key`，Windows使用仅当前用户/SYSTEM/Administrators的私有DACL，Linux使用0400/0600且父目录不可被其他用户写入。API不会生成或替换密钥。普通不记住的连接不依赖该密钥。

Compose仅给API挂载`.local/deploy/ssh_vault_key`至`/run/secrets/ssh_vault_key`，只读0444并由外侧0700目录保护；检测和模型容器没有该secret。prepare_deploy首次生成并保留主密钥，初始化标记存在但密钥丢失时拒绝重建；应恢复原文件。备份数据库时同时另行保护对应密钥，不能将它写入Git或证据，也不能用新密钥解密旧凭据。更换密钥或遗失密钥后，需恢复匹配的原密钥，或明确忘记旧凭据并重新输入；本阶段不提供自动密钥轮换。
