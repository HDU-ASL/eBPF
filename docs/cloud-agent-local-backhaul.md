# 云主机采集、本机集中处理

## 当前受控闭环结果（2026-11-08 更新）

最新一轮已完成四类无害受控候选的技术链路验证：云端真实 eBPF 采集，经回环 HTTPS 与 SSH 反向通道回传本机，由独立 detector 生成候选；API 冻结快照并排队，独立 analyzer 实际调用 DeepSeek，只读工具取证后发布结果，网页/API 可读取结果。四类模型记录的技术 gate 均为 `pass`，但证据分析仍全部为 `partial`，`strict_complete=false`、`evidence_complete=false`，不能据此宣称完整 P0 验收、真实攻击确认或长期监测完成。

| 验证范围 | 最新结果与证据 |
|---|---|
| `real_model`：本轮四类 live 候选 | [20261108T095704Z-live-model-6002a0](../artifacts/20261108T095704Z-live-model-6002a0/real-model-results.json)：`reverse_shell`、`sensitive_file`、`download_execute`、`web_command` 各有新任务、真实 provider 响应、当前 attempt 的只读工具审计与有效发布引用；4 项技术 `pass`，均 `tool_context_limited=false`、`seed_events_served=true`，原始任务和模型状态保持 `partial` |
| `fixture`：工程 CI | [20261108T100546Z-ci-e2beee](../artifacts/20261108T100546Z-ci-e2beee/results.json)：879 项 Python 测试通过、1 项 skip，Go 全包、115 个跨语言契约样例、Agent 与前端构建通过；不能替代真实内核或模型验证 |
| 第四次云端控制器与收尾 | [20261108T095451Z-live-fullflow-f171ae](../artifacts/20261108T095451Z-live-fullflow-f171ae/results.json)：退出 0；远端 `20261108T095526Z-live-detection-e1d39a` 通过，Agent 退出 0，32 批严格 ACK、pending/quarantine 均 0；handoff 已 released、规则 checkpoint 已 restored，临时 session 注销后 401，两端额外 18443 均关闭，原管理栈保留 |
| 原始事实与任务核对 | [只读对账](../artifacts/20261108T100343Z-fullflow-review/fact-reconciliation.json)：本轮 836 条、助手 90 条；历史及新增捕获共 18,398 个唯一事件，与 PostgreSQL 同 host/live 集合及载荷摘要完全一致，missing/extra/changed/corrupt 均 0；原有 11,725 条摘要未变，418 个任务全部 succeeded。只证明已捕获的用户态集合，不证明未知内核缓冲无丢失 |

本轮模型采用冻结的 `tool_context_version=4`、`prompt_version=2`、`tool_version=1`。v4 通过可展开的字段索引与共享引用减少重复 wire JSON，保留完整对象 ID、来源事件和操作结果；工具审计按实际发送字节记账，未提高既定预算：60 秒、4 轮、6 次工具、200 个事件、每轮输入 12,000、累计输入 36,000、输出 6,000，以及单次工具 65,536 / 累计工具 262,144 字节。之前出现的预算截断、零事实及引用校验失败均保留为历史失败，新通过绑定本轮新任务与实际冻结配置，不复用旧结果。

四类通过仅表示这条受控链路有真实证据与可审计的解释。历史 sensor 覆盖仍为 `sensor_coverage_unqualified`；反连候选仍缺 FD 关联及命令交换证据，文件候选仍可能缺对象身份或确认读取条件，下载执行仍不能证明网络内容来源，Web 候选仍缺 HTTP 入口等证据。后端与模型明确保留这些缺口、假设和人工复核要求。

原先的 10,000 事件硬门槛已改为**有界分区重建**：解码前检查原始 JSON 负载，总负载上限为 **64 MiB**，按有界 ID 页取数，并保留派生实体、事实、边的容量约束。这仍会重建分区历史，尚未实现持久增量投影与滚动检查点；不能写成持续增量检测或已证明无限期采集能力，也不通过删除事实、换 host/boot/space 绕过限制。

本轮 handoff 在 Agent 停止并完成严格 ACK flush 后才等待本机分析。release 采用原子发布：本机先完整写入临时文件并刷新，再用同目录硬链接原子发布、拒绝覆盖冲突文件；上传远端也先写临时文件、核对完整内容，再 rename 到精确运行的 release 文件。该机制避免轮询读取空文件或半份 JSON；随后仍须独立核对实际退出、规则 CAS checkpoint 和访问清理证据，原子 release 本身不等于收尾成功。收尾中已知远端 run 却缺少/损坏规则 checkpoint 时，保留恢复通道与私有会话并明确 blocked，不把未知状态当成已恢复。

最后两项异常清理保护以 [32 项回归](../artifacts/20261108T100457Z-test-live-handoff-11e432/results.json) 验证；本轮云端成功路径发生于这两项保护补充之前，不能把 fixture 的冲突/缺 checkpoint 注入写成云端故障实测。四类网页结果及原始事件回查已实际查看，截图见模型 run 内 `ui-*.png`。反向 Shell 的本次生成摘要把 exec/connect 自然语言顺序写反，结构化事实仍显示 connect 在前、exec 在后；这说明引用/结构校验不能代替语义质量研究，解释仍须人工核验。敏感文件的本次模型对象是 2 个种子的 open 候选，不能把离线 7 种子预算试验记作本次真实 7 种子通过。Web 原始采集仍保留 `truncated`，无模型上下文裁剪不等于原始采集无截断。

本轮真实模型合计 input 20,123 / output 2,788 token（供应商 usage，8 轮请求、4 次只读工具）；没有据此推算金额或查询账户余额。每轮请求准入按完整 UTF-8 wire 字节加保守余量，随后用真实 usage 结算，应用预算上限与账户余额是两个不同概念。操作记录与余项见 [本轮验收记录](../progress/REVIEW_20261108_FULLFLOW.md)。

受控验收期间，控制器额外向本次远端私有 run 目录传入临时管理端验证 session，以便统一 live-detection 经 API 校验事实和临时规则；这与长期上报的 Agent token 分开。验收结束已撤销该 session，并额外只读核对本地/远端临时验证文件均不存在、云端本项目 Agent run 数为 0、18443 关闭，见 [最终清理核对](../artifacts/20261108T100343Z-fullflow-review/final-remote-cleanup-101049-8701.json)。TLS 私钥、SSH vault 主密钥、数据库备份与 DeepSeek API Key 未上传到云端。下方“初次部署记录”中的长期认证材料说明属于历史部署范围，不能理解成验收从未传递临时 session。

## 初次部署记录（历史快照）

以下初次部署、版本表与收尾记录主要对应 `20261108T062417Z-cloud-deploy`，其中“10,000 事件门槛”“模型失败”和当时的清理状态均是该次运行的历史事实。当前受控闭环与容量实现以上节为准；旧失败、旧 spool 和旧证据未删除或改写。

本说明用于本次已获授权的云 Agent 部署：云端 `120.55.119.187` 负责采集，本机 Windows 负责网页、API、PostgreSQL、detector 和 analyzer。目标为 Ubuntu 24.04.2 LTS、Linux `6.8.0-63-generic`、x86_64。本轮真实探针加载挂载、进程/文件/TCP 基线行为、入库和四类规则正向场景的 target 断言通过；PID 复用、权限拒绝、跨主机负例、队列满及内核丢失等完整 case 子项仍需独立实测；持续采集仍受 10,000 事件分区容量阻塞，未启动无限期 Agent。此前的 WSL 目标不再用于本次部署。

部署证据位于 [`artifacts/20261108T062417Z-cloud-deploy`](../artifacts/20261108T062417Z-cloud-deploy)，保留初次 process/ingest 失败及修复后的独立通过记录。最终工程 CI 与发布包已完成；本轮受控 live 告警的真实 DeepSeek 分析实际调用后因 `round_input_exceeded` 失败，不能宣称完整模型流程通过。旧 spool 的 171 批已全部严格 ACK；本次全部 11,725 个采集事件 ID 与数据库集合完全一致（缺少 0、多余 0）。连续采集保持停止，临时验证凭据、额外 TLS API 与反向通道已清理，原有本机网页/API/Worker/数据库保留运行。架构决定与本次运行问题见 [ADR-020](adr/ADR-020-cloud-local-backhaul.md)，通用发布说明见 [Linux 云主机部署指南](linux-cloud-deployment.md)，网页 SSH 与采集的区别见 [工作台说明](frontend-workbench.md)。透明玻璃材质的独立记录见 [界面材质复核](glass-ui-review-20261108.md)。

## 数据如何流动

```mermaid
flowchart LR
    A[云主机 Linux 内核] --> B[eBPF Agent]
    B -->|HTTPS，仅云端回环地址| C[云端 127.0.0.1:18443]
    C -->|已有 SSH 连接的反向转发| D[Windows 127.0.0.1:18443]
    D --> E[项目内 TLS API listener]
    E --> F[本机 PostgreSQL]
    F --> G[detector]
    F --> H[analyzer]
    F --> I[本机 API 与网页]
```

Agent 在被监测云主机的内核侧采集进程、文件和主动 IPv4 TCP 行为，再调用管理端 API。管理端不会通过一次 SSH 登录自动取得远端内核事件。SSH 网页终端、SSH 回传通道和 Agent 心跳是三个不同对象；关闭网页终端不应被当作停止采集的操作。

本次不发布新的公网服务：额外 TLS listener 仅绑定本机回环地址，反向转发仅绑定云端回环地址，沿用已存在的 SSH 入口。不修改 SSH 配置、安全组、防火墙、全局证书信任或系统服务，也不安装开机自启服务。若现有 SSH 策略禁止远程转发，保留实际错误和 `blocked` 状态，不能悄悄修改服务端策略。

## 本次参数与制品

| 参数 | 本次值与范围 |
|---|---|
| 云主机 | `120.55.119.187` |
| 目标系统与内核 | Ubuntu 24.04.2 LTS / `6.8.0-63-generic` / x86_64 |
| 已有主机身份 | `12976eeb-baac-4c49-af2d-ff91bfdd95bf`；复用已登记的云主机，不重复创建 |
| 行为验收 r3 版本标识、本机源码 SHA256 | `hostsec-0.1.0-linux-amd64` / `1ac6c97f233d58902513db4a98982d4617e55423d6100a34182568c5ec766730` |
| 行为验收 r3 发布包 | `artifacts/20261108T065757Z-release-package-b00370/hostsec-0.1.0-linux-amd64.tar.gz` |
| 行为验收 r3 发布包 SHA256 | `78f928c1d605093923201a8ce5d2dcc7bf690e6c040d955f1fe9720867527f32` |
| 最终 Agent SHA256 | `e47ab8e0b67a00082f216f2c52cd0e219bf59a22173866c397a1d64175c70d02` |
| 最终 BPF 对象 SHA256 | `6e3cdd375eee761ee2bcdf4ec883a072d4200755b48e6cf0cf8fe0b2dfac272e` |
| 最终无害验收助手 SHA256 | `ce96642db445b7c3614853fbf1651730dc5705a0081782b50a5e6684359975d3` |
| 本机 TLS 回环端口 | `127.0.0.1:18443` |
| 云端回环转发端口 | `127.0.0.1:18443`；两个端口处于不同主机 |
| 云端 Agent API 地址 | `https://localhost:18443` |
| 本机 TLS 私有目录及状态 | 项目 `.local/cloud-manager/` / `.local/cloud-manager/state.json` |
| 本机 SSH 通道配置 | 项目 `.local/cloud-link.json` |
| 本机 SSH 通道状态、进程身份 | 项目 `.local/cloud-link.state.json` / `.local/cloud-manager/link-process.json` |
| 云端私有版本目录 | `/root/.local/share/hostsec/agent-20261108T062417Z`，已按 `0700` 创建 |
| 公共 CA 文件 | 本机 `.local/cloud-manager/tls.crt` → 云端 `/root/.local/share/hostsec/agent-20261108T062417Z/.local/manager-ca.crt` |
| 公共 CA SHA256 | `3506dc93faa6c914bff08a566d57d3698c3dda1d93af54e57db5b0c46ef33ec4` |
| 云端验收 Python | `/root/.local/share/hostsec/agent-20261108T062417Z/.venv/bin/python` |
| 云端 Agent 配置 | `/root/.local/share/hostsec/agent-20261108T062417Z/.local/agent-config.json` |
| 云端 Agent 令牌文件 | `/root/.local/share/hostsec/agent-20261108T062417Z/.local/agent-token`；只记录路径 |
| 云端 Agent spool | `/root/.local/share/hostsec/agent-20261108T062417Z/.local/agent/spool` |
| 云端常驻 Agent | 未启动；连续监测容量 blocked。本轮 native 验收 Agent 已正常退出，r3 的 `agent-exit.json` 明确记录 exit 0 |
| 部署工作证据 | `artifacts/20261108T062417Z-cloud-deploy` |
| 最新 CI、行为验收发布证据 | `artifacts/20261108T073041Z-ci-31df5b` / `artifacts/20261108T065757Z-release-package-b00370` |
| 收尾状态 | 171 批全部 ACK、11,725 原始 ID 核对一致；本机额外 TLS/SSH 通道停止、临时验收凭据撤销，证据见末节 |

端口必须先检查占用情况，不接管同端口的其他进程。版本目录保留已有文件和状态；上传前核对既有目录归属，生成配置时不覆盖用户已编辑的配置。

表中行为制品摘要已经与对应发布目录的 `build.json`、`release-package.json` 核对。本机源码摘要与云端源码摘要不是同一范围：发布包排除了 `.github` 等本机源码清单内容，因此不能要求两种源码目录摘要相等，也不能混记为同一个版本。制品字节身份以单个 Agent/BPF/助手及发布包 SHA256 校验。

本机保留 TLS 私钥、SSH 凭据加密主密钥、数据库凭据和模型凭据。上传到云主机的认证材料仅包含本次 Agent 专用上报令牌和用于信任管理端的公共 CA；不上传 TLS 私钥、SSH vault 主密钥、数据库备份或模型 API Key。令牌值、密码值、密钥值均不得写入命令行、文档、Git 或公开证据。

## 已完成的部署步骤与保留错误

- [目标盘点](../artifacts/20261108T062417Z-cloud-deploy/inventory-062421-0447.json) exit 0：root 权限、Python 3.12.3、BTF 可读，tracefs 已存在于 `/sys/kernel/tracing` 与 `/sys/kernel/debug/tracing`。没有为本次检查新增挂载或安装服务。
- [发布包上传与解包](../artifacts/20261108T062417Z-cloud-deploy/archive-upload-verified-063058-fb43.json) exit 0：云端重新核对发布包 SHA256，拒绝链接成员后解包到上述私有版本目录。构建与打包证据的源码前后摘要相同；包内 `runtime_qualification=not_run` 是打包时状态，不能代替后续分项部署证据。
- [实际加载和挂载](../artifacts/20261108T062417Z-cloud-deploy/initial-load-attach-063117-6749.json) exit 0：`security_file_open`、`vfs_read`、`vfs_write`、`tcp_v4_connect` 的 BTF 原型检查通过，输出 `Loaded and attached 20 P0 probes; behavior suites still required`。诊断完成后退出；这不表示已启动连续采集或通过行为测试。
- [本机 TLS API](../artifacts/20261108T062417Z-cloud-deploy/local-tls-api.json) 已就绪，仅绑定本机回环 `18443`；[云端回传检查](../artifacts/20261108T062417Z-cloud-deploy/backhaul-tls-and-listener-063324-65c5.json) exit 0，`ss` 确认云端只监听 `127.0.0.1:18443`，使用公共 CA 校验后访问 `https://localhost:18443/readyz` 返回 HTTP 200、迁移 `0004`。本步骤没有发送 Agent 心跳或行为事件。
- [依赖中途检查](../artifacts/20261108T062417Z-cloud-deploy/dependency-setup-status-063339-ed62.json) exit 1，保留 `ModuleNotFoundError: No module named 'pydantic'`：该检查发生于安装尚未结束时；随后[私有 Python 环境依赖安装](../artifacts/20261108T062417Z-cloud-deploy/private-python-environment-063410-8544.json)完成，exit 0，日志记录锁定版本的安装结果。后续验收仍需通过实际导入和运行确认环境可用。
- [统一 doctor-live](../artifacts/20261108T062417Z-cloud-deploy/remote-evidence/20261108T063726Z-doctor-live-2ac39a/results.json) pass，子命令 `scripts/doctor.py --live` exit 0；实际 BTF、tracefs 和本次 20 个探针加载挂载通过。此项已有独立统一入口证据，不再只依据之前的裸诊断。
- [首次 live-process](../artifacts/20261108T062417Z-cloud-deploy/remote-evidence/20261108T063813Z-live-process-f90073/results.json) **fail**，exit 1；[原始错误](../artifacts/20261108T062417Z-cloud-deploy/remote-evidence/20261108T063813Z-live-process-f90073/stderr.log)为 `assert observed` 的 `AssertionError`。当时未观测到验收要求的目标进程行为，保留失败。ready 同步及采集器自身 I/O 排除修复后，另建 r2 进程、文件、TCP 验收，分别 pass，断言涉及 30、14、17 个 `event_id`，详见下表及 [附加边界检查](../artifacts/20261108T062417Z-cloud-deploy/behavior-boundaries-r2.json)。这些数量是对应断言所涉事件，不是全主机采集总量或无丢失证明。
- [首次 live-ingest](../artifacts/20261108T062417Z-cloud-deploy/remote-evidence/20261108T064702Z-live-ingest-b82525/results.json) **fail**，exit 1；检索 `response.json()["items"]` 为空，未达到入库可检索断言。改为各运行私有 spool、停止探针后进行严格 ACK flush，再等待检索，r3 [live-ingest](../artifacts/20261108T062417Z-cloud-deploy/remote-evidence/20261108T065907Z-live-ingest-d7f1e6/results.json) pass、断言涉及 61 个事件。旧失败未改写为通过，也未删除旧 spool。
- r3 [live-detection](../artifacts/20261108T062417Z-cloud-deploy/remote-evidence/20261108T070018Z-live-detection-42f321/results.json) pass，断言涉及 90 个事件；`reverse_shell`、`sensitive_file`、`download_execute`、`web_command` 四类受控规则候选均有记录，[规则 checkpoint](../artifacts/20261108T062417Z-cloud-deploy/remote-evidence/20261108T070018Z-live-detection-42f321/rule-versions.json)为 `restored`。这是受控场景与对应规则版本的验收，不是独立攻击数据集准确率实验。
- [最终工程 CI](../artifacts/20261108T073041Z-ci-31df5b/results.json) pass：757 项 Python 测试通过、1 项 skip，Go 全包、115 个跨语言契约样例与构建通过。[最终发布](../artifacts/20261108T065757Z-release-package-b00370/release-package.json)通过且源码前后相同；[最终包云端校验与上传](../artifacts/20261108T062417Z-cloud-deploy/archive-upload-verified-065845-8c64.json) exit 0。工程测试仍为 fixture。

### 发布及运行版本记录

| 阶段 | 本机发布/记录摘要 | 远端统一运行 manifest 摘要与结果 |
|---|---|---|
| 最初盘点、建目录 | `a6ac3c9402dbb37a80bfffef59b937d15903d45135176724ab31b9c79b6d8187` | 仅环境盘点，不代替行为 |
| 初包 `20261108T062958Z-release-package-e17288` | 源码 `e984693535394caf62238391724db571c5a95518d94da58a010685fc280eecc8`；包 `02c2554d871594d1bd12b6c6100b75a7526353af993b3656d2bd3ee855dcf9be` | doctor-live pass、初次 process fail 的远端源码为 `33914f9f02d1da7d987862206ab6044361b13f613faa0b584ef52d90154aae5b` |
| r2 包 `20261108T064444Z-release-package-b2df5a` | 源码 `5522b09effa3802e19ea81337217bce1ad7e66fa5332811e4ebb52e6a96d9901`；包 `239700571453d20d91072034b59ba2fef5d8f1d8ecf7783dcde3965022ed47a0` | 远端源码 `a2ae5cf9a8d95b31109763128a15e161c84b870ad28ffd8750a03218a8a5b3ce`；process/file/TCP pass、初次 ingest fail |
| 行为验收 r3 包 `20261108T065757Z-release-package-b00370` | 源码 `1ac6c97f233d58902513db4a98982d4617e55423d6100a34182568c5ec766730`；包 `78f928c1d605093923201a8ce5d2dcc7bf690e6c040d955f1fe9720867527f32` | 远端源码 `f80098c1d1dc050d56ad7a1d461b1c22ec526946612d9fcd3bc2081ccb677715`；ingest/detection pass |

各远端运行的 manifest 保留自己的运行前后摘要。上述版本表是追踪实际工程过程的记录，不把早期通过或失败绑定到最终源码，也不将排除文件后的远端目录与本机完整源码目录混同。

### 初次部署的真实模型调用失败（历史）

[real-model-20261108T070237Z](../artifacts/20261108T062417Z-cloud-deploy/real-model-20261108T070237Z/results.json)对一个受控 live 云告警发起真实 `deepseek-flash` 分析，provider 为 `real`，任务创建返回 202。第一轮真实用量为输入 2,183、输出 17 token；随后 `get_alert` 只读工具成功返回 8,473 字节，取用记录保留在 `analysis.json` 和 `attempts.json`。准备下一轮时触发每轮输入预算 `round_input_exceeded`，任务状态 **failed**，没有发布合规的大模型分析结论。

这证明本轮真实接口与只读取证工具有实际调用，也证明该 live 快照的预算适配仍存在失败。不能写成 `real_model=pass`、不能以旧的四类合成回放通过替代，也不能以临时扩大既定预算的方式补记通过。规则候选、原始事实与人工复核不因模型失败被改写。

依赖安装只写入版本目录内的 `.venv`。`pip.pyz` 引导文件通过 HTTPS 获取，但云主机原有 pip 配置使用 **HTTP 阿里云镜像** `http://mirrors.cloud.aliyuncs.com/pypi/simple/`，本次安装日志也显示该索引。不能因此声称全部依赖下载经过端到端 TLS 校验，也不能用版本锁定或上传包摘要替代对这些 wheel 下载来源的完整性证明。本轮没有修改云主机全局 pip 配置。

## 启动顺序

1. 保留本机现有数据库和主机记录，先备份再执行必要迁移。确认 API、PostgreSQL、detector 和 analyzer 已就绪。模型配置缺失不阻止规则采集与检测，但 `real_model` 必须独立保持未验证或阻塞。
2. 从固定源码构建 Linux amd64 Agent、BPF 对象及无害验收助手，保存构建前后源码摘要、制品摘要和版本清单。上传后在云端重新校验文件摘要；交叉构建成功不等于目标内核加载成功。
3. 在本机项目 `.local/` 内准备受保护的 TLS 私钥和证书，并启动仅回环监听的 TLS API 进程。证书应覆盖 Agent 实际使用的回环主机名；云端使用公共 CA 验证证书，不关闭 TLS 校验。
4. 从本机建立 SSH 反向转发，让云端回环端口访问本机的 TLS listener。保存实际监听范围、已核对的 SSH 主机公钥指纹，以及通道进程创建身份。
5. 通过已认证 SSH 通道上传版本一致的制品、公共 CA、受保护 Agent 配置与上报令牌。云端私有目录使用 `0700`，令牌和配置使用 `0600`。不重新写入或打印已保存的 SSH 密码。
6. 在云主机先执行只读前置检查，再按授权执行真实加载、挂载诊断；失败保存原始错误，不切换成 fixture。
7. 本轮仅执行有界 native 验收，完成后正常停止采集器并发送尾批。当前 10,000 事件分区门槛使连续监测 blocked，不能由这些短期通过进一步启动无限期 Agent。

原生 SSH 反向转发的方向参考如下。本次已验证的源、目标均为各自主机的回环 `18443`；下列命令只说明等价转发方向，不将其冒充为已经执行的通道启动命令。实际项目通道使用 `scripts/cloud_link.py` 及上述私有配置和进程记录。

```text
ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -R 127.0.0.1:18443:127.0.0.1:18443 root@120.55.119.187
```

其含义是在**云端**的 `127.0.0.1:18443` 接收连接，经当前 SSH 连接到**本机**的 `127.0.0.1:18443`。不能将绑定地址替换成 `0.0.0.0`，也不能把原有仅 HTTP 的开发 API 地址直接交给要求 HTTPS 的 Agent。

本轮实际进程与操作范围如下，停止结果已由收尾证据核对：

| 操作 | 实际命令、状态文件及结果 |
|---|---|
| 本机 TLS API 启动 | `.venv/Scripts/python.exe -m uvicorn backend.app.api.main:app --host 127.0.0.1 --port 18443 --ssl-keyfile .local/cloud-manager/tls.key --ssl-certfile .local/cloud-manager/tls.crt`；沿用既有受保护进程环境；`.local/cloud-manager/state.json` 记录进程；`local-tls-api.json` 记录 exit 0、TLS 与 readyz 通过 |
| 反向通道启动与进程状态 | 项目入口 `scripts/cloud_link.py --config .local/cloud-link.json`；实际启动进程记录 `.local/cloud-manager/link-process.json`，运行状态 `.local/cloud-link.state.json`。完整启动参数与进程创建身份以该私有记录为准，本文不读取凭据 |
| 本机通道连通检查 | 云端 `ss -ltn '( sport = :18443 )'` 及公共 CA 校验的 HTTPS `/readyz`；exit 0，详见 `backhaul-tls-and-listener-063324-65c5.json` |
| 云端 Agent 启动 | 本轮通过统一 `live-*` 入口短期运行；没有另设常驻 `nohup` Agent，连续监测容量 blocked |
| 云端 Agent 退出核对 | 本轮 native 验收 Agent 均已正常退出；r3 ingest/detection 的 `agent-exit.json` 分别明确记录 exit 0。该结论不包含仍在进行的历史 spool flush 恢复进程 |
| 云端旧 spool 恢复 | `./host-agent flush --config .local/agent-config.json --timeout 300s`；执行前确认使用同一 spool 的采集器已退出；exit 0、171 批完整 ACK、pending/quarantine 均 0；原始 ID 核对通过，见收尾节 |
| 本机 TLS 与反向通道停止 | 主部署控制器核对 `.local/cloud-manager/state.json`、`.local/cloud-manager/link-process.json` 中的创建身份后停止对应进程；本次已按创建身份停止并核对云端监听消失，见收尾节 |

Agent 配置中的 `host_id` 必须与登记身份一致，`api_url` 使用上述云端 HTTPS 回环入口，`token_file` 指向受保护令牌文件，`spool_dir` 位于云端私有状态目录。`bpf_object` 指向本次验证过的对象文件。`service_profiles` 应依据真实服务的可执行映像、UID 和服务名填写，并与生效规则相匹配；留空时不能宣称已经覆盖任意 Web 服务的命令执行行为。

## 分项验收及证据

本次新增部署与内核行为必须逐项记录，不用旧回放或旧模型结果替代。统一验收入口为 `python scripts/run.py <target>` 或委托同入口的 Make 目标；跨机运行应保留各自环境、执行命令、退出值和同一源码/制品版本的对应关系。

| 检查 | 可证明什么 | 本次状态与证据 |
|---|---|---|
| SSH 登录、指纹校验 | 到达指定主机并建立认证连接 | 已有独立真实 SSH 记录；本次远程盘点命令 exit 0。指纹来源沿用已登记主机，不补称独立带外认证 |
| 前置盘点 | 系统、架构、BTF、tracefs、权限可用 | pass / `inventory-062421-0447.json` |
| 真实 load/attach | 本次具体 BPF 程序实际加载、挂载并退出卸载 | pass，20 探针 / `initial-load-attach-063117-6749.json`；执行的是 `host-agent doctor --load` |
| `doctor-live` 统一验收目标 | 统一入口记录环境及具体加载/挂载门槛 | pass / `remote-evidence/20261108T063726Z-doctor-live-2ac39a/results.json`，exit 0 |
| TLS 与反向转发 | 可信 HTTPS 路径可到达本机已迁移的管理 API | pass / `local-tls-api.json`、`backhaul-tls-and-listener-063324-65c5.json` |
| 连续采集 | 采集进程长期运行且检测可持续推进 | **blocked**：10,000 事件分区上限与全历史重建容量缺口；未启动无限期 Agent |
| `live-process` | 本次进程行为真值及原始事件 | r2 **pass** / `remote-evidence/20261108T064554Z-live-process-c812ce`，30 个断言事件；首个 fail 保留 |
| `live-file` | 本次文件对象与操作结果语义 | r2 **pass** / `remote-evidence/20261108T064606Z-live-file-9c3eb3`，14 个断言事件 |
| `live-tcp` | 本次连接生命周期与发起方归属 | r2 **pass** / `remote-evidence/20261108T064619Z-live-tcp-d9e3aa`，17 个断言事件 |
| `live-ingest` | 本轮真实事件已提交并可检索，原始 ID 一致 | r3 **pass** / `remote-evidence/20261108T065907Z-live-ingest-d7f1e6`，61 个断言事件；初次 ingest fail 保留 |
| `live-detection` | 本轮真实事件与指定规则版本生成对应候选告警 | r3 **pass** / `remote-evidence/20261108T070018Z-live-detection-42f321`，90 个断言事件，四类候选、checkpoint restored |
| `fixture` | 指定源码的工程验证与构建打包 | 最终 CI `../20261108T073041Z-ci-31df5b` **pass**，757 passed / 1 skipped，Go、115 契约及构建通过；最终发布 `../20261108T065757Z-release-package-b00370` pass |
| `real_model` | 本轮真实模型调用、冻结证据取用和结构/引用校验 | **failed** / `real-model-20261108T070237Z`，首轮与工具实际调用，随后 `round_input_exceeded`；不能记 pass |

上表短文件名均位于 `artifacts/20261108T062417Z-cloud-deploy/`，除非另行注明。源码身份按上方版本表和各次 manifest 分别记录；通过的受控场景也不代表整体 P0 Definition of Done、长期容量或研究效果已经完成。

前置盘点可使用 `cloud-preflight --role agent`；该目标在当前 runner 中默认记为 fixture，不能代替独立 `doctor-live` 或 `live-*`。不要把裸 `host-agent doctor` 当作只读命令：当前实现会实际加载与挂载，即使没有写 `--load`。

行为验收需分别核对成功/失败 exec、短进程、open 与正数字节 read、EOF、相同路径的不同对象、TCP pending 与 established 等边界。不能只凭 PID、路径或端点字符串关联对象，也不能用“SSH 已连接”或“主机在线”补记这些验收为通过。

`live-ingest` 的检索会话和 `live-detection` 的管理会话只通过受保护环境传入，证据仅记录变量名。`live-detection` 会临时启用规则并按 CAS 恢复，需核对恢复 checkpoint；恢复冲突或异常不能覆盖其他管理员的新规则。模型只访问冻结快照的只读工具，没有主机命令或规则修改权限。

## 停止、断线与再次启动

需要完整停机时，先核对云端 Agent 的 boot ID、进程创建身份和可执行文件，再向该实例发送正常终止信号并等待退出；不能只读取一个旧 PID 文件就发送信号。退出会关闭 ring reader、排空已解码队列并保存尾批，仍留在内核 buffer 中的未知数量应保留为缺口。之后停止本机反向通道与额外 TLS listener，最后按需停止本机其他组件；不清空 PostgreSQL 或云端 spool。

本机通道进程同样按保存的创建身份停止，不能依据端口号或程序名批量结束进程。状态不明时记录失败并保留数据，不接管或停止其他任务的进程。

Windows 关机、睡眠、断网、本机 API/TLS 进程停止或 SSH 通道断开时，云端 Agent 无法继续向本机提交数据。Agent 会进行有界缓存与重试，当前 spool 上限为 **256 MiB**、TTL 为 **24 小时**；满额或到期可能产生缺失条件，不能承诺离线期间事件全部保留。HTTP 401/403 会暂停当前 Agent 的事件和心跳请求，修复令牌后需重启 Agent。不要反复生成新令牌来处理普通网络故障。

本次没有部署开机自启或无限期 Agent。`nohup` 也不提供云主机重启后的自动启动，本次未安装 systemd 服务。云主机重启后应先恢复本机管理端与安全通道，再核对版本、配置、spool 和权限；连续容量问题解决前仍保持 blocked，不因换 boot ID 或数据空间绕开容量限制。

如后续已解决容量门槛并安排新的短期采集试验，可以在云端版本目录使用下列**手动参考命令**；本次没有把它当作常驻部署执行：

```sh
cd /root/.local/share/hostsec/agent-20261108T062417Z
export SSL_CERT_FILE="$PWD/.local/manager-ca.crt"
timeout --signal=TERM 10s ./host-agent run --config "$PWD/.local/agent-config.json"
```

10 秒是发送终止信号的时点，不代表 10 秒内尾批必定完成确认。`timeout` 到时通常返回 124，这不是 Agent 正常退出 0 的证明；需另核对进程创建身份、实际退出、尾批与 spool。当前 continuous blocked 时不执行额外 `run`，也不与同一 spool 的 `flush` 并行。

## 初次部署时的使用边界（历史）

- 每个 `host/boot/space` 分区存在 **10,000 事件**硬上限；目前没有滚动检查点与长期保留策略。达到上限后该分区检测会阻塞，不能通过删除冻结快照引用的数据或重试任务来绕过。
- 本部署适合受控短期试验，不能称为已经完成长期生产监控。性能、业务影响和长时稳定性需另有实际负载及持续时间证据。
- Agent 当前 `cwd=null`、`task_boundary=false`；历史 sensor 缺失区间尚未完整冻结到模型快照。当前健康心跳不能证明告警窗口采集完整。
- Web 服务身份及容器命名空间覆盖仍有边界；本机 Agent 采集不能替代云平台 API 审计、托管数据库审计或漏洞扫描。
- SSH 登录、BPF 加载挂载、真实行为、入库、规则检测和真实模型分别记录。任何一项阻塞时保留具体错误，继续不依赖该资源的工作；总体完成情况以 Definition of Done 和最新验收为准。

## 本轮增加的恢复命令

修复版提供 `host-agent flush`。本轮旧默认 spool 的恢复参数为：

```sh
cd /root/.local/share/hostsec/agent-20261108T062417Z
export SSL_CERT_FILE="$PWD/.local/manager-ca.crt"
./host-agent flush --config "$PWD/.local/agent-config.json" --timeout 300s
```

必须先停止使用同一 spool 的采集进程；当前没有跨进程 spool 锁，不能同时运行 `run` 与 `flush`。flush 不加载 BPF、不创建新的 Agent epoch、不采集新事件，只通过既有 transport 的严格 ACK 逻辑发送原队列。网络问题在总期限内重试；认证失败、无效 ACK、超时、损坏记录或仍有隔离批次都不能记为 complete。恢复模式不因运行期 TTL 到期或隔离容量而删除原批次。

验收运行现在各自使用 `.local/live-spool/<run_id>`，仍保留相同 host/boot/live 数据库分区。探针停止后才发送尾批和查询事件/告警，从而避免在等待网络时继续采集无关基线。之前的默认 spool 和旧验收 spool 全部保留，未换 host ID、boot ID 或数据空间绕过容量门槛。失败运行的配置留在 `.local/live-config/`，其路径记在本轮 `spool-scope.json`；只有全部断言及规则恢复成功后才清理该私有配置。对已经失败但已上传完数据的运行，仍保留其 fail 结果，另建新运行复验。

2026-11-08 06:53 UTC 盘点时，旧默认 spool 有 171 批、7,520 个唯一待确认事件、9,521,020 字节；对应快照摘要见 `preserved-spool-inventory-065310-77d5.json`。该数字是当时状态。之后已完成上述 300 秒有界恢复：171 批全部确认，pending/quarantine 均 0；全部运行原始 ID 与 PostgreSQL 核对一致，见收尾节。这份 06:53 的盘点保留为恢复前快照。恢复完成与否也不会自动解除 10,000 事件分区及全历史重建的持续监测容量阻塞。


## 初次部署收尾后的实际状态（历史）

- [旧默认 spool 恢复](../artifacts/20261108T062417Z-cloud-deploy/recover-original-spool-070742-a93f.json)：exit 0，171 批确认、pending 0、quarantine 0；恢复没有启动采集。
- [全部事实逐 ID 核对](../artifacts/20261108T062417Z-cloud-deploy/captured-facts-reconciliation.json)：7 次真实采集运行共 11,725 个唯一事件全部存在于 PostgreSQL，缺少 0、多余 0。这不证明未知内核 buffer 内容完整，也不是攻击检出率。
- [容量状态](../artifacts/20261108T062417Z-cloud-deploy/capacity-status.json)：全量事实保留后，118 个检测任务实际以 `partition_rebuild_capacity_exceeded` blocked；141 个较早任务已成功。未删事实、未更换 host/boot/space 或调高门槛。修复持久增量投影/检查点之前不要直接重试这些 blocked 任务或启动无限采集。
- [云端本轮进程状态](../artifacts/20261108T062417Z-cloud-deploy/final-native-state-070818-b2e3.json)：本项目 native Agent/helper 已全部退出；Agent/BPF/helper、公用 CA、私有配置与 Agent 专用令牌保留，原 spool 已空。云机没有安装开机自启服务。
- [验收访问清理](../artifacts/20261108T062417Z-cloud-deploy/test-access-cleanup.json)：云端临时管理员验收 session 文件已删除，对应 API session 已撤销并验证返回 401；原浏览器登录及加密 SSH 凭据保留。
- [本机临时组件停止](../artifacts/20261108T062417Z-cloud-deploy/local-backhaul-stop.json)：按创建身份停止额外 cloud-link/cloud-api；[回环检查](../artifacts/20261108T062417Z-cloud-deploy/local-after-stop.json)确认 8000/5173 仍可达、18443 已关闭；[云端回环检查](../artifacts/20261108T062417Z-cloud-deploy/after-access-cleanup-071531-2601.json)确认反向监听已消失。
- [独立检测进程恢复](../artifacts/20261108T062417Z-cloud-deploy/detector-runtime-recovery.json)：旧进程已退出，原因未确立；只恢复 detector，未重启原 API/Web/analyzer。旧 dev-status 只检查 API 200 的问题已修复；[新的实际状态检查](../artifacts/20261108T071725Z-dev-status-db1eea/results.json)逐项核对四个进程创建身份及 API/Web HTTP 就绪，均通过。

四类候选来自无害受控助手，不代表服务器发生真实攻击。恢复默认规则后，因分区容量阻塞而未重新投影的旧规则候选不能当作当前有效检测结论，应核对保存的规则版本和恢复前捕获证据。


基本 target 的 pass 只表示其脚本当前断言成立。完整验收矩阵另行保留未覆盖的真实负例/故障子项；尤其不能由 `live-process` 推导真实 PID 复用已验、由 `live-ingest` 推导真实冲突/断网/队列满已验、由四类候选已出现推导各类合法对照已验。以 `progress/acceptance_cases.csv` 的逐项范围和未完成子项为准。


最终工程与验收汇总版本为 `68eb517af1a10b4614b61eb50d4e7a98859e38f89252e2bf51601d04ca593ebf`；最终 CI 为 757 passed / 1 skipped，见 `artifacts/20261108T073041Z-ci-31df5b`。完整 case 矩阵仍不完整；总验收 `artifacts/20261108T073229Z-acceptance-afe3bb` 保持 blocked。

r4 收尾发布包位于 `artifacts/20261108T073302Z-release-package-b4aa6b`，SHA256 `c96ee0bd4065ac70065ab6973144dff7949d409b7a1b4fea705435b12233ab85`，已同步云端并校验 313 个清单文件。Agent/BPF/helper 摘要与 r3 已验证制品完全相同，新增的是验收口径、开发进程状态检查与测试；没有重新启动采集。远端完整目录摘要为 `96b0eabe7f6c91f323b39b4fe80d05787a7fffe38378c84a3e6772bd04c873cb`，本机与远端范围仍分开记录。更新前已核对 r3 源码无变化，并在云端 `.local/progress-before-r4` 保留原进度文件。
