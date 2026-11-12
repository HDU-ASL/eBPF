# Linux 云主机部署与验收

适用范围：普通 ECS/EC2/Linux VM。2026-11-08已在一台获授权的 **x86_64 Ubuntu24.04.2、Linux6.8.0-63-generic、BTF** 云主机私有目录实际部署原生Agent，通过加载挂载、process/file/TCP/ingest和四类受控检测。具体BTF摘要、源码及原始事件见[本次云端回传实录](cloud-agent-local-backhaul.md)和[能力矩阵](capabilities.json)。这些结论仅属于各次记录的目标及制品版本，不能推广到其他内核、ARM64或长期生产监测。

本轮通过的是受控基本 target 的脚本断言；完整 case 的真实 PID 复用、权限拒绝、ACK 故障、队列满、跨主机负例及各类合法对照仍有未验子项。逐项范围以 `progress/acceptance_cases.csv` 为准。

当前提供原生Agent、BPF对象、无害助手、管理端源码/Dockerfile/Compose和校验清单。云端原生采集测试已完成并停止，额外本机TLS/SSH反向回传也已停止，没有安装全局服务或留下持续采集。真实云告警的模型解释因预算失败，超过10,000事件的检测分区也实际blocked；完整交付状态仍以验收报告为准。

Agent 运行在被监测云主机的操作系统上；管理端运行 API、detector、analyzer、PostgreSQL 和 Web。单机试验可共用一台 VM。它能检测主机内已采集的进程、关注文件与主动 IPv4 TCP 行为，支持四类规则候选。它不等于 HTTP 漏洞扫描、云平台API审计、托管数据库审计或云防火墙，也不能把自身所在VM以外的托管服务当成本机内核对象。当前未完整适配容器身份与命名空间。

CO-RE 依赖目标BTF，程序还需分别完成加载和挂载；构建成功不是这两个阶段通过。[Linux 内核文档](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html)。本包采用原生Agent路线，不要求把云主机交给 privileged 容器；普通容器具有自己的进程/文件系统隔离边界，容器化管理端不会自动取得宿主采集权限。[Docker 运行说明](https://docs.docker.com/engine/containers/run/)。

## 1. 准备与解包

准备一台有权管理的测试VM。Agent-only路线不要求Docker，配置工具需系统Python3，行为验收另需项目私有Python3.12环境和锁定依赖。采用Compose管理端路线的机器还需已有Docker Engine/Compose、openssl及镜像仓库网络；不自动安装全局服务。发布包包含源码与原生Agent，**不包含预构建管理端镜像或离线依赖仓库**。

构建机运行：

```text
python scripts/run.py test-release
python scripts/run.py release-package
python scripts/run.py deploy-build
```

`release-package`先重新构建Agent，再生成 `artifacts/<run_id>/hostsec-0.1.0-linux-amd64.tar.gz`、同名`.sha256`、`release-manifest.json`。`deploy-build`仅构建本地管理端镜像，记录实际镜像ID/RepoDigests，不启动服务、不创建凭据、不推送注册表。缺Docker返回blocked3。GitHub手动工作流 `linux-release-package` 可在Ubuntu上执行这条构建链；本轮未运行该远端工作流。

`build.json`记录构建前后源码摘要和bpf2go生成物摘要。打包要求构建源码与当前源码一致；缺来源、构建期间变化或旧构建配新源码都会拒绝，需要重新执行`release-package`。tar先在临时文件中完成并同步，再替换目标文件，构建失败保留此前完整包。工程回归及其源码版本以`progress`最新记录为准。

构建、启动、停止和部署检查均先核验 `default` Docker context 的本机 Unix socket 或 named pipe；继承的远程 `DOCKER_HOST`、非默认 `DOCKER_CONTEXT` 或实际远程 endpoint 会返回 blocked，不操作该 daemon，也不自动切换全局 context。请在部署 VM 上确认命令所用的本机 Docker 配置。

Compose命令显式固定配置中的项目名，继承的`COMPOSE_PROJECT_NAME`不能改变目标。启动、停止与检查会核对已有容器的工作目录和配置文件标签；同名栈来自另一份checkout时拒绝接管。迁移到新路径前先安排备份与有计划的切换，不通过改环境变量让当前脚本接管另一套栈。

把tar包及校验文件通过已有的私密传输通道送到VM。下面命令在你选择的目录解包，不安装系统服务：

```sh
sha256sum -c hostsec-0.1.0-linux-amd64.tar.gz.sha256
tar -xzf hostsec-0.1.0-linux-amd64.tar.gz
cd hostsec-0.1.0-linux-amd64
sha256sum -c SHA256SUMS
python3 scripts/cloud_preflight.py --role agent
```

Agent-only使用上述`--role agent`；同时部署管理栈才选`--role all`，另检查本地Docker/Compose和openssl。默认检查不加载探针；`--role agent --load-probes`才显式调用本包Agent的加载/挂载诊断，结束卸载。该诊断仍不能证明三类事件语义正确。检查不启用虚拟化、不挂载tracefs、不改全局配置。当前参考采集路线要求root权限，ARM64未验证。

## 2. 启动管理节点

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.lock
.venv/bin/python scripts/run.py up
.venv/bin/python scripts/run.py deploy-check
```

`up`在`.local/deploy`准备实验用30天localhost证书及随机口令，启动迁移和管理栈并执行TLS、前端、数据库、未登录401及容器状态检查，记录镜像ID/RepoDigests。当前本机仍未执行fresh Docker首启，不能将脚本实现当作已经通过。已有数据库不删除；0002保留事件/事实/任务，0003/0004分别增加SSH资料及可选密文凭据，当前readyz要求0004。先备份，再在测试实例检查升级；已有卷不构成“全新部署成功”的证据。

若发现已保留的PostgreSQL卷而本目录缺少原`db_password`或`admin_password`，启动会blocked且不生成替代口令。PostgreSQL已有数据目录不会因新的`POSTGRES_PASSWORD_FILE`自动改密；应从受保护备份恢复与该卷配套的原凭据，再启动。当前仍未执行真实fresh Docker首启。

默认Web只绑定VM的 **127.0.0.1:8443**，PostgreSQL不对外发布端口。通过你已有的SSH配置访问，例如在自己的电脑上运行：

```sh
ssh -N -L 127.0.0.1:8443:127.0.0.1:8443 your-vm-alias
```

然后访问`https://localhost:8443`。首次管理员用户名`admin`，随机口令只在VM的`.local/deploy/admin_password`；不要把口令或主机令牌写入命令行、日志或Git。自签实验CA需通过已有可信通道导入信任，保留证书验证，不使用`curl -k`或关闭Agent TLS校验。云安全组不需要为此开放8443或5432公网入站。

Linux上`.local`和`.local/deploy`目录0700，挂载secret文件0444，使容器内10001/101普通用户可读；宿主路径由私有目录保护。编辑模型key时先赋予文件所有者写权限，完成后运行`prepare_deploy.py`恢复只读。模型使用MODEL_PROTOCOL（默认openai）、MODEL_BASE_URL/MODEL_ID和受保护model_key文件，Compose为API/analyzer同时注入；DeepSeek配置见[接入说明](deepseek-setup.md)，非敏感示例为`deploy/model.env.example`。未配置则明确失败并保留规则事实，不回退假模型。

## 3. 登记并启动监测Agent

管理员也可以先在“主机”页添加 SSH 主机，输入地址、端口、用户名和本次密码，核对指纹后直接打开网页终端；已有条目可补充 SSH 配置。操作见[工作台说明](frontend-workbench.md#网页-ssh-接入)。SSH 由管理端 API 发起，不要求目标已具备 eBPF 条件，也不自动安装 Agent。采集身份及上报凭据仍用于以下 Agent 配置步骤；已通过 SSH 添加的主机可在其“Agent 配置”中生成一次显示的上报凭据。

管理员在“主机”页注册本次VM，取得host UUID及只显示一次的主机令牌。Agent-only机器先创建权限0700的`.local`目录；用本机安全编辑器把令牌写入VM的`.local/agent-token`，权限0600；该令牌与用户登录会话分离。然后生成配置：

```sh
chmod 600 .local/agent-token
sudo python3 scripts/cloud_agent.py \
  --host-id '<registered-host-uuid>' \
  --api-url https://localhost:8443 \
  --token-file "$PWD/.local/agent-token"
sudo env SSL_CERT_FILE="$PWD/.local/deploy/localhost.crt" \
  ./host-agent run --config "$PWD/.local/agent/config.json"
```

配置脚本不读/复制/打印令牌值，不覆盖已有配置，默认显式采集全部UID（focus_uid=4294967295），spool写到本项目`.local/agent/spool`。Agent严格检查配置、HTTPS根地址和BTF原型，拒绝重定向；遇不兼容挂点直接报错，不能降级成fixture。

配置脚本先校验端点、服务资料、BPF 对象和状态路径，再创建目录；链接目录或 Windows junction 会被拒绝。发布和证据包同样拒绝链接源和链接输出，递归排除私有状态、密钥及数据库文件。配置失败时保留现有配置与外部路径。

若被监测VM与管理VM分开，可在被监测VM建立已有授权的SSH隧道：`ssh -N -L 127.0.0.1:18443:127.0.0.1:8443 manager-alias`。配置API为`https://localhost:18443`，将管理节点的公共CA证书通过可信通道传来并设SSL_CERT_FILE。这里传的是公共证书，不传管理节点TLS私钥。当前包不提供公网监听或防火墙修改脚本。

本次“云端采集、回传本机”采用另一方向：本机额外TLS API只绑定`127.0.0.1:18443`，`scripts/cloud_link.py --config <项目.local内配置>`通过已保存的SSH身份申请云端`127.0.0.1:18443`反向转发。云Agent使用`https://localhost:18443`和传来的公共CA，TLS私钥留在本机。helper固定回环、校验SSH指纹、并发及重试有界；仍应实际核对云端监听地址，不能由请求参数推断SSH服务端一定按要求绑定。此路线的启动顺序、证据和停机状态见[云端回传实录](cloud-agent-local-backhaul.md)，无需为API/数据库开放公网端口。

Web执行规则需明确服务身份，可给配置脚本同时指定`--service-exe`、`--service-uid`、`--service-name`。填真实执行映像路径，解释器服务可能是`/usr/bin/python3.12`而不是gunicorn脚本；使用专用UID避免把同UID的其他Python任务当同一服务。这里只是声明规则所需角色，不产生HTTP请求归因。服务应在采集启动后运行；启动前已存在进程的映像/cwd快照覆盖仍有限。

Agent示例的`service_profiles`默认留空。实际服务的`exe`、`uid`、`service`必须同时与生效规则`web_services`中的三元组一致；`cloud_agent.py`只生成Agent配置，不修改后端规则。先按实际身份建立候选规则、运行固定回放并通过激活门槛，再采集该服务；`rules/default.v1.json`中的身份用于fixture参考，不能当作对任意云服务的自动发现。缺少对应配置时不触发WX，不能据此认定内核挂点失败。

当前Agent的`cwd`未采集、始终为null，`task_boundary`也始终为false；依赖cwd的维护允许条目和跨进程任务边界，只能保留为fixture规则验证，不能称为真实采集覆盖。冻结模型快照尚未纳入告警窗口内的历史sensor丢失区间；本地或主机当前健康计数不能证明该窗口完整。

## 4. 分项验收

Agent-only VM的配置工具只需系统Python3。行为验收还需要项目虚拟环境和`backend/requirements.lock`依赖，按第2节前两行准备即可，不要求安装Docker。发布包已有无害助手，live脚本优先使用它，不要求VM上安装C编译器。

在VM上先执行`python3 scripts/cloud_preflight.py --role agent --load-probes`、`doctor-live`，再执行`live-process`、`live-file`、`live-tcp`、`live-ingest`、`live-detection`。在同一个受保护的shell中设置`SSL_CERT_FILE`为管理端公共CA路径、`AGENT_CONFIG`为配置绝对路径；所有Agent子进程与HTTP检索都必须沿用同一证书信任。例如在该shell内：

```sh
export SSL_CERT_FILE="$PWD/.local/deploy/localhost.crt"
export AGENT_CONFIG="$PWD/.local/agent/config.json"
.venv/bin/python scripts/run.py doctor-live
.venv/bin/python scripts/run.py live-process
.venv/bin/python scripts/run.py live-file
.venv/bin/python scripts/run.py live-tcp
```

Agent-only VM改用实际传来的公共CA路径。LIVE_VIEW_TOKEN/LIVE_ADMIN_TOKEN仅从受保护环境提供，实际值不写命令行或证据；用`sudo`启动验收shell时明确保留这些变量和SSL_CERT_FILE/AGENT_CONFIG，不能假设默认sudo会传递它们。模型条件具备时另跑`live-model`。live脚本当前按实验回环端点设计，跨VM通过本机SSH隧道连接。

本次`live-process`/`live-file`/`live-tcp`分别确认30/14/17条助手相关事件，`live-ingest`确认61条，`live-detection`确认90条并覆盖四类候选；它们不是全部背景事件数量。当前live脚本会等到探针全部挂载、ring reader打开并收到匹配PID/host/epoch的ready文件，才运行独立助手；每run使用独立私有spool，停止采集后执行flush，再核对入库与告警。独立spool不改变host/boot/live分区，也不绕过检测容量。

`live-model`只计入本轮取得新claim的real attempt、同一attempt返回证据ID的只读工具及其发布结果。命中自然键的旧终态结果或另一worker已claim时明确blocked，不以旧成功证明当前凭据或网络可用；未记录响应时不猜测网络状态。2026-11-05四个合成回放已有真实DeepSeek接口/工具校验，结果均partial；本次单个云端live告警首轮确有2183输入/17输出token及`get_alert`工具元数据，取得8473字节工具响应后因`round_input_exceeded`失败。完整provider原始响应体未保存，不能将元数据当作完整响应或成功解释，也不能将单次smoke冒充四案例live-model或研究效果。

Live验收HTTP客户端显式排除环境代理，同时用SSL上下文保留`SSL_CERT_FILE`信任。`live-detection`分页读取规则，临时激活前后将原版本、候选ID和状态同步到本次`rule-versions.json`；激活及恢复使用`expected_active_version_id`比较交换。管理员期间启用新版本时保留其变更，并把无法完整恢复的状态写入checkpoint。告警仅按本轮确切配置版本集合在恢复前捕获，结束后再核对其种子均来自本轮原始事件，保存捕获副本；不把旧run的`live-*`告警算作本次通过。

若中断后需恢复，保留原失败checkpoint，使用已授权的本机/SSH隧道和相同CA信任执行：

```sh
.venv/bin/python scripts/run.py live-rule-recovery \
  --checkpoint artifacts/<original-run-id>/rule-versions.json \
  --api-url https://localhost:8443
```

`LIVE_ADMIN_TOKEN`仍只从环境读取。恢复只处理仍为记录中临时ID的版本，冲突不覆盖管理员版本；新恢复结果写入新run目录，原checkpoint不改写。本次受控live-detection已实际激活规则、捕获本轮候选并恢复原生效版本；并发冲突及中断恢复的更广泛场景仍须分别查看对应回归证据。

验收必须核对短进程、成功/失败exec、非主线程exec、open/EOF/正数字节、同路径不同对象、TCP pending/established、主机/boot/空间隔离和原始事件ID。每条命令都经`python scripts/run.py <target>`或Make同入口记录命令、退出码、源码与环境摘要。

管理页新增“检测队列”（仅admin）：显示queued/retry_wait/blocked、尝试次数、错误和分区，填写理由后可重新排队并留审计。不能靠反复重试绕过容量上限。detector现在对异常任务持久退避，5次失败后blocked；忙分区和坏主机不阻塞其他主机。

## 5. 容量、停机和剩余门槛

当前每host/boot/space保留分区**最多10,000事件**，还没有滚动检查点/保留策略；达到上限会明确blocked，后续原始事件仍可入库但该分区检测停止。按200事件/秒持续运行，一个新分区约50秒便达到该规模，因此现阶段适合受控短期试验，不能作为长期生产云主机防护上线。不要删除冻结快照仍引用的事实来绕开限制，也不要把回放切空间当live恢复措施。

SIGINT/SIGTERM会关闭ring reader、排空已解码队列并落盘尾批；退出时尚留在内核buffer的数量仍标为未知缺口。spool容量256MiB、TTL24小时；网络中断/ACK丢失保留原批次重试。模型失败不影响规则告警与人工复核。systemd配置仅为可选模板，本轮没有安装服务。

需要排空时，先正常停止使用该spool的Agent，保持管理端TLS/回传链路可达，再运行：

```sh
sudo env SSL_CERT_FILE=/absolute/path/manager-ca.crt \
  ./host-agent flush --config /absolute/path/agent-config.json --timeout 300s
```

flush仅发送既有spool，不加载BPF、不创建epoch，不改变原始事件ID；默认90秒，允许总截止至10分钟。它复用严格ACK、认证暂停及隔离语义；存在隔离/未确认批次、超时或错误时非零退出，不能只见pending为0就宣称成功。恢复模式不执行正常运行的TTL过期或隔离淘汰，不调用Put；失败后保留原始批次及私有配置供恢复。当前没有run/flush跨进程spool互斥，不得同时操作同一spool。

本次旧spool在停止采集后以300秒截止实际确认171批，pending/quarantine为0；所有成功及失败运行写出的11,725个原始ID与数据库集合一致，但超过10,000后实际118任务容量blocked、141成功。没有删除事实、轮换host/boot或换空间绕过上限。最终无本轮原生采集常驻，额外TLS/反向隧道已停，临时验收登录已撤销；保留的配置和凭据须继续按私有文件保护。

收到413时，原始父批继续保留在spool作为恢复依据，派生请求使用确定性子批ID及原event_id，沿用父批创建时间；部分子批已ACK后重启可幂等重试。只有全部确认才删除父批；存在409/422或单事件仍413时，父批与有界结构化拒绝报告一同隔离，报告区分已确认ID和实际拒绝范围，不保存不可信错误正文。401/403会在当前Agent进程内同时暂停事件与心跳HTTP，采集仍受spool容量限制；修复受保护token文件后重启Agent再尝试。`metrics.json`中的transport暂停/重试值及loss条件计数用于排障，不能把未知内核缺口解释为精确丢失事件数。

`python scripts/run.py down`停止管理栈并保留数据库卷；先正常停止Agent，再备份数据库与spool。部署证书、主机令牌、用户会话和数据库备份都不进入发布包。完整生产能力仍需长期保留/增量检测、其他目标内核与参考负载、真实事件模型完整解释及独立研究验收。当前总体P0状态仍blocked。
