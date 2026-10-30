# Linux 云主机部署与验收

适用范围：普通 ECS/EC2/Linux VM，首个候选环境为 **x86_64 Ubuntu 24.04、Linux 6.8、BTF**。当前提供原生 Linux Agent、BPF 对象、无害验收助手、管理端源码/Dockerfile/Compose，以及校验清单。没有现成云主机，本轮没有执行真实云端部署；Windows交叉构建、依赖解析、静态检查均不替代 verifier、挂点或真实行为验收。

Agent 运行在被监测云主机的操作系统上；管理端运行 API、detector、analyzer、PostgreSQL 和 Web。单机试验可共用一台 VM。它能检测主机内已采集的进程、关注文件与主动 IPv4 TCP 行为，支持四类规则候选。它不等于 HTTP 漏洞扫描、云平台API审计、托管数据库审计或云防火墙，也不能把自身所在VM以外的托管服务当成本机内核对象。当前未完整适配容器身份与命名空间。

CO-RE 依赖目标BTF，程序还需分别完成加载和挂载；构建成功不是这两个阶段通过。[Linux 内核文档](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html)。本包采用原生Agent路线，不要求把云主机交给 privileged 容器；普通容器具有自己的进程/文件系统隔离边界，容器化管理端不会自动取得宿主采集权限。[Docker 运行说明](https://docs.docker.com/engine/containers/run/)。

## 1. 准备与解包

准备一台有权管理的测试VM，已有Python3.12及venv、Docker Engine/Compose、openssl，具备访问依赖镜像仓库的网络。管理端从固定清单摘要构建镜像；发布包当前包含源码与原生Agent，**不包含预构建管理端镜像或离线依赖仓库**。没有Docker的机器仍可只运行原生Agent，将数据发送到另一台管理节点。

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
python3 scripts/cloud_preflight.py --role all
```

前置检查只读，检查Linux/amd64/BTF/tracefs/权限、本地Docker/Compose和openssl，不启用虚拟化、不挂载tracefs、不改全局配置。默认不会加载探针；`--role agent --load-probes`才显式调用本包Agent的加载/挂载诊断，结束卸载。该诊断仍不能证明三类事件语义正确。Agent路线需当前参考配置要求的root权限；ARM64未验证，不使用amd64包冒充支持。

## 2. 启动管理节点

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r backend/requirements.lock
.venv/bin/python scripts/run.py up
.venv/bin/python scripts/run.py deploy-check
```

`up`在`.local/deploy`生成实验用30天localhost证书及随机口令，启动迁移和管理栈，实际验证TLS信任、前端、数据库就绪、未登录请求401、必要容器状态，并记录镜像ID/RepoDigests。已有数据库不删除；`0001`升级`0002`保留事实、事件与任务。应先备份现有数据库，再在测试实例检查升级；已有数据卷不构成“全新部署成功”的证据。

若发现已保留的PostgreSQL卷而本目录缺少原`db_password`或`admin_password`，启动会blocked且不生成替代口令。PostgreSQL已有数据目录不会因新的`POSTGRES_PASSWORD_FILE`自动改密；应从受保护备份恢复与该卷配套的原凭据，再启动。当前仍未执行真实fresh Docker首启。

默认Web只绑定VM的 **127.0.0.1:8443**，PostgreSQL不对外发布端口。通过你已有的SSH配置访问，例如在自己的电脑上运行：

```sh
ssh -N -L 127.0.0.1:8443:127.0.0.1:8443 your-vm-alias
```

然后访问`https://localhost:8443`。首次管理员用户名`admin`，随机口令只在VM的`.local/deploy/admin_password`；不要把口令或主机令牌写入命令行、日志或Git。自签实验CA需通过已有可信通道导入信任，保留证书验证，不使用`curl -k`或关闭Agent TLS校验。云安全组不需要为此开放8443或5432公网入站。

Linux上`.local`和`.local/deploy`目录0700，挂载secret文件0444，使容器内10001/101普通用户可读；宿主路径由私有目录保护。编辑模型key时先赋予文件所有者写权限，完成后运行`prepare_deploy.py`恢复只读。模型仍只用MODEL_BASE_URL/MODEL_ID和受保护model_key文件；未配置则明确失败并保留规则事实，不回退假模型。

## 3. 登记并启动监测Agent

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

`live-model`只计入本轮取得新claim的real attempt、同一attempt返回证据ID的只读工具及其发布结果。命中自然键的旧终态结果或另一worker已claim时明确blocked，不以旧成功证明当前凭据或网络可用；失败且未记录响应时网络调用状态为unknown。模型门槛回归使用注入runner，当前真实模型验证仍未完成。

Live验收HTTP客户端显式排除环境代理，同时用SSL上下文保留`SSL_CERT_FILE`信任。`live-detection`分页读取规则，临时激活前后将原版本、候选ID和状态同步到本次`rule-versions.json`；激活及恢复使用`expected_active_version_id`比较交换。管理员期间启用新版本时保留其变更，并把无法完整恢复的状态写入checkpoint。告警仅按本轮确切配置版本集合在恢复前捕获，结束后再核对其种子均来自本轮原始事件，保存捕获副本；不把旧run的`live-*`告警算作本次通过。

若中断后需恢复，保留原失败checkpoint，使用已授权的本机/SSH隧道和相同CA信任执行：

```sh
.venv/bin/python scripts/run.py live-rule-recovery \
  --checkpoint artifacts/<original-run-id>/rule-versions.json \
  --api-url https://localhost:8443
```

`LIVE_ADMIN_TOKEN`仍只从环境读取。恢复只处理仍为记录中临时ID的版本，冲突不覆盖管理员版本；新恢复结果写入新run目录，原checkpoint不改写。上述规则控制目前只有mock工程回归，真实live仍未验证。

验收必须核对短进程、成功/失败exec、非主线程exec、open/EOF/正数字节、同路径不同对象、TCP pending/established、主机/boot/空间隔离和原始事件ID。每条命令都经`python scripts/run.py <target>`或Make同入口记录命令、退出码、源码与环境摘要。

管理页新增“检测队列”（仅admin）：显示queued/retry_wait/blocked、尝试次数、错误和分区，填写理由后可重新排队并留审计。不能靠反复重试绕过容量上限。detector现在对异常任务持久退避，5次失败后blocked；忙分区和坏主机不阻塞其他主机。

## 5. 容量、停机和剩余门槛

当前每host/boot/space保留分区**最多10,000事件**，还没有滚动检查点/保留策略；达到上限会明确blocked，后续原始事件仍可入库但该分区检测停止。按200事件/秒持续运行，一个新分区约50秒便达到该规模，因此现阶段适合受控短期试验，不能作为长期生产云主机防护上线。不要删除冻结快照仍引用的事实来绕开限制，也不要把回放切空间当live恢复措施。

SIGINT/SIGTERM会关闭ring reader、排空已解码队列并落盘尾批；退出时尚留在内核buffer的数量仍标为未知缺口。spool容量256MiB、TTL24小时；网络中断/ACK丢失保留原批次重试。模型失败不影响规则告警与人工复核。systemd配置仅为可选模板，本轮没有安装服务。

收到413时，原始父批继续保留在spool作为恢复依据，派生请求使用确定性子批ID及原event_id，沿用父批创建时间；部分子批已ACK后重启可幂等重试。只有全部确认才删除父批；存在409/422或单事件仍413时，父批与有界结构化拒绝报告一同隔离，报告区分已确认ID和实际拒绝范围，不保存不可信错误正文。401/403会在当前Agent进程内同时暂停事件与心跳HTTP，采集仍受spool容量限制；修复受保护token文件后重启Agent再尝试。`metrics.json`中的transport暂停/重试值及loss条件计数用于排障，不能把未知内核缺口解释为精确丢失事件数。

`python scripts/run.py down`停止管理栈并保留数据库卷；先正常停止Agent，再备份数据库与spool。部署证书、主机令牌、用户会话和数据库备份都不进入发布包。完整生产能力还需长期保留/增量检测、目标内核真实行为、参考负载与业务影响、真实模型及独立研究验收。当前总体P0状态仍blocked。
