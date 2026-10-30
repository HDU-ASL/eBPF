# 续接交接

## 2026-10-30 持续两小时功能复核

本轮从干净的44cf7d9继续；实际起止、最终验收及剩余限制见 [持续复核记录](REVIEW_20261030.md) 和 session_20261030.json。新增ADR-014/015。最终CI：artifacts/20261030T055922Z-ci-cd7299，509项Python、Go全包、115个跨语言样例与全部构建通过；源码前后相同，SHA256 1f1925fab0e0d7e60d1371375e9e0c21125ffa917a3dab1cced2dee6d92b4c68。最终浏览器：artifacts/20261030T060030Z-web-e2e-954cca，覆盖历史告警/旧分析提示、延迟列表/凭据/分析响应与导出一致性。

主要修复：接纳顺序与逐规则迟到、跨epoch映像与exec双边、告警失效及证据fingerprint、实际身份允许条件/公共根隔离/未知文件尝试、Agent编码与413恢复/路径缓存/配置边界、租约/只读工具游标/预算/JSON/provider、部署项目与数据库路由归属、规则CAS checkpoint、验收模式/本轮模型attempt。旧快照和人工复核保留，原事件契约v1与迁移0001/0002未重写。

25分钟decoder fuzz约1.02亿次、3分钟normalize fuzz636714次均无crash；只属fixture，后续配置校验改动由最终CI覆盖。PG低速6100秒长跑在审查期间有多个源码版本，不能称为最终代码两小时性能/稳定性；完成结果以session和soak.json为准。没有真实模型调用、Linux加载/挂点或Docker首启证据。

仍有10,000事件分区上限/无滚动检查点，Agent cwd=null和task_boundary=false，历史传感器健康未冻结、OS DNS不可强停、登录限流单进程。live/real_model/研究DoD保持blocked。测试仅用UUID数据库，原应用库不迁移或清理；临时库清理、打包和推送以本轮收尾记录为准。

## 2026-10-29 正确性与资源边界复核

本轮用户要求继续优化项目、检查问题，从干净 Git b652cf2 开始。改动清单及失败到成功的证据见 progress/REVIEW_20261029.md，边界决定见 ADR-013。验收源码 SHA256 为 28cf7eae646ba82deb09bf27711742caaa33658ee785d2e98da9a3ef09817b44；CI 和浏览器运行前后相同。

已修复：Agent 错误响应按状态处理、完整 ACK 校验、损坏旧 spool 不能冒充幂等成功；历史 TCP 发起映像不影响当前映像、失败连接释放 owner 且 pending/代次隔离保留。检测队列可越过 100 个忙任务；Web 分支按 fork 的实际 exec_seq 和完整事件序绑定 worker 映像，未知映像不继承旧服务，必要 worker exec 加入种子。

分析侧修复稳定 entity ID 查询、EOF 对象历史、快照摘要和种子容量、最终工具响应字节计量、非法用量与不完整用量预留、非对象 JSON 一次修复。模型 HTTP 复用后台事件循环，调用方按任务剩余期限返回；OS DNS 最多两个槽且无等待队列，饱和明确失败。Python 无法强停 OS 解析，槽占用和正常进程退出可能等待 OS 返回，不能声称解析已取消或真实模型已验证。

部署与发布增加本机 Docker context 校验、拒绝符号链接/Windows junction、递归私有文件排除、输出路径保护及配置先校验后写入。验收回放首次因现有开发库仍为 0001 而失败，事务已回滚；现已改 replay-smoke/all 使用一次性数据库，demo 和平台回放仍持久化。现有应用库未迁移、清空或删除。

最终 CI artifacts/20261029T073040Z-ci-9bcf50：271 项 Python、Go、115 个跨语言契约样例和全部构建通过。浏览器 artifacts/20261029T073219Z-web-e2e-d6cc0f 通过；规则/队列 51 项、分析 39 项、发布 24 项、部署配置 26 项通过；全部 33 个开发案例在隔离库回放。短时 600 构造事件约 449.6 事件/秒、检测批次 p95 104.6 ms，仅为 TestClient/PG fixture，不是持续 Linux 性能。新发布包及总验收以 S11/S12 最新记录为准。

外部门槛已复查：doctor-live 仍为 HCS_E_HYPERV_NOT_INSTALLED，Docker 缺失，MODEL_BASE_URL/MODEL_ID/MODEL_API_KEY 缺失；live、real_model 和完整 P0 保持 blocked。10,000 事件/分区硬上限与增量检查点/安全保留缺口仍在，不能长期生产监测。下一步优先解决这项容量问题，再在获准的固定 Linux 主机做加载、挂点、实际行为、Docker 首启、真实模型及独立研究实验。没有启用虚拟化、修改全局设置、安装服务或部署公网。

## 2026-10-23 Linux云主机续接

用户确认目标为普通Linux云主机（ECS/EC2等），暂无现成主机，要求先完善、检查与打包，之后自行部署。本轮从干净d0591ee继续，未连接云资源、未安装全局服务、未部署公网。具体步骤见docs/linux-cloud-deployment.md；功能范围见docs/functional-completeness.md；新增ADR-012。

已修复：Agent退出排空用户态队列/尾批、完整BTF原型校验、uncertain exec及连续非主线程exec身份、显式focus_uid、严格HTTPS及禁止重定向；detector坏任务持久退避/5次后blocked/忙分区跳过、管理员查询和带理由重试；快照partition→alert统一锁序；新增0002保留数据迁移；容器普通用户secret读取、非root Nginx/TLS/只读根、Linux wheel/C++依赖、镜像摘要锁定和实际build/up探测。平台增加仅admin的检测队列及恢复操作，退出清除一次性凭据。

最终CI证据artifacts/20261023T045513Z-ci-47a6fb：219项Python测试通过、Go测试/契约/全部构建通过，源码运行前后摘要相同。浏览器artifacts/20261023T045351Z-web-e2e-e17f86通过三角色、原始引用、分析取消、复核持久化、HTML文本不执行、队列重试与角色切换。发布测试12项、部署回归16项；旧0001实例升级0002保留事件/事实/任务已实际通过独立PG测试。更早失败保留，部分为新浏览器故障fixture设置错误，已修复并复验。

新入口：test-release、test-deploy、release-package、deploy-build、cloud-preflight；全部通过run.py/Make委托。release-package实际构建并输出可重复Linux amd64 tar、SHA256SUMS、ELF架构与制品摘要，含原生Agent/BPF/无害助手和管理端源码，不含凭据、工作站环境或离线Docker镜像。live脚本现在优先使用包内原生文件，目标VM无需临时安装C编译器。最终包路径和摘要见S11最新release-package及其release-package.json。

真实状态仍blocked：本机WSL HCS_E_HYPERV_NOT_INSTALLED、无Docker、无MODEL_BASE_URL/MODEL_ID/MODEL_API_KEY；用户当前无云主机。不要用交叉编译、基础镜像可拉取、Linux wheel解析或预检来代替实际Linux载入/挂载、行为或fresh Docker首启。CI手动linux-release-package工作流已经配置，本轮未在GitHub触发或验证。

每host/boot/space的10,000事件上限仍存在；容量超限会blocked但不再饿死其他主机。按200事件/秒约50秒达到该规模，发布包仅适合受控短期试验，不能宣称长期生产云端防护。后续最高优先级是持久增量投影/滚动检查点和安全保留，再进行真实内核/性能/模型/独立研究验收。现有main开发数据库未被本轮测试迁移或清理，测试均自建UUID库；用户启动dev或管理端时需正式upgrade到0002。

以下为首次实现的历史交接；新状态以本节和最新progress记录为准。

2026-10-11。用户授权本轮按执行指南 v1.0 从 S00 推进至 S12，包括实际开发、测试、部署配置和验收记录。初始仓库只有 .git，master 尚无提交；本轮文件均为新增，没有覆盖用户未提交代码。首次实现验收时尚无 Git 提交，运行版本使用源码 SHA256 标识。随后用户授权上传到 https://github.com/WhisperAutumn/eBPF.git；Git版本和推送状态以 git log、远端引用为准。构建二进制与ZIP保留本地，源码、制品摘要、验收日志和实验记录纳入Git。

先读本文件、progress/final_acceptance.json、progress/acceptance_cases.csv、requirements.csv 中每个 target/mode 的最新记录、docs/adr，再核对实际文件及 git status。历史失败不能删除，fixture、live、real_model 不互相替代。

## 已实现的工程闭环

- S00：Windows/WSL、固定工具链、真实内核/模型资源检查及具体错误记录。S01：4500 字节 C/Go ABI，严格 JSON 契约、uint64 字符串、Python/Go/TypeScript 共用115个有效/无效样例。
- S02–S03：独立 FastAPI、PostgreSQL 16 事实/队列、固定迁移、主机与用户鉴权、事务提交后 ACK、冲突/重复处理、回放隔离、稳定实体和可追溯图投影。
- S04–S06：20个 C CO-RE 程序、Go 解码/身份/映像历史、文件实际对象与结果、TCP 发起归属、未知归属诊断、落盘 spool、容量/丢失计数、有界重试和 ACK。Linux Agent、BPF ELF 与无害场景助手已交叉编译；未通过真实内核 verifier/load/attach。Windows 不支持实际 bpf2go 生成，Linux 构建入口保留真实生成步骤。
- S07：四类有界规则、候选/强证据等级、窄允许条件、乱序及迟到重建、去重和隔离；33个独立语义开发案例均有单独真值。
- S08–S09：不可变快照、七个只读工具、实际提供 ID 台账、严格引用校验、事实/假设分离、持久预算、租约 fencing、取消、受限模型 HTTP 适配及失败事实模板。FakeProvider 仅用于明确的 fixture 验证，无真实调用成绩。
- S10：Vue 3 平台、真实 API、主机/事件/告警/图/分析/规则/复核、三种角色授权、原始证据跳转、有界图展开及 JSON 报告导出。浏览器验证存储的 HTML 文本不会执行。
- S11–S12：Compose/TLS/secrets/systemd 配置、普通及独立 live CI、真实 PostgreSQL故障/恢复和 dump/restore、局部负载测量、冻结开发实验/消融/删减、验收汇总和交付包入口。容器部署和完整研究仍有必需门槛未通过。

最终执行状态以 stages.yaml 和 final_acceptance.json 为准；S00/S01/S02/S03/S08/S10 可以在当前环境验收工程内容，其余阶段保留必要阻塞。acceptance 在 P0 必需门槛未通过时返回3，不能改成成功或称为全部完成。C01–C24 的范围、模式和证据见 acceptance_cases.csv。

## 当前环境与运行

Python3.12.14 的项目 .venv；.tools 固定 Go1.24.7、PostgreSQL16.4、Zig0.14.1；Node24.19.0、pnpm11.25.0 来自 bundled runtime。依赖锁文件齐全。统一入口为 python scripts/run.py <target>；Make 同样委托此入口，支持 PLAN、RUN、PROFILE 参数。

本机数据库仅绑定 127.0.0.1:55432。中文路径 initdb 曾因非法 UTF8 失败，已改为 C:/Users/ROG/.cache/hostsec-* 本项目专用目录；未安装系统服务。连接配置位于 .local/runtime.json，随机开发账号位于 .local/dev-admin.json，均不可打印或打包。测试创建独立 UUID 数据库，完成后只删除自身测试库；备份还原不影响原数据库。

平台：.venv/Scripts/python.exe scripts/run.py dev-start，地址 http://127.0.0.1:5173；dev-status 检查就绪，dev-stop 停止本项目 API/两个 Worker/Web，保留数据库。数据库停机命令 .venv/Scripts/python.exe scripts/localdb.py stop。PID 和开发日志位于 .local/dev，不是全局服务。凭据未配置时 analyzer 保留 provider_unconfigured 和规范化事实。

核心复核：contracts-check、ci、web-e2e、replay-all、resilience、loadtest、experiment、evaluate、acceptance、evidence-bundle。命令、退出码、环境及源码摘要在 artifacts/<run_id>。较早记录以 environment_id 指向 S00 锁定报告，后续记录另保存每次 environment.json 和依赖锁摘要。失败修复包括 malformed JSON、迁移漂移、BPF 编译约束、ECharts core 类型引用，以及一次性故障测试受先前过期租约干扰的测试隔离问题。

## 阻塞与最短恢复路线

1. 真实 Linux 内核：WSL Ubuntu 实际启动返回4294967295，错误 HCS_E_HYPERV_NOT_INSTALLED。不得启用虚拟化、更改系统配置或安装全局服务。需使用已具备条件、获准访问的 x86_64 Linux 实验主机，锁定实际内核/BTF/tracefs/权限及挂点签名，依次运行 agent-build、doctor-live、live-process、live-file、live-tcp、live-ingest、live-detection。受保护 AGENT_CONFIG、LIVE_VIEW_TOKEN、LIVE_ADMIN_TOKEN 和 TLS 信任路径按 docs/operations.md 配置，记录真实原始事件引用，不回退合成数据。
2. 真实模型：缺 MODEL_BASE_URL、MODEL_ID、MODEL_API_KEY，只记录变量名。配置后运行 live-model，验证真实模型自主选择工具、真实用量与审计、引用/预算/降级；不允许主机命令或规则修改工具。
3. 全新部署：docker 可执行文件不存在；当前仅静态配置检查通过。需在已有 Docker 的受控本地实验环境执行 prepare_deploy、up、ready 检查和故障验收，保存实际镜像 digest；部署仅回环，无公网，不删除数据卷。
4. 完整研究：当前33个案例全部用于开发，validation/test为空，共363次开发基线/消融/删减运行。开发 B1 宏F1=1.0000 不能推断真实检出率。需独立模板族划分、真实模型基线/消融、正常主机小时、人类语义复核和无Agent/仅采集/采集加规则三组 Linux 开销，保留原始分母及失败案例。

## 明确的实现限制

每分区超过10,000条事件时 detector 明确失败，尚无滚动检查点/自动保留策略；不能直接删除旧快照引用的事实。无启动 /proc 快照，已运行进程身份缺口必须保留；cwd 未采集，真实服务身份/内核线程组退出/非主线程 exec/路径 helper/短任务完整性仍需目标主机验证。文件生命周期默认 unconfirmed。IPv6/UDP、mmap/io_uring/readv/sendfile、FD/PTY 传播、HTTP请求归因和自动阻断不在当前 P0 覆盖内。

继续工作时先复核实际资源，补齐已列阻塞；不得把 pending、EOF、open、路径或 PID 邻近关联升级为真实成功行为。所有外部验收未通过前，最终总状态保持 blocked。
