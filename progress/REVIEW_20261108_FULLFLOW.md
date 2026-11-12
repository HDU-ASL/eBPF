# 2026-11-08 云端受控全流程验收记录

用户要求：解释模型预算，先实际跑通一次云主机采集、检测、真实模型分析与网页查看，并进行模拟攻击。进入工作前已核对 Git 状态、交接、指南与 ADR；保留已有实现、未提交修改、旧失败和全部原始事实。本轮未提交或推送 Git。

## 结论和边界

第四次受控运行技术闭环通过：云端原生 eBPF → 回环 HTTPS/SSH 反向回传 → 本机 API/PostgreSQL → 独立 detector → API 冻结/持久队列 → 独立 analyzer/真实 DeepSeek → 网页证据和解释。四个模型 job 都保持 `partial`，证据完整性及完整 P0 未完成。实际模拟只在项目私有目录使用无害文件/固定标记、localhost TCP、复制执行 `/usr/bin/true` 和模拟工作进程派生命令；未实施远程交互控制、持久化、真实漏洞利用或真实敏感数据外传。

| 模式 | 本轮结果 | 证据 |
|---|---|---|
| fixture | 最终固定源码 CI 879 passed/1skip；清理保护回归 32 passed | `artifacts/20261108T100546Z-ci-e2beee`；`artifacts/20261108T100457Z-test-live-handoff-11e432` |
| live | 第四次控制器及远端 live-detection 退出 0；90 个助手事件、四类断言、32 批严格 ACK，pending/quarantine 0 | `artifacts/20261108T095451Z-live-fullflow-f171ae` |
| real_model | 本次四类各新建 job、真实响应、当前 attempt 审计、完整提供种子、有效引用；四个技术 gate pass，证据均 partial | `artifacts/20261108T095704Z-live-model-6002a0/real-model-results.json` |
| 网页 | 实际查看四类详情、各正确新 job 的已保存解释和原始事件回查；未触发重复模型调用，未代填人工结论 | 同模型目录内 `ui-reverse-shell.png`、`ui-sensitive-file.png`、`ui-web-command.png`、`ui-download-execute.png`、`ui-raw-event.png` |

云端仍为 Ubuntu 24.04.2 / Linux 6.8.0-63-generic / x86_64，原 host/boot/live 分区保留。全部历史和新增捕获共 **18,398** 个唯一事件，与 PostgreSQL 同 host/live 的集合及原始载荷摘要完全一致：missing、extra、changed、corrupt 均 0；原有 **11,725** 条的 ID+digest 集合摘要未变，**418** 个检测任务均 succeeded。本轮第四次新增 **836** 条。核对使用 repeatable-read **READ ONLY** 事务，不删除事实或改对象身份。证据：`artifacts/20261108T100343Z-fullflow-review/fact-reconciliation.json` 及可重跑的 `reconcile.py`、命令/退出值/脚本摘要记录。该集合核对不证明未知内核缓冲绝无丢失。

## 预算与修复

预算是本项目的任务资源限制，不能据此认定 DeepSeek 余额不足。仍保留 60 秒、4 轮、6 工具、200 事件、每轮输入 12,000、累计输入 36,000、输出 6,000、单工具 65,536 / 累计工具 262,144 字节。准入按完整 UTF-8 请求加 512 的保守估计，供应商响应后按真实 usage 结算，不等于供应商 tokenizer 的精确预估。

冻结配置 `tool_context_version=4` 无损共享字段/来源/关系，保留完整核心 ID 和结果；精确展开可还原原始字段、值与数组顺序。核心种子优先于额外工具，缺页/拒绝明确审计，不删除缺口，不解除引用、边、时序及只读快照校验。离线 7 种子 SF 请求估计从 13,072 降至 11,207；**本次真实 SF 仅为 2 种子 open 候选**，不能声称本次真机 7 种子已复验。

| 类别 | 本次种子/事实/边 | 实际 input/output token | 仍缺少的证据 |
|---|---|---|---|
| 反向 Shell 候选 | 3 / 4 / 4 | 4,953 / 661 | FD 关联、命令收发 |
| 敏感文件访问候选 | 2 / 3 / 3 | 4,845 / 539 | 内容读取、对象身份/生命周期；open 未当作 read |
| 下载执行候选 | 4 / 5 / 5 | 5,216 / 818 | 网络内容与文件内容的来源证明、生命周期 |
| Web 命令候选 | 3 / 5 / 5 | 5,109 / 770 | HTTP 入口、持久 WebShell 证明；保留原始 `truncated` |

四类各 2 轮、1 工具，合计 input **20,123** / output **2,788** token；工具 wire 共 16,917 字节。全部种子实际 served、`tool_context_limited=false`、引用有效、无校验错误和未知 reservation。完整原始 provider 响应体未保存；保存的是响应元信息、实际 usage、审计及通过校验的发布内容。没有查询账户余额或据此推算金额。

检测器改为 64 MiB 原始负载预检、250 ID 页、100,000 派生项边界、500 组 DBAPI executemany；合并只认证捕获快照中且开始时已就绪的任务。旧 118 个容量阻塞任务经备份、API 理由审计显式重试，均完成，原事实未变。此实现仍是**有界完整历史重建**，尚无持久增量/滚动检查点，不支持据此宣称无限持续采集。见 ADR-022。

## 真实失败与恢复保留

| 控制器 run | 实际结果与修复 |
|---|---|
| `091200Z-live-fullflow-bf8a41` | 四套助手及 Agent 退出 0；90 秒 flush 后 5 批 pending，整体 fail。下一轮显式 flush 补传，collection_started=false、pending 0，2,117 个原始 ID 全部入库；旧 fail 保留 |
| `092154Z-live-fullflow-cd92c2` | 新增 797 条，四类和 ACK 通过；模型 v1 RS/WX 核心证据不足，v2 RS 校验失败，debug 超过 600 秒 handoff，整体 fail。恢复规则并清理。v2 历史未记录枚举，不能事后断言唯一根因 |
| `094124Z-live-fullflow-27771a` | 新增 2,923 条；v3 四类有发布，但 SF 上下文仅供部分种子，严格技术 gate partial。收尾发现新增 release 文件写入竞争，远端读到空 JSON，整体 fail；规则与通道最终清理。修成完整写入后原子发布 |
| `095451Z-live-fullflow-f171ae` | 新增 836 条；v4 四类技术 pass、证据 partial；原子 release 成功，远端 live-detection pass、checkpoint restored、清理 pass |

首轮 flush 上限显式改为有界 300 秒，采集已先停止。SFTP 证据取回加 8 请求有界预取、文件大小/超时及不变文件缓存。最后额外修复本机 release 并发冲突不覆盖、已知 run 缺失/损坏 checkpoint 时保留恢复通道的保护；**这两项异常只做 fixture 注入验证，未称为真实云端故障复验**。

## 工程与版本证据

- `095648Z-ci-d2b32e`：868 Python passed / 1 skipped，Go 全包、115 契约、Agent 与前端构建通过；源码前后同为 `8e92166fa9d0dd483f66c8fceb216c5a569bf4c52e4d20bf261689b1c9c8f7fc`。
- `100457Z-test-live-handoff-11e432`：32 passed，包含并发冲突和未知恢复状态保护，源码前后同为 `7bc6266c53674a9606b52ba872eb528ea8872086c1667ae63690abf90a2f4989`。最终 `100546Z-ci-e2beee` 在此相同固定源码上 879 passed/1skip、Go/115契约/全部构建通过。
- `093940Z-test-rules-014fa6`：95 passed；`095335Z-test-analysis-5f0ac2`：107 passed；`095504Z-test-analysis-security-406ccd`：7 passed；`095504Z-test-acceptance-335e80`：79 passed；`090850Z-test-live-model-flow-5d09dc`：46 passed。各 manifest 保留自己的摘要与环境。
- 第四次远端 live-detection 源码前后同为 `99fc27856e3b53611c4cbde017463e03dc031f9afd47db8acfafe987fd3a9f28`。发布范围省略本机 `.github` 等，与本机摘要不同，不混记版本。Agent `e47ab8e0…70d02`、BPF `6e3cdd37…272e`、helper `ce96642d…75d3` 与原已核验制品逐字节相同；完整 SHA 见控制器 preflight/远端 live-assets。
- Windows 压力测试曾多次 native access violation，证据 `085912Z-test-rules-883332`、`090532Z-ci-e69292`、`093836Z-test-rules-ae5b0c` 保留。异常位置不同且未独立归因；后续通过不证明底层原生依赖稳定性已修复。未改全局配置或以跳过大样本绕过。

## 收尾和下一步

第四次远端 Agent 退出 0，handoff `released`，临时规则 CAS `restored`；本次临时管理员会话注销 200、再验 401，临时凭据文件删除；按创建身份停止额外 TLS API/SSH 通道，两端 18443 均关闭。原网页/API/数据库/两个 worker 保留，`100629Z-dev-status-933632` 四个进程身份、API/Web 200。云端没有常驻采集或自启动服务，项目内 Agent 配置、原始 spool、已保存加密 SSH 凭据保留。未改安全组、防火墙、SSH 策略、全局服务、虚拟化或公网监听。

额外远端只读检查 `artifacts/20261108T100343Z-fullflow-review/final-remote-cleanup-101049-8701.json` 退出0：本次远端临时验证session文件不存在、规则restored、项目Agent run数0、18443关闭；本地临时session文件亦不存在。受控验收曾传递该临时验证session至远端私有目录，经API撤销后删除，与长期Agent上报token分开；模型key、vault主密钥和数据库备份仍只在本机。`evidence-privacy-check.json` 对本轮324个公开证据文件比较已知模型key、vault主密钥、DB口令，匹配0；仅证明所列值未出现，不作全面DLP保证。

目前技术闭环通过仍有质量限制：RS 生成摘要/假设把 exec 与 connect 自然语言顺序写反，而结构化原始事实和规范时间线显示 connect 在 exec 之前。引用/结构校验不能保证自由文本全对，解释只能辅助复核；未改写原输出或把它记为已确认攻击。全部 `sensor_coverage_unqualified` 与候选条件缺口保留。独立模型语义准确率、合法对照/误报小时、云端性能与长稳、真实身份复用/故障/隔离负例、fresh Docker 首启等验收仍未完成。

阶段记录已导入四次远端真实 manifest 并追加 requirements，S09 新增 `cloud_live_flow` 技术 pass，旧 `cloud_live_model` 失败不覆盖。最终统一 `101348Z-acceptance-f06e65`（打包前 `100757Z-acceptance-d32787` 保留）子命令 exit3、runner exit1：DOC/SENSOR/PIPELINE/DETECTION/UI 基本 gate pass，C23/ANALYSIS 仍 partial、OPS/RESEARCH blocked、P0_complete=false。下一步补独立负例和研究，设计持久增量/检查点后再扩展持续采集，不删除旧事实或抬预算绕过。

最终可分发包：`artifacts/20261108T101211Z-release-package-3cce3d/hostsec-0.1.0-linux-amd64.tar.gz`，326 个文件，SHA256 `92f8a6fec2756911c95a8c37171e2ebccda76e85ed6178ac2aa935543a87d619`，源码与最终 CI 同为7bc6266c…f4989，包检查未包含凭据。包保留 `runtime_qualification=not_run`，本次没有将这个新归档重新解压覆盖云端；已有云端 native 三制品字节未变，真实验证按本记录中的精确远端源码/运行证据引用。归档在最终收尾索引补记前冻结，末尾打包/acceptance索引以工作区本记录和综合artifact为准。
