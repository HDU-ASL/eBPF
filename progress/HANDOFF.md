## 2026-11-08 本轮受控全流程已完成（当前状态）

用户要求先跑通云端模拟攻击全流程。本轮第四次 `artifacts/20261108T095451Z-live-fullflow-f171ae` 与远端 `20261108T095526Z-live-detection-e1d39a` 最终退出0、四类正向断言通过，836个新增捕获事件（90个助手事件）；Agent退出0、flush32批/0pending/0隔离、handoff released、规则CAS restored、临时会话注销200后验证401、额外TLS/SSH按创建身份退出、两端18443均关闭。没有云端常驻Agent/自启动；原本机四进程和API/Web200见 `artifacts/20261108T100629Z-dev-status-933632`。本轮真实过程已结束，没有需要续接的exec/model/CUA会话。

新真实模型 `artifacts/20261108T095704Z-live-model-6002a0/real-model-results.json`：四类均新job、tool_context_version4、真实DeepSeek、完整seed供给、无模型上下文裁剪、有效引用，技术status pass；job和analysis均partial，strict/evidence_complete=false。实际SF为2seed的open候选，7seed完整压缩只在离线/fixture证明；WX保留原始truncated。合计input20123/output2788，预算不提高，模型仅冻结快照只读。RS自由文本摘要的exec/connect顺序与原始事实不符，保留输出和人工核验要求，不能把结构验证当语义正确率研究。

只读对账 `artifacts/20261108T100343Z-fullflow-review/fact-reconciliation.json`：全部11次已捕获集合共18398唯一事件，与PG同host/live集合及payload摘要一致，missing/extra/changed/corrupt=0；原11725条摘要不变；418个检测任务全succeeded。118个旧capacity blocked已通过API理由审计显式重试并全部完成，私有备份在.local/backups保留。检测器为64MiB完整历史有界重建，非持久增量，不能无限持续采集；不得删除历史或换host/boot/space绕过。

最终固定源码 `7bc6266c53674a9606b52ba872eb528ea8872086c1667ae63690abf90a2f4989` 的 CI `artifacts/20261108T100546Z-ci-e2beee`：879 Python passed/1skip、Go全包、115契约、Agent/前端构建通过，源码前后相同。32项handoff/清理保护回归 `100457Z-test-live-handoff-11e432` 通过；最后增加本机release原子不覆盖并发冲突、已知远端run缺checkpoint时failclosed保留恢复通道，异常路径仅fixture验证。Windows原生access violation历史仍按ADR022保留、归因未定。

最终统一 acceptance `artifacts/20261108T101348Z-acceptance-f06e65`（打包前一版100757Z亦保留）：子命令exit3、runner exit1为真实剩余门槛，DOC/SENSOR/PIPELINE/DETECTION/UI基本gate pass，ANALYSIS partial、OPS/RESEARCH blocked，P0_complete=false。S07已按实际远端manifest顺序导入4次运行；S09 cloud_live_flow技术pass与旧cloud_live_model失败分别保留。完整身份/合法对照/隔离/故障负例、模型语义质量、正常主机小时/云端性能长稳、fresh Docker首启仍未完成。

最终发布包 `artifacts/20261108T101211Z-release-package-3cce3d/hostsec-0.1.0-linux-amd64.tar.gz`，326文件，SHA256 `92f8a6fec2756911c95a8c37171e2ebccda76e85ed6178ac2aa935543a87d619`，源码7bc6266c…f4989、制品字节与既有云端一致。包保持runtime_qualification=not_run，不能把打包等同于fresh部署；真实云端证据按上文精确run引用，不再覆写云端版本。额外只读清理证明和已知凭据值不在公开证据的检查见综合artifact目录；前者明确远端临时session文件不存在和Agent run数0。

可运行变更、部署说明及操作证据详见 `progress/REVIEW_20261108_FULLFLOW.md`、`docs/cloud-agent-local-backhaul.md`、ADR017/022，综合结果见 `artifacts/20261108T100343Z-fullflow-review/results.json`。网页已实际查看4类正确新模型job和原始事件；截图在该模型目录ui-*.png，浏览器2/tab4保留为交付，CUA completion已发送。保留进入时全部未提交改动，本轮没有Git提交/推送。

下一步补独立负例与研究，再设计持久增量/检查点后扩大持续采集。若重跑，使用 `python scripts/run.py live-fullflow --config .local/cloud-fullflow.json --phase simulate`，等该run handoff、用新run和私有验证会话执行统一live-model；在hold600秒内使用 `python scripts/run.py live-fullflow-release --run-id <exact-run>` 原子释放，禁止直接写release.json。保留失败，不复用已撤销session，不把旧结果套到新job。

## 以下为本轮早期进行中快照（历史，仅用于追溯）

09:51 UTC最新：最终一轮固定源码CI artifacts/20261108T094211Z-ci-edad62 为850通过/1skip，Go/115契约/构建通过，前后摘要7d49fefbdeffe587f872f15ab45441effc025f8a81e666bf8dcc17cddfb47cb3；原生AV历史仍按ADR022保留归因未定，未声称压力稳定性完成。coalescing截止时刻修复test-rules95通过（093940Z-test-rules-014fa6）。manager 094117Z-manager-refresh-c31f6d已加载context3，14639既有事实摘要不变。

第三轮 artifacts/20261108T094124Z-live-fullflow-27771a /远端20261108T094201Z-live-detection-70ecef 完成四类动作、Agent停止、ACK0pending/0隔离及90helper事件。新模型 artifacts/20261108T094409Z-live-model-7e7bf8 四类均valid发布partial、references有效、technical_completed=true；严格seed/context gate为整体partial：RS/DX/WX均pass全seed无裁剪，SF7seed仅3进入模型，get_alert完整工具7537bytes导致最终请求估计13072>12k。不得把该partial记四类严格pass。已在09:50左右写本机release.json让远端CAS恢复（controller exec session44034待收尾，model62204已结束），避免再拖hold超时。临时session路径属.local/fullflow-20261108T094124Z-live-fullflow-27771a，不公开值。

model_context正在context4：无损共享sources/重复结构，保持主要fact_id/edge_id原值、ledger里完整事件ID及顺序可展开，争取7seed完整进入12k，不加不可靠bytes除法/不取消额度。等其回归绿后再manager-refresh加载4，确认上轮临时组件清理后新simulate（第4轮）；用新run调用.local/fullflow-live-model.py --run <新run_id>（不加retry，精确新4告警）。最终须4个report.status=pass、seed全served、无context_limited及真实引用，然后网页验四类、release、清理、对账和acceptance，不能只据technical_completed布尔通过。v3已修时间顺序输入提示并记录白名单validation_errors，但v2历史失败原因仍未知。

09:36 UTC续接：首轮bf8a41已失败并完成临时session撤销401、TLS/link按身份退出和两端18443关闭。第二轮 artifacts/20261108T092154Z-live-fullflow-cd92c2 先严格补传首轮5批，全部2117原始事件入库/缺0，随后远端20261108T092236Z-live-detection-e399b9四类无害动作、Agent exit0、flush34批/0pending/0隔离、90个helper事件及四类候选断言已完成，但模型debug超过600秒hold，远端最终live-detection为fail（handoff timed_out），CAS规则恢复和临时组件/凭据清理均pass。当前无云端常驻采集/临时回环组件；原管理栈仍运行。

真实model-v1 artifacts/20261108T092508Z-live-model-338534：SF/DX技术pass，RS上下文裁掉seed、WX零事实，整体fail。v2用新config和同告警新job重试（--retry-live-flow），artifacts/20261108T093313Z-live-model-cfb31e：SF/DX/WX技术pass且全seed/无工具裁剪；RS完整3seed/4facts到达后仍analysis_validation_failed，整体fail，旧结果均保留。未保存具体validator enum，不能声称已知timeline是根因；model_context正在v3补安全枚举和规范排序提示，不取消校验、不存raw未验证模型文本。当前管理端由093303Z-manager-refresh-edf967重载到context2，14639事实完整摘要未变。下一轮须等v3回归、manager-refresh加载新配置，再新simulate、以新run handoff运行.local/fullflow-live-model.py --run <新run_id>（默认fresh）。不要复用已注销的cd92c2验证session。

当前三子任务：model_context修v3并完成新cloud_live_flow汇总（77项acceptance已过，v3后须再确认支持）；pagination_review已冻结retry脚本/46unit通过；detector_capacity正核对coalescing是否误认证未来retry_wait任务。Cua当前browser2/tab4（paginationTab）在本轮DX详情，已真实读取v1/v2解释，截图各模型artifact/ui-download-v*.png；本turn尚未发送completion_summary，最终新流程网页验完后应立即发送。父级执行session10178和49365/33229都已结束；没有仍在模型调用的进程。未提交/推送。

用户要求先跑通一次云端模拟攻击全流程。检测器改为完整历史分页/字节和派生资源预算、DBAPI executemany，不能宣称持久增量或无限监测；模型新增冻结tool_context_version=1及无损共享引用/闭合证据分页，安全预算不取消。固定源码a4a807232e1661fd462afcf14db18d1b42f14791ebc67c0d72aef3fa710c3cc3的CI artifacts/20261108T090915Z-ci-636945：816通过/1skip、Go/115契约/前端构建通过，源码前后相同。此前Windows大绑定AST的native崩溃证据090532Z保留；现已绕过该触发路径，未改全局依赖。

真实 manager-refresh artifacts/20261108T091133Z-manager-refresh-4c9107 已先pg_dump并校验私有backup，再按身份重载API/analyzer/detector、保留web，API理由审计重排118个live容量blocked任务且全部成功；原11725事件ID+digest集合摘要不变，目前293任务成功。新进程身份写.local/dev/pids.json，DeepSeek凭据仅进本机API/analyzer环境。

首次本轮simulate artifacts/20261108T091200Z-live-fullflow-bf8a41 对应远端20261108T091244Z-live-detection-2b1d63：四套助手exit0、Agent exit0，但90秒flush超时，34批已发/5批pending/0隔离，未进入模型handoff；规则已CAS恢复restored。失败不得改写。控制端仍在取回证据和自动清理，活动runtime记录在.local/fullflow-20261108T091200Z-live-fullflow-bf8a41/processes.json及validation-session.json；不得公开后者。TLS/SSH是本项目18443回环临时组件；确认远端结束和规则恢复后才能撤销session、停止。原8000/5173/PG/两个worker保留。

为下一次复验，scripts/live.py已增加有界LIVE_FLUSH_SECONDS；orchestrator计划设300秒且采集早已停止。cloud_fullflow新增--recover-config精确补传上述旧run的保护配置/root/.local/share/hostsec/agent-20261108T062417Z/.local/live-config/71e7168b47e64de998e55c241e771850.json，保留旧失败，再做新run。SFTP证据取回已增加8个有界prefetch请求和不变文件缓存，避免高RTT逐32KiB取回过慢；新run前需将可信上一上传live.py摘要（来自旧run uploaded-scripts.json）加入.local/cloud-fullflow.json允许清单，不能信任任意远端改动。

新live-model --live-alert-file由精确四类新live候选经API冻结并交给常驻analyzer，不再自行claim。handoff发布在Agent停止/ACK成功/四类断言后，最长600秒待分析，写本机私有release.json后远端才CAS恢复规则。最终要验证真实模型发布、引用、网页、回收回环组件和凭据。live因sensor_coverage_unqualified等天然缺口会诚实partial，技术闭环与证据完备分别记录，不能为通过删缺口。旧完整P0/负例/研究未完成状态仍保留。尚未提交或推送。

## 2026-11-08 去除玻璃绿色偏色

按用户新参考图，仅修改web/src/style.css的host-card/SSH玻璃覆盖块：删除暖黄与淡绿底层、只读绿字和有色阴影，改为白色透明层及中性黑影，弹窗blur36px/saturate45%/brightness1.06，保留白边高光、暖纸背景、尺寸布局和灰蓝按钮。关联主机/凭据/指纹框同步中性化，减少透明度遮罩也去绿。原有不支持模糊、减少透明度及强制颜色回退顺序保留；本轮只做源码复核，未模拟这些模式。

web-check 20261108T083255Z-web-check-7c2f51通过，退出0，源码6f74f285083c4b04df8cde93e559d18f833130d16ec71147f4b78d0955fd6fca前后一致。CUA查看既存已保存SSH表单及新主机空表单、禁用按钮和Esc关闭，截图/实际参数/变更patch见artifacts/20261108T083052Z-neutral-glass；没有连接SSH、读取/改动密码或启动Agent/模型。fixture工程检查pass，live和real_model本轮not_run，历史阻塞和失败保持原状。未提交或推送；此修订替代前文偏绿的玻璃材质参数，历史记录保留。具体见docs/glass-ui-review-20261108.md。

## 2026-11-08 事件检索分页

按最新用户要求，仅在事件检索增加分页，保留原有未提交实现、玻璃样式及数据。web/src/App.vue 接入现有 events 游标，新增 web/src/EventPager.vue；默认20条，可选50/100，表格上下同步首页/前后页及已知页码。筛选/刷新/条数切换回首页，翻页用已提交条件；跨数据空间清空旧页；成功后原子提交记录/页码/条数，过期成功和失败均有列表代次保护。无总数API，不虚构总页数或末页跳转；未改变后端排序和事件契约。

统一 web-check 最终通过（artifacts/20261108T082133Z-web-check-c3c5a1，退出0，源码7a99fd8cd154cf66849c15ff7c0ba365e5ad50afd80fdcadbf405f485888d683前后一致）。CUA实测20/50/100、前后页、上下控件同步、草稿隔离、刷新和筛选复位、空空间/筛选末页、原始事件弹窗及390窄屏，证据 artifacts/20261108T081300Z-event-pagination；首次预览页崩溃后换页复测，保留记录。未注入网络失败或延迟竞态，此类路径仅代码审查；没有运行占用现有端口的整套web-e2e。

本轮 fixture 工程验证通过；只读查看了已有live来源记录，没有启动真实采集或调用模型，live/real_model本轮not_run，之前阻塞/失败仍按下文保留。没有提交或推送。下一步可按实际需要扩展其他列表分页；继续采集前仍须先解决下文容量阻塞。

## 2026-11-08 云端原生采集与透明玻璃界面续接

最终发布包：artifacts/20261108T073302Z-release-package-b4aa6b，SHA256 c96ee0bd4065ac70065ab6973144dff7949d409b7a1b4fea705435b12233ab85；云端313个清单文件已校验，运行期三份native制品与r3逐字节相同，未重新启动采集。综合记录：progress/REVIEW_20261108_CLOUD.md / artifacts/20261108T062417Z-cloud-deploy/results.json。

最终补记：固定源码68eb517af1a10b4614b61eb50d4e7a98859e38f89252e2bf51601d04ca593ebf的CI（artifacts/20261108T073041Z-ci-31df5b）757项Python通过、1项skip，Go全包/115契约/构建通过；源码前后相同。总验收artifacts/20261108T073229Z-acceptance-afe3bb仍blocked，case_matrix_complete=false；基本target通过与完整case partial分开。最终dev-status artifacts/20261108T073230Z-dev-status-9fb6a1四组件身份和HTTP通过。

本轮保留进入时全部未提交改动，未提交或推送Git。用户授权部署到既有云主机；未改全局配置、SSH策略、防火墙、虚拟化或系统服务，未新增公网监听。现有网页/API/PG/analyzer保留；发现旧detector退出（原因未知）后只恢复detector并核对创建身份，更新了私有PID journal。最新dev-status已修复仅API200误报，逐项核对四进程与两个HTTP入口。

界面仅调整web/src/style.css的玻璃材质，保留卡片/弹窗大小和布局；透明底、模糊和边缘高光已实际截图确认。见docs/glass-ui-review-20261108.md及artifacts/20261108T062417Z-cloud-deploy/glass-ssh-dialog.png。

云主机120.55.119.187，Ubuntu24.04.2、Linux6.8.0-63-generic、x86_64，BTF摘要见kernel-environment.json。私有部署目录/root/.local/share/hostsec/agent-20261108T062417Z；Host ID 12976eeb-baac-4c49-af2d-ff91bfdd95bf，原test1保留。20探针真实加载、process/file/TCP基本target通过，助手事件数30/14/17；ingest61和四类正向detection90通过，临时规则CAS恢复原DET-*:1。首次process/ingest失败均保留。原始事件、真值、运行版本在artifacts/20261108T062417Z-cloud-deploy/remote-evidence，不混用本机与发布包省略.github后的远端源码摘要。

修复了ready时序和采集器同步文件反馈；excluded_tgid在挂点生效前配置，只排除该活着的采集进程，不用PID串联对象。异步未知TCP诊断保持unknown。增加原生flush命令，必须先停止同一spool的run；严格ACK、超时/隔离非零、恢复不删除旧批次；未实现跨进程spool锁。验收独立私有spool仍使用同host/boot/live，失败保留私有恢复配置。

171批旧spool全部确认、pending/quarantine为0。7次真实采集共11,725唯一事件与PG逐ID集合完全一致，missing/extra均0；这不证明未知内核buffer完整。全部事实保留后，118个任务实际blocked:partition_rebuild_capacity_exceeded，141个早期任务成功。不能删事实/任务、换host/boot/space或提高门槛绕过；持续监测仍blocked，需持久增量/检查点和保留设计。

真实DeepSeek对本轮live下载执行候选发起过分析：首轮tool_calls用量2183/17，get_alert返回8473字节，下一轮round_input_exceeded而failed。无完整原始provider响应体；没有有效完整解释。旧4类synthetic冻结回放partial另记，不覆盖本次失败，不把模型接通等同闭环完成。临时cloud管理员验收session文件已删除、对应API登录已撤销401；Agent token/config和加密SSH凭据保留。

本轮native Agent/helper、额外TLS listener及SSH反向通道均已停止并复核云端18443消失；本机8000/5173与PG/两个Worker继续运行。不会开机自启。脚本/二进制仍在云端私有目录，当前不应启动无限采集。操作、恢复和版本见docs/cloud-agent-local-backhaul.md、ADR-020/021。未安装公网管理端，模型工具仍限冻结快照只读，无SSH/主机命令权限。

最终矩阵须运行acceptance重新生成：基本target pass不等于完整case pass。C02–09/C11–15等真实PID复用、权限拒绝、网络/ACK故障、队列满、合法对照和隔离负例仍partial；真实供应商负例未实测的子项保留partial/not_run。C23实际模型解释fail。最新独立口径单测56通过（072949Z-test-acceptance-22b068，源码68eb517af1a10b4614b61eb50d4e7a98859e38f89252e2bf51601d04ca593ebf）；整体CI/发布与最后DoD以本节后追加记录及progress/REVIEW_20261108_CLOUD.md为准。完整P0仍blocked，Docker首启、独立研究、长时性能和正常主机小时尚未完成。

下一步先解决11725事件分区的安全增量处理与模型单轮上下文预算，再补case矩阵缺失的真实负例和故障；不要直接重试这118个容量blocked任务，也不要用回放替代live。仅重跑操作可用的fixture；真实验证需新证据并保留旧失败。

# 续接交接

## 2026-11-08 记住SSH凭据与免重复输入密码

用户明确要求添加后免重复输入，现替代前文初版的“不保存密码”策略（ADR-019）。新增0004及按host/owner隔离的Fernet密文表；key从环境或受保护文件只读加载，API绝不自动建/换key；真实项目key在忽略的.local/ssh-vault.key，Windows DACL仅当前用户/SYSTEM/Administrators，值不进入证据。Compose只API挂载key，prepare保留key及丢失标记，模型工具仍无SSH/凭据权限。前端默认加密保存，已保存隐藏密码，支持更新/忘记，删除会关闭该账号该主机终端。

统一test-ssh 133通过/1skip，test-deploy52通过，web-check通过；最终CI artifacts/20261108T061102Z-ci-5dead5 为660通过/1skip、Go/115契约/所有构建通过，源码前后一致 d091810b4817b517cd14e1b94508ad100f376d6adf597d0100cfc4ddaa48a934。skip是Windows无创建测试symlink权限，未改系统设置。测试只用随机key/临时路径/UUID PG，未读真实key或密码。

已按本次授权为cloud-120.55.119.187真实保存一次（Host12976eeb-baac-4c49-af2d-ff91bfdd95bf），关闭重连无需输入；本地API等全部重启后再次无密码输入登录并收到SAVED_AFTER_RESTART_OK/root。PG只有1条本管理员的密文凭据；原2主机/1SSH资料/106事件保留，Agent心跳仍空。证据 artifacts/20261108T061216Z-ssh-remember；0003→0004及0004重启均先pg_dump、校验archive再启动，非敏感保留记录在该目录。主密钥和私有备份不得删除/重建或入Git；将来丢key要恢复对应原key，不能用新key假修复。

本地服务最后dev-start artifacts/20261108T061255Z-dev-start-50649d，readyz0004；网页留在已保存凭据的连接表单，点击直接连接即可。仅平台保存凭据，未改变云主机账号密码、安装Agent、加载内核、修改全局配置、安装全局服务或部署公网；real_model本轮未调用，sensor live仍未运行。初次key provisioning因relative_to路径失败未建文件，改绝对路径后验证ACL/roundtrip通过。未提交/推送。

## 2026-11-08 替换云服务器真实 SSH 验收

用户提供120.55.119.187/root，按默认22端口实际原生SSH登录成功；网页添加cloud-120.55.119.187成功并打开真实终端，Host UUID 12976eeb-baac-4c49-af2d-ff91bfdd95bf。ED25519指纹SHA256:JC/A1CKypJnU/W3b9mxlb6ozuhTT9DK6JTlLKW+w1M8两入口一致并固定；这是首次使用记录，未宣称独立带外验证。密码仅认证，不存文件、PG或证据。原test1保留，当前2主机/1SSH资料，106原事件未变，Agent心跳仍空。

实际只读结果：Ubuntu24.04.2 LTS、Linux6.8.0-63-generic、x86_64、uid0、Python3.12.3；BTF及tracefs两个events路径可读，findmnt返回两个tracefs挂载。原生SSH与网页真实登录通过，但没有上传/安装/启动Agent、加载探针、修改系统配置或安装全局服务；doctor-live/行为/入库/检测仍未执行，模型本轮未调用。自动化逐字符快速输入曾触发100帧/秒保护，重连后通过粘贴执行成功，未降低保护。证据 artifacts/20261108T055631Z-cloud-ssh，源码仍为 f81bac438d777583fa343dae041580dff27cd98ceb30fdec68301e3b1f21b79e；本轮无代码改动或重复CI。

网页留在已连接的云主机终端供用户使用，闲置10分钟/最长1小时按既有策略关闭；重连需重新输入密码。旧WSL目标不再排查。下一步准备版本一致Agent、主机上报令牌和可信HTTPS路径，按分项命令做真实加载/行为验收；本机API仍为回环HTTP8000，不能直接配置给Agent，不开放公网。

## 2026-11-08 网页 SSH 主机接入完成

按用户明确要求新增主机页SSH弹窗和xterm交互终端，可给原test1补充SSH配置，原注册降为手动Agent身份入口。密码只用于当次认证，PG只存endpoint/用户名/指纹，SSH会话按管理员与登录token隔离并限额/超时，Origin检查，模型工具权限未扩大。0003新增ssh_hosts，0001/0002未改；先pg_dump再迁移，原账号/主机/事件/事实均保留。详见ADR-018、frontend-workbench、operations。

握手自审发现Paramiko timeout可在active=true时返回，已修复为明确等待协商完成并检查KEX/session/key；错误日志隔离且只给枚举。最终CI artifacts/20261108T054212Z-ci-65cd70：617项Python、Go全包、115契约及所有构建通过，source前后一致 f81bac438d777583fa343dae041580dff27cd98ceb30fdec68301e3b1f21b79e。专项92项通过 artifacts/20261108T053919Z-test-ssh-f43e73；更早77/85/610项记录保留，不混合为最终计数。

CUA真实SSH协议/WS/xterm端到端只用独立UUID库和合成SSH shell，支持whoami/pwd/echo/exit、不执行OS命令；首次pin、输入输出、390布局、关闭重连、错误密码和退出均通过，证据 artifacts/20261108T053813Z-ssh-ui-review。fixture已停止并删除自有库/凭据/key，原应用仍有1主机、0 SSH资料；未把SSH成功写成Agent心跳。同IP跨端口cookie在测试中覆盖过原登录，已恢复原账号并留在添加SSH主机空表单；账号未重置。

原WSL目标后来TCP可连但无SSH banner，用户明确要求停止排查，准备换云服务器；不要再追查旧目标或自行升级重启。新云SSH与Linux采集live待验收，real_model本轮未运行，已有DeepSeek历史证据保留。当前仅密码认证/单API实例，尚无修改既存endpoint/公钥信任UI；不自动部署Agent，P0完整DoD仍blocked。最终本地服务经dev-start重启 artifacts/20261108T054502Z-dev-start-805bbb，readyz0003；私有备份在.local/backups，非敏感保留记录见本次UI证据目录。未提交/推送。

## 2026-11-08 目标 WSL2 SSH 连接及只读检查

用户提供目标 leaf@192.168.5.23:2222，实际 SSH 认证成功，指向 Ubuntu24.04 / x86_64 / 5.10.16.3-microsoft-standard-WSL2 / Python3.12.3。凭据仅交互认证，不写入文件/证据；主机公钥保存在忽略的 .local/ssh_known_hosts。检查后 SSH 正常退出，未停止远端 sshd 或本地应用。

BTF目录/vmlinux不存在，tracefs两个events路径不存在；sudo组成员但 sudo -n true 要求密码，未尝试提权或加载探针。现有Agent严格要求BTF；当前本机API仅HTTP回环，仍需可信HTTPS接入。未挂载tracefs、升级WSL、重启、修改全局配置/防火墙或安装服务，也未注册新主机/上报伪心跳。WSL更新与用户安排的重启后再检查；SSH端口转发是否继续可达需复查。详细命令、退出值、环境和源码摘要见 artifacts/20261108T052033Z-remote-ssh-preflight-1fc752；S00/S11追加只读前置阻塞证据，未覆盖原doctor-live执行结果，fixture/real_model未重跑，Linux行为live保持未完成。

## 2026-11-08 毛玻璃样式

已在保留全部既有未提交改动的基础上修改 web/src/style.css：卡片/导航/筛选采用暖白半透明、容器背景模糊、白色高光与浅阴影；保留纸纹及灰蓝。web-check通过：artifacts/20261108T044628Z-web-check-f352df，源码前后相同；1280/390px浏览器视觉复核及截图见该目录 visual-review.json。仅样式调整，不新增live/real_model验收，不创建回放/分析任务。页面已回到总览且恢复默认视口，本地服务继续运行。

## 2026-11-08 用户要求打开网页

已先用 pg_dump 备份原应用库至 .local/backups/web-start-20261108T044028Z/hostsec-before-start.dump，pg_restore --list 校验通过，再经 dev-start 启动本地 API/detector/analyzer/Web。应用库已从0001升级到0002，原事件/事实/边/快照/分析结果/账号/主机行数均未减少。此前“原库仍0001”的记录是历史状态。

启动证据 artifacts/20261108T044029Z-dev-start-8948e9；本机 http://127.0.0.1:5173，API 127.0.0.1:8000。使用本地保存的DeepSeek凭据注入子进程，未输出值；启动后四个进程和本地PG继续运行供用户访问。此操作仅为启动和页面打开，不增加网页到真实模型或Linux live验收结论。停机用 scripts/run.py dev-stop，必要时再 localdb.py stop。账号沿用 .local/dev-admin.json，不重置已有密码。

## 2026-11-05 DeepSeek 实际接入

用户要求试用 DeepSeek 并提供凭据；凭据仅保存在忽略的本地目录，不进入代码/证据。新增 MODEL_PROTOCOL=deepseek 显式冻结协议、标准工具/json_object/max_tokens/thinking disabled、prompt v2（保留 v1）、完整请求预算计量、证据取得后的预算收尾；独立 API/detector/analyzer 与只读边界保持。部署和接入见 docs/deepseek-setup.md、ADR-017，详细证据见 DEEPSEEK_20261105.md。

最终源码 SHA256 28d4100f4cb048d8d223f9a4cb5de3b3a880d32f69c30ac7a9ed81ad7ec178f8：CI artifacts/20261105T040828Z-ci-cf470c（538项Python/Go/115契约/全部构建）；test-analysis 041259Z-test-analysis-e43ad6（92通过）；security 041239Z-test-analysis-security-757c32（7通过）；真实模型 041135Z-live-model-a3ec58（4/4通过，各2轮/1次工具、partial，输入20959/输出2188 token）。各最终运行源码前后相同。前两次真实失败均保留；第二次有并行验收汇总代码变化，不作最终冻结证据。

real_model 通过范围仅为四类合成回放上的真实接口/只读取证/结构及引用校验；live、独立研究及Linux/Docker门槛仍未完成。人工抽查发现敏感文件输出把文件生命周期缺口误解释为进程生命周期，见最终目录 semantic-review.json；结果原文未改，不能宣称模型准确率或语义全部通过。保守预算可能较早关闭进一步工具查询；尚未验证复杂大快照。应用库未迁移；临时模型/测试库清理，最终资源状态见本次记录。没有启动带凭据的前端开发服务，后续使用需按接入说明给API和analyzer配置环境。

## 2026-11-05 前端工作台优化

本轮从干净51fdc47继续，详情见 [前端复核记录](REVIEW_20261105.md) 和 ADR-016。已优化总览下钻、已提交筛选/分页、证据阅读顺序、中文摘要、详情刷新、独立复核草稿版本、原文弹层键盘操作及390px布局。按用户参考图采用暖纸纹、蓝蝶点缀，最终以灰蓝替代陶土红。

最终 web-check：artifacts/20261105T032647Z-web-check-14faa0；最终 web-e2e：artifacts/20261105T032706Z-web-e2e-04b821，均通过且源码前后相同，SHA256 e3878a4430708eba96df3afea27ad56e919e91f15e7b493b483328ce58ca1131。真实Chromium/隔离PG仅属fixture；live/real_model及原10,000事件上限保持未完成。原应用库仍0001，测试临时库清理、本轮本地PG停止；本轮没有重跑509项历史综合测试。

操作说明 docs/frontend-workbench.md；图片约7.43MB、首次加载成本待优化。后续仍优先容量与具备资源后的Linux/部署/模型验收。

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
