# API v1

开发入口 `http://127.0.0.1:8000/docs`；部署入口 `https://localhost:8443`。完整机器说明为 openapi.json，事件、批次、分析输出及七个工具的冻结 schema 在 contracts/。

| 路径 | 方法 | 权限与行为 |
|---|---|---|
| /api/v1/auth/session | POST / GET / DELETE | 登录、当前会话、退出；HttpOnly/SameSite Strict cookie，部署 Secure |
| /api/v1/admin/hosts | POST | admin；注册 UUID 主机，原始凭据仅显示一次 |
| /api/v1/admin/hosts/{id}/revoke | POST | admin；撤销主机凭据 |
| /api/v1/admin/hosts/{id}/credentials | POST | admin；confirm=true，撤销旧上报令牌并生成一次显示的新令牌 |
| /api/v1/admin/ssh/host-key | POST | admin；address/port，只握手并返回服务器公钥指纹 |
| /api/v1/admin/ssh/connections | POST | admin；name/address/port/username/password/fingerprint/可选host_id，认证后返回本次session_id |
| /api/v1/admin/ssh/sessions/{id} | DELETE | admin；仅当前登录会话所有者关闭自己的SSH会话 |
| /api/v1/admin/ssh/hosts/{id}/credential | DELETE | admin；忘记当前管理员自己的已保存SSH凭据，并关闭本账号该主机终端 |
| /api/v1/admin/ssh/sessions/{id}/terminal | WebSocket | admin及Origin校验；input/resize入帧，output/closed出帧 |
| /api/v1/agent/events/batch | POST | 独立主机 Bearer；整批原子写入，host 身份必须匹配 |
| /api/v1/agent/heartbeat | POST | 主机凭据；live 健康，最大16 KiB |
| /api/v1/hosts | GET | viewer；分页、模式、离线/降级和真实健康 |
| /api/v1/events | GET | viewer；space 默认live，host/proc/object/type/result/time/event_id固定过滤 |
| /api/v1/alerts | GET | viewer；space/host/category/status/severity/evidence_level/match_status固定过滤 |
| /api/v1/alerts/{id} | GET | viewer；条件、缺口、原始引用、规范化事实与分析列表 |
| /api/v1/incidents/{id}/graph | GET | viewer；已观测边、原始引用，max_nodes≤200，hops≤2 |
| /api/v1/replay-datasets | GET | viewer；已登记的中性数据集 ID 和摘要 |
| /api/v1/replay-runs | POST | analyst；dataset_id和可选run_id；禁止任意文件，独立replay空间 |
| /api/v1/rules | GET | viewer；版本、配置、回归记录 |
| /api/v1/rules/{id}/versions | POST | admin；固定形状配置，候选版本 |
| /api/v1/rule-versions/{id}/replays | POST | analyst；固定33案例实际回归，保存配置摘要 |
| /api/v1/rule-versions/{id}/activate | POST | admin；理由必填、通过回归且摘要一致；可选expected_active_version_id实现CAS |
| /api/v1/alerts/{id}/analyses | POST | analyst；必需Idempotency-Key，创建冻结快照和持久任务 |
| /api/v1/analyses/{id} | GET | viewer；状态、结果、工具审计、预算、失败事实模板 |
| /api/v1/analyses/{id}/cancel | POST | analyst；持久取消，fencing拒绝旧Worker发布 |
| /api/v1/alerts/{id}/feedback | POST | analyst；status/reason/version，理由与乐观复核版本必需 |
| /api/v1/healthz、/readyz | GET | 存活与实际 PostgreSQL/迁移就绪；DB异常503 |

列表 limit 1–100；cursor 绑定过滤条件，禁止与不同查询混用。响应包含 items、next_cursor、truncated、applied_filters。图只返回已观测关系，展开范围仍有界；模型假设另行显示。

`match_status` 默认为 `matched`，另可取 `invalidated`、`all`。失效是规则证据状态，与人工复核 status 分离；详情保留历史依据。失效告警创建新分析返回409 `alert_evidence_invalidated`，旧幂等键仍返回原历史任务。分析详情新增 alert_id、snapshot_evidence_version、current_evidence_version、evidence_current；该比较针对最新已重算证据，旧快照不刷新。

规则启用时若提供 `expected_active_version_id`，在同一规则锁下比较当前生效版本；不一致409 `active_rule_version_conflict`，不覆盖管理员的新版本。事件 object_id 查询也包含 exec.exe_file.file_uid，反向时间范围及非法 cursor 为422。

批次最多200事件、512 KiB，单事件16 KiB。未知主版本或事件类型、错误字段与语义均422。相同批次或跨批次相同内容重发可重复确认；相同 ID 不同内容409。ACK包含 batch_id、persisted_event_ids、accepted/duplicate/rejected 统计，只有提交后才能返回。所有JSON变更请求必须为对象且有总尺寸上限；错误格式一致：error.code/message/request_id/details，不返回凭据、数据库 URL 或任意 SQL。

不可信 JSON 最多64层，拒绝非有限数字；登录仅接受 application/json，并有每客户端/账号、每客户端和总桶数界限。限速目前是进程内保护，多 API 副本的统一配额不在本原型交付中。模型工具 cursor 另外绑定 snapshot ID，不允许跨快照复用。

指数溢出形成的无穷值、不能编码成UTF-8的孤立代理项、PostgreSQL JSONB不能持久化的NUL文本（含键）均在入口返回422 `invalid_json`，不误报数据库故障。快照策略v2明确 sensor_coverage 未按历史窗口冻结；投影成功不能作为传感器完整采集证明。

成功打开可描述 opened；read需正数字节。EOF不是内容读取，EINPROGRESS是pending。模型、snapshot、task和图 schema不能接受自由 SQL 或任意 URL。主机凭据不等同用户会话。

SSH连接可选`remember=true`，实际认证成功后按当前管理员加密保存密码；已有凭据可使用`host_id`和`use_saved_credential=true`连接，此时不传password。响应只含`credential_saved`布尔状态，不返回密码或密文；列表中的该状态只对应当前用户。未指定remember的旧客户端仍为一次性认证。主密钥须预先配置，缺失/无效拒绝保存或已保存凭据登录，不自动重建；普通remember=false连接不依赖主密钥。SSH加密凭据与Agent上报令牌分别管理。

证据：test-integration、test-rules、test-analysis、web-e2e 和 ci 运行目录。正向主机 API 的构造输入只存在于 disposable 测试数据库，验证模式仍 fixture；不作为真实传感器样本或 live 验收结果。
