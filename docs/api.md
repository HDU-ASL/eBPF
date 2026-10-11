# API v1

开发入口 `http://127.0.0.1:8000/docs`；部署入口 `https://localhost:8443`。完整机器说明为 openapi.json，事件、批次、分析输出及七个工具的冻结 schema 在 contracts/。

| 路径 | 方法 | 权限与行为 |
|---|---|---|
| /api/v1/auth/session | POST / GET / DELETE | 登录、当前会话、退出；HttpOnly/SameSite Strict cookie，部署 Secure |
| /api/v1/admin/hosts | POST | admin；注册 UUID 主机，原始凭据仅显示一次 |
| /api/v1/admin/hosts/{id}/revoke | POST | admin；撤销主机凭据 |
| /api/v1/agent/events/batch | POST | 独立主机 Bearer；整批原子写入，host 身份必须匹配 |
| /api/v1/agent/heartbeat | POST | 主机凭据；live 健康，最大16 KiB |
| /api/v1/hosts | GET | viewer；分页、模式、离线/降级和真实健康 |
| /api/v1/events | GET | viewer；space 默认live，host/proc/object/type/result/time/event_id固定过滤 |
| /api/v1/alerts | GET | viewer；space/host/category/status/severity/evidence_level固定过滤 |
| /api/v1/alerts/{id} | GET | viewer；条件、缺口、原始引用、规范化事实与分析列表 |
| /api/v1/incidents/{id}/graph | GET | viewer；已观测边、原始引用，max_nodes≤200，hops≤2 |
| /api/v1/replay-datasets | GET | viewer；已登记的中性数据集 ID 和摘要 |
| /api/v1/replay-runs | POST | analyst；dataset_id和可选run_id；禁止任意文件，独立replay空间 |
| /api/v1/rules | GET | viewer；版本、配置、回归记录 |
| /api/v1/rules/{id}/versions | POST | admin；固定形状配置，候选版本 |
| /api/v1/rule-versions/{id}/replays | POST | analyst；固定33案例实际回归，保存配置摘要 |
| /api/v1/rule-versions/{id}/activate | POST | admin；理由必填、通过回归且摘要一致 |
| /api/v1/alerts/{id}/analyses | POST | analyst；必需Idempotency-Key，创建冻结快照和持久任务 |
| /api/v1/analyses/{id} | GET | viewer；状态、结果、工具审计、预算、失败事实模板 |
| /api/v1/analyses/{id}/cancel | POST | analyst；持久取消，fencing拒绝旧Worker发布 |
| /api/v1/alerts/{id}/feedback | POST | analyst；status/reason/version，理由与乐观复核版本必需 |
| /api/v1/healthz、/readyz | GET | 存活与实际 PostgreSQL/迁移就绪；DB异常503 |

列表 limit 1–100；cursor 绑定过滤条件，禁止与不同查询混用。响应包含 items、next_cursor、truncated、applied_filters。图只返回已观测关系，展开范围仍有界；模型假设另行显示。

批次最多200事件、512 KiB，单事件16 KiB。未知主版本或事件类型、错误字段与语义均422。相同批次或跨批次相同内容重发可重复确认；相同 ID 不同内容409。ACK包含 batch_id、persisted_event_ids、accepted/duplicate/rejected 统计，只有提交后才能返回。所有JSON变更请求必须为对象且有总尺寸上限；错误格式一致：error.code/message/request_id/details，不返回凭据、数据库 URL 或任意 SQL。

成功打开可描述 opened；read需正数字节。EOF不是内容读取，EINPROGRESS是pending。模型、snapshot、task和图 schema不能接受自由 SQL 或任意 URL。主机凭据不等同用户会话。

证据：test-integration、test-rules、test-analysis、web-e2e 和 ci 运行目录。正向主机 API 的构造输入只存在于 disposable 测试数据库，验证模式仍 fixture；不作为真实传感器样本或 live 验收结果。
