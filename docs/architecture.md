# 架构与证据边界

指南 v1.0 是执行约定；原研究方案提供研究背景。原 Word 未修改，文本、来源摘要见 sources/manifest.json。

```mermaid
flowchart LR
  K[Linux CO-RE probes] --> G[Go Agent / bounded spool]
  G --> A[FastAPI ingest / host credential]
  R[Controlled replay / analyst] --> A
  A --> P[(PostgreSQL facts + persistent tasks)]
  P --> D[Independent detector]
  D --> P
  P --> S[Immutable snapshot + served-ID ledger]
  S --> N[Independent analyzer]
  N --> M[Provider / read-only tools]
  N --> P
  P --> U[Vue / evidence graph / human review]
```

数据库写入 ACK 在批次、事件、检测待办同一事务提交后返回。space/host/boot 分区包含在实体和事实摘要中；事件 ID 含 host/boot/epoch/sequence。process UID 基于 host、boot、TGID、leader start；非主线程 exec 保留旧实例关联，不能只使用 PID。file UID 包含设备、inode、mount 和 Agent epoch，生命周期缺口明确保留。socket key 与 generation、net namespace 区分生命周期，回调通过发起映射查询 owner。

映像另外包含 Agent epoch，避免重启后的 exec_seq 重置合并旧映像。批次接纳逻辑时间在事务锁下递增，规则按批次接纳前水位重放迟到策略；各规则修正范围独立。这个顺序不代替任务完成和快照成员证明。详细决定见 [ADR-014](adr/ADR-014-admission-and-evidence-corrections.md)。

成功 exec、失败 exec、thread exit 与 group exit 分开；open/EOF/denied 不产生正字节 read 边；pending/failed TCP 不产生 established 事实。图边含结果及原始事件 ID，模型输出不会添加“已观测边”。RS 是 P0 候选，不证明实际标准流或 PTY 重定向。

API、detector、analyzer 是独立进程。持久队列使用 PostgreSQL FOR UPDATE SKIP LOCKED；分区事务锁与任务原子提交避免部分图。分析租约 15 秒、5 秒续租，60 秒原始截止，fencing token、预算预留和 served-ID 账本持久化。取消及旧租约不能发布成功结果。每任务 tools≤6、rounds≤4、events≤200、单工具≤64 KiB、累计≤256 KiB、输入≤12k/轮与36k/任务、输出≤6k，修复一次、暂时错误重试两次。

模型只获得固定快照、七个受限工具和版本化知识条目。工具不提供任意 SQL、主机命令、规则启用或告警关闭。仅存在但未 served 的 ID 仍拒绝；事实文本由冻结后端生成，摘要与假设标明 generated/hypothesis。自然语言是否得到证据语义支持仍需人工质量审阅，结构校验不能证明这一点。

主要实现选择与限制见 adr/。尤其是分区 10,000 事件硬上限、快照延迟 0、无滚动检查点、文件生命周期 unconfirmed、真实内核与模型门槛未验收。

后续证据可把告警标为 invalidated，历史依据、复核和冻结分析保留；规范证据 fingerprint 变化推进版本。UI 区分当前匹配、历史纠正及旧版解释，异步请求不能跨会话或选中告警覆盖结果。Agent 恢复、部署归属、预算与模式约束见 [ADR-015](adr/ADR-015-bounded-runtime-and-verification.md)。
