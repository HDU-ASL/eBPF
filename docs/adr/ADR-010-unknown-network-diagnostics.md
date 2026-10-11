# ADR-010 未知 owner 的网络诊断

2026-10-11。尚未发布的v1契约补充 direction=unknown；事件持久层JSON不需要数据库列迁移。已同步生成器、Python/Go/TypeScript schema和跨语言样例。

没有 tcp_v4_connect owner 映射的IPv4/TCP状态不能根据回调进程归因，也不能认定主动外连。保留限速诊断（每CPU每秒最多一条）：proc_uid/exec_seq/owner均null，owner_quality=owner_unknown，direction=unknown，result只可state_changed。诊断实例用观测时刻区分，绝不跨状态拼成同一个已确认连接；缺失与限速分别计数。没有有效远端口的监听状态只累计指标。

schema拒绝将此类诊断升级为established或填写回调owner。detector不会由诊断形成强TCP事实。真实known-owner状态继续使用最初socket生命周期及发起映像。

验证：contracts-check中的诊断正例和两条语义非法样例，Go TestUnknownStateIsDiagnosticAndHasNoCallbackOwner；实际内核行为仍blocked。
