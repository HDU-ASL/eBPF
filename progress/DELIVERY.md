# 本轮交付记录

2026-10-23续接：Linux云主机发布与功能修复见[最新云端交付](CLOUD_DELIVERY.md)、[功能复核](../docs/functional-completeness.md)和[部署指南](../docs/linux-cloud-deployment.md)。以下保留2026-10-11首次实现记录；总P0仍blocked，最新测试和发布包以stages.yaml为准。

2026-10-11。实际推进 S00–S12；总状态 **blocked，P0_complete=false**。没有覆盖用户实现或未提交修改。首次实现验收时尚无Git提交，使用运行源码SHA256定位版本；后续Git版本以提交历史为准。用户指定远端为 https://github.com/WhisperAutumn/eBPF.git 。

## Definition of Done

| 门槛 | 状态 | 依据 |
|---|---|---|
| DOC | pass | README、11项ADR、契约/API、操作说明、需求及C01–C24映射 |
| SENSOR | blocked | Agent/BPF构建通过；真实Linux verifier/load/attach及行为验收阻塞 |
| PIPELINE | blocked | PostgreSQL事务ACK、幂等、spool和恢复测试通过；真实Agent链路待验收 |
| DETECTION | blocked | 四类33个语义开发案例和乱序/隔离通过；真实四类场景待验收 |
| ANALYSIS | blocked | 快照、工具、引用、租约/预算/取消测试通过；真实模型未调用 |
| UI | pass | 浏览器三角色、证据跳转、分析取消、复核持久化、HTML文本不执行通过 |
| OPS | blocked | CI/恢复/短时负载通过；全新Docker部署和Linux三组开销待验收 |
| RESEARCH | blocked | 363次开发实验可复算；独立留出数据、真实模型、正常主机小时未运行 |

## 可运行内容与证据

C CO-RE + Go Agent、独立 FastAPI/detector/analyzer、PostgreSQL16事实与任务、Vue3平台；Compose/TLS/secrets/systemd/CI配置已提供。API说明24条路径，严格跨语言115个契约样例，C/Go ABI为4500字节。

- [最终CI](../artifacts/20261011T132310Z-ci-ca937b/results.json)：184项Python测试、Go测试、契约和全部构建通过。源码在运行中未变化。
- [浏览器验收](../artifacts/20261011T132456Z-web-e2e-cc7702/browser-assertions.json)：实际API与PostgreSQL，三角色、复核刷新、原始事件和文本安全；截图保存在同一目录。
- 阶段改动文件、模式、命令证据、版本及下一步见stages.yaml、requirements.csv、acceptance_cases.csv；历史失败保留。
- [构建制品摘要](../artifacts/20261011T132310Z-ci-ca937b/build.json)：20个BPF程序、Linux Agent及无害场景助手，仅交叉构建。
- 迁移、回滚、Worker恢复与实际PostgreSQL dump/restore见CI及resilience证据；只删除自身隔离测试库，不删除原数据库。

## 实测与限制

[冻结实验](../experiments/results/20261011T132525Z-experiment-49be9a/report.md)：33个案例全部用于开发，363次运行；B0宏F1=0.4020，B1=1.0000。没有留出集、真实模型成绩或正常主机小时，不能推断真实检出率。

[负载记录](../artifacts/20261011T132424Z-loadtest-e4219a/loadtest.json)：600构造事件/6批次，in-process API +真实PostgreSQL短时吞吐457.0事件/秒；API处理p95=176.4ms、检测批次处理p95=104.6ms，进程RSS约103.3MiB。有界批量写入后检测批次p95从2923.3ms降至该值，见ADR-011。这不是持续200事件/秒、真实端到端P95或≤5%业务影响的验证，三组Linux开销保持blocked。

WSL实际错误HCS_E_HYPERV_NOT_INSTALLED；缺MODEL_BASE_URL/MODEL_ID/MODEL_API_KEY；docker不存在。未启用虚拟化，未改全局配置，未安装系统服务，未部署公网。每分区10,000事件硬上限、滚动检查点缺口、启动进程快照/cwd缺口、未验证的内核签名/线程组退出/路径helper，以及IPv6/UDP/FD/PTY等排除范围见HANDOFF和能力矩阵。

## 使用与续接

本机平台 http://127.0.0.1:5173，随机账号仅保存在.local/dev-admin.json。dev-start/status/stop均走统一入口，只绑定回环；dev-stop保留数据库。部署、备份与真实验收恢复步骤见README、docs/operations.md及HANDOFF.md。运行时模型仅有冻结快照只读工具，无主机命令或规则修改权限。

evidence-bundle生成源码、配置、Linux制品及测试/实验/验收记录ZIP与bundle.json摘要；排除.local/.tools/.venv、凭据、数据库备份和依赖缓存。最终acceptance退出3是必需门槛未通过的真实结果。
