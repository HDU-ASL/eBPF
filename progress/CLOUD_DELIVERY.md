# Linux云主机续接交付（2026-10-23）

用户目标：普通Linux云主机（ECS/EC2），暂无现成主机，先完成可部署包与完整性检查。最终结论：**可以生成面向Linux amd64的原生Agent/管理端源码部署包；实际Linux、Docker和云端运行尚未验收。当前仅适合受控短期试验，不能长期生产上线。**

## 本轮修复

- Agent：严格BTF原型与配置、UID过滤显式化、HTTPS根地址/拒绝重定向、uncertain exec及连续非主线程exec身份，正常退出排空用户态队列/尾批，错误非零退出。
- 后端：坏任务持久退避与5次后阻塞，容量异常不再饿死其他主机；admin查看任务与带理由重试；快照/检测一致锁序和版本刷新。新增0002迁移保留旧事实/事件/待办。
- 平台：管理员检测队列、失败状态与恢复；退出清理一次性凭据并回到总览，三角色浏览器验证。
- 部署：容器secret权限、非root Nginx与只读根/TLS、Linux二进制wheel及C++库、固定基础镜像清单摘要、实际build/up/就绪与镜像ID证据路径。
- 发布：可重复tar/gzip、Linux ELF架构/构建摘要、SHA256SUMS和执行权限；排除私有环境与secret文件；原生助手随包，目标VM无需临时C编译器；只读预检与不覆盖配置的生成器。

## 实际验证

| 检查 | 结果 | 证据 |
|---|---|---|
| 最终综合CI | 219项Python测试、Go测试/契约/全部构建通过；源码运行前后相同 | artifacts/20261023T045513Z-ci-47a6fb |
| 浏览器 | 三角色、证据跳转、取消、持久复核、XSS文本、检测恢复、角色切换通过 | artifacts/20261023T045351Z-web-e2e-e17f86 |
| 发布机制 | 12项通过：校验、可重复性、权限、ELF、私有路径、根地址及诊断边界 | artifacts/20261023T045402Z-test-release-71f78e |
| 部署配置 | 16项通过，含实际回环TLS握手与不信任证书拒绝 | artifacts/20261023T045406Z-deploy-check-e21a27 |
| 旧库升级 | 0001→0002保留原始事件、规范化事实和queued任务 | artifacts/20261023T044452Z-migration-upgrade-b4b231 |
| Linux依赖 | 36个amd64/CPython3.12二进制wheel解析通过；不等于容器启动 | artifacts/20261023T044633Z-deployment-audit-0cb468 |
| 短时API/PG负载 | 600构造事件/6批，约450事件/秒；检测批次处理p95约104ms | artifacts/20261023T045635Z-loadtest-96b956 |
| 镜像实际构建 | blocked：docker不存在；没有推送镜像或创建云资源 | artifacts/20261023T045410Z-deploy-build-3ed7e6 |
| 云主机预检 | blocked：当前Windows，无目标Linux/BTF/tracefs/权限/Docker | artifacts/20261023T045413Z-cloud-preflight-65b7f3 |
| 真实模型 | blocked：缺MODEL_BASE_URL/MODEL_ID/MODEL_API_KEY，没有真实调用 | artifacts/20261023T045641Z-live-model-14e823 |

负载测试是开发机内TestClient +真实PostgreSQL短时突发，不是持续200事件/秒、真实平台可见延迟或业务吞吐下降≤5%的验证。规则开发数据仍33个案例，无留出集或真实云端检出率结论。早期新测试fixture失败已保留并修复，最新记录为准。

## 部署包与使用

统一入口：`python scripts/run.py release-package`。S11最新release-package目录内有`hostsec-0.1.0-linux-amd64.tar.gz`、同名`.sha256`、`release-manifest.json`、构建摘要与命令证据。包包含原生Agent/BPF/无害助手、管理端源码与Dockerfile/Compose、依赖锁及指南；不含离线管理镜像、凭据、数据库备份或依赖缓存。

按[Linux云主机指南](../docs/linux-cloud-deployment.md)在候选Ubuntu24.04/x86_64/Linux6.8/BTF环境解包、核对SHA、预检、启动管理端、登记Agent并分项验收。默认仅回环，可用已有授权SSH隧道；不需要开放8443/5432公网，也不会自动安装systemd。完整边界见[功能复核](../docs/functional-completeness.md)。

## 必须保留的限制

1. **10,000事件/host/boot/space硬上限仍在**，按200事件/秒约50秒达到；容量后分区检测blocked，其他主机可继续。无增量检查点/安全保留策略，不支持长期生产云端防护。
2. 没有目标Linux verifier/load/attach、生命周期/文件/TCP真实语义或四类live场景结果；ARM64和完整容器身份未验证。原生Agent在监测VM内运行，不能监测云托管平台之外的内核对象。
3. 没有实际Docker fresh首启证据；基础镜像清单可访问、Linuxwheel可解析、构建配置测试通过都不能替代真实build/up。
4. 没有真实模型工具选择、语义复核、正常主机小时、三组Linux开销或独立研究验收。

总体P0保持blocked，fixture、live、real_model独立记录。下一步先在现有授权Linux测试VM执行指南中的真实验收；长期运行之前优先实现增量投影、检查点与安全保留，不能通过删除冻结证据或切换live空间绕过容量。
