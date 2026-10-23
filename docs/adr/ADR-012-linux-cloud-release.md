# ADR-012 Linux云主机发布与检测恢复边界

2026-10-23。采用。用户目标为普通Linux云主机，暂无可连测试主机；本轮只构建、检查和打包，不创建云资源或公网部署。

原生amd64 Agent与BPF运行在被监测VM；容器化管理端保持独立API/detector/analyzer/PostgreSQL/Web，回环或已有SSH私网隧道访问。候选基线为Ubuntu24.04/Linux6.8/BTF；不从CO-RE交叉构建推断所有Linux、ARM或云托管服务支持。发布包只包含显式源码、Linux ELF、校验清单和操作说明，排除工作站状态、secret文件、历史证据二进制和依赖缓存；同输入生成一致tar/gzip。

迁移0002保留0001不动，新增检测任务持久重试字段与索引。投影失败回滚后独立保存退避，5次后blocked，容量超限立即blocked；admin通过带理由的重试操作恢复，原始事件不删除。分区使用try advisory lock避免忙分区占满worker；快照与检测一致按partition→alert加锁并刷新证据版本。10,000事件硬上限继续适用，不把这次失败隔离修复宣称为长期增量检测。

Agent在启动时校验完整BTF函数槽，严格HTTPS端点/配置，退出先排空已解码队列。容器secret采用私有目录保护且挂载文件对容器非root身份只读，前端非root/只读根；镜像基底清单摘要锁定，实际运行镜像ID/RepoDigests单独记录。全部工程回归与真实kernel、fresh Docker、真实模型、云端行为验收仍分别记录，不互相替代。
