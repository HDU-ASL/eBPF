# 云端采集与界面材质复核（2026-11-08）

本轮保留原工作区全部已有改动。玻璃界面已实际截图核验；云端原生代码与私有配置已部署、受控基线链路已验证，完整P0仍未完成。综合机器记录见[results.json](../artifacts/20261108T062417Z-cloud-deploy/results.json)。未提交或推送Git。

## 改动与原因

- `web/src/style.css`只调整主机卡片、SSH弹窗和内部表单的透明层、模糊、高光与阴影；保留原布局及尺寸。实际[效果截图](../artifacts/20261108T062417Z-cloud-deploy/glass-ssh-dialog.png)与[材质说明](../docs/glass-ui-review-20261108.md)。
- `scripts/cloud_link.py`提供固定回环、指纹校验、有界并发和重试的SSH反向TLS通道；云端Agent采集，本机独立API/PG/detector/analyzer处理。未安装全局服务或新增公网监听。
- 原生采集增加明确ready标记和采集器自身同步反馈排除。旧固定sleep(1)不能保证全部挂点就绪；首次失败保留。排除自身TGID仅用于存活采集器的范围过滤，不改变对象关联契约，异步未知TCP保持未知。
- `host-agent flush`复用严格ACK恢复既有队列，不加载BPF，不创建epoch。要求先停止同一spool的run；没有跨进程互斥。隔离、损坏、认证错误和超时不计complete，恢复不按运行期TTL删除旧数据。验收使用独立私有spool，失败保留恢复配置，仍进入原host/boot/live分区。
- `scripts/dev.py`修复只检查API200而漏掉已退出Worker的问题。旧detector退出原因未知，只恢复该进程并核对创建身份；现在status只读核对四进程和API/Web就绪。
- `scripts/acceptance.py`按记录动态汇总内核与真实模型，移除失实的静态“无Linux”描述；目标命令通过与完整case覆盖分开，缺失真实负例和故障保持partial/not_run，真实模型失败如实传播到C23。源码、测试、Make映射、ADR-020/021、能力矩阵、操作文档和进度同步。

## 实际验证

| 模式 | 结果 | 证据与限制 |
|---|---|---|
| fixture | 最终CI通过，757项Python通过、1项skip；Go、115契约样例和构建通过 | [最终CI](../artifacts/20261108T073041Z-ci-31df5b/results.json)；源码前后均为`68eb517af1a10b4614b61eb50d4e7a98859e38f89252e2bf51601d04ca593ebf` |
| live 基本采集 | 20探针load/attach及process/file/TCP target通过；助手事件30/14/17 | [远端证据目录](../artifacts/20261108T062417Z-cloud-deploy/remote-evidence)；仅Ubuntu24.04.2、Linux6.8.0-63-generic、amd64及记录BTF/制品 |
| live 基本链路 | ingest 61个助手事件逐ID查到；四类正向detection 90个助手事件，临时规则恢复 | 各自`live-assertions.json`、`live-alerts.json`、`rule-versions.json`；不证明合法对照、跨主机负例或故障矩阵全部通过 |
| live 完整case | partial | [逐case矩阵](acceptance_cases.csv)保留PID复用、映像连续性、权限拒绝、ACK/网络故障、队列满等缺项，不用fixture补齐 |
| live 数据恢复 | 171批旧spool严格ACK，pending/quarantine均0；全部11725个采集ID与PG完全一致 | [恢复](../artifacts/20261108T062417Z-cloud-deploy/recover-original-spool-070742-a93f.json)、[逐ID对账](../artifacts/20261108T062417Z-cloud-deploy/captured-facts-reconciliation.json)；未知内核buffer未被证明完整 |
| live 持续运行 | blocked | [实际容量状态](../artifacts/20261108T062417Z-cloud-deploy/capacity-status.json)：118任务`partition_rebuild_capacity_exceeded`，141早期任务成功；全部事实保留 |
| real_model | failed | [云端真实候选分析](../artifacts/20261108T062417Z-cloud-deploy/real-model-20261108T070237Z/results.json)：DeepSeek首轮2183输入/17输出、get_alert返回8473字节；下一轮`round_input_exceeded`，没有完整解释；未保存完整原始provider响应体 |
| 总DoD | blocked，case_matrix_complete=false | [最终总验收](../artifacts/20261108T073229Z-acceptance-afe3bb/final_acceptance.json)；独立研究与容器首启仍未完成 |

真实文件补充检查分别保留正数read、EOF、O_PATH和失败open，生命周期仍unconfirmed，见[边界证据](../artifacts/20261108T062417Z-cloud-deploy/behavior-boundaries-r2.json)。四类候选由无害受控助手产生，不意味着服务器遭受真实攻击。旧四类合成冻结回放的真实模型partial保留为历史范围，不替代本轮live模型失败。

## 版本与运行状态

最终[发布包](../artifacts/20261108T073302Z-release-package-b4aa6b/release-package.json)SHA256为`c96ee0bd4065ac70065ab6973144dff7949d409b7a1b4fea705435b12233ab85`；云端313个清单文件已核对，见[最终校验](../artifacts/20261108T062417Z-cloud-deploy/final-release-file-verification-073545-889d.json)。最终包的Agent/BPF/helper与r3实际链路测试制品逐字节相同；新增收尾变更是验收汇总、开发进程状态检查与相应测试。包内省略.github等内容，远端目录摘要`96b0eabe7f6c91f323b39b4fe80d05787a7fffe38378c84a3e6772bd04c873cb`不能与完整本机源码摘要混同。各次manifest和早期失败版本保留。

云端目录`/root/.local/share/hostsec/agent-20261108T062417Z`中的代码、公共CA、私有配置、Agent令牌及原空spool保留。native Agent/helper均已退出；本机额外TLS listener和反向通道停止，云端18443监听消失；没有开机自启服务。临时管理员验收session文件删除，API session撤销并验证401；原浏览器登录及加密SSH凭据保留。

本机原Web/API/PG/analyzer与恢复后的detector继续运行；[最终dev-status](../artifacts/20261108T073230Z-dev-status-9fb6a1/results.json)逐进程创建身份及两个HTTP检查通过。此前错误的status pass和恢复过程也保留，不将API在线当作Worker处理成功。已知凭据扫描未发现值进入本轮证据；原有HTTP阿里云pip镜像下载限制保留，不宣称全部wheel端到端TLS校验。

## 剩余工作

先实现保留事实、快照与身份上下文的持久增量投影/检查点和安全保留策略；不删除旧事实/任务、换host/boot/space或调高门槛绕过容量。当前不要直接重试118个容量blocked任务或启动无限采集。模型需在既定只读工具和预算约束内缩减/分页上下文，重新验证完整引用解释。随后补齐case矩阵真实负例和故障、fresh容器首启、独立数据划分、正常主机小时及Linux三组开销。具体操作见[部署实录](../docs/cloud-agent-local-backhaul.md)。
