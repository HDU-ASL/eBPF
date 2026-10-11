# 答辩演示

当前可用回放演示：启动 PostgreSQL、API、两个 Worker 与 Web，登录；进入“回放”，选择已登记数据集。进入新replay空间后刷新告警，查看命中条件、lifecycle等缺口与candidate等级；点击关系或事实引用查看原始事件。发起分析可展示未配置模型的事实模板降级；复核理由必填，刷新可看到已保存状态。viewer没有修改按钮，analyst不能启用规则，admin需先固定回归。

命令行 `python scripts/run.py replay-all` 实际注入33个隔离回放并保存15条告警及原始边；不把截图代替关系断言。回放来源为synthetic，UI明确 REPLAY。

真实演示只有 doctor-live、三类采集、live-detection和live-model全部具备实际证据后才能使用 LIVE 路径。模型解释与规则候选分开，原始事实和假设分开。不能将当前回放录像说成真实内核或真实大模型结果。
