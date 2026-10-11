# Fixture 工程实验 20261011T132525Z-experiment-49be9a

33 个开发案例，363 次方法/删减运行。全部为 synthetic，held-out=0。

| 组别 | 宏 F1（开发数据） |
|---|---:|
| B0 | 0.4020 |
| B1 | 1.0000 |
| drop_1 | 1.0000 |
| drop_10 | 0.9286 |
| drop_5 | 0.7893 |
| drop_burst | 0.5222 |
| ignore_result | 0.9222 |
| no_file | 0.5000 |
| no_network | 0.5000 |
| no_process | 0.2222 |
| path_proxy | 0.9643 |

真实模型 B2/B2G/B3、模型消融、正常主机小时与三组 Linux 开销均未运行。不得由本表推断真实检出率、模型增益或性能目标。

原始类别分母在 1%/5%/10% 及突发删减后保持不变。每组实际丢失数量、失败案例、源事件 ID 见 raw-counts.json；逐类 TP/FP/FN 见 detection-metrics.csv。