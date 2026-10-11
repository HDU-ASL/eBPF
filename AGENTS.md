# 开发与续接约束

依据 `docs/sources/Linux_eBPF_Agent_Implementation_Guide.txt` v1.0 实施 P0。
先检查 git status，不覆盖已有实现或用户改动。fixture、live、real_model 独立记录。
不得把 open/EOF/pending 写成 read/established；不得只用 PID、路径、端点串联对象。
独立 API、detector、analyzer；PostgreSQL 是事实存储与持久任务队列。
证据保存到 artifacts/<run_id>，每次运行记录命令、退出值、源码摘要和环境。
阶段状态位于 progress/stages.yaml，验收位于 progress/requirements.csv。
运行 `python scripts/run.py <target>` 或 `make <target>`，两者委托相同入口。
真实内核、真实模型不具备条件时保留 blocked；继续独立工程工作。
不启用虚拟化、不改全局系统配置、不安装全局服务、不部署公网。
模型仅访问冻结快照只读工具，无主机命令或规则修改权限。
未提交凭据放 .local/ 或环境变量；证据只记录变量名，不记录值。
续接先读 progress/HANDOFF.md、最新验收和 ADR，再核对实际文件。
