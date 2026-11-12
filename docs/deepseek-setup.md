# DeepSeek 接入

核对日期：2026-11-05。当前接入采用官方 Chat Completions 地址 `https://api.deepseek.com`、模型 `deepseek-flash`，显式关闭 thinking。官方当前说明该别名由 DeepSeek-V4.1-Flash-1017 提供服务；它不是本项目能锁定的永久模型快照，复现实验需保留实际调用日期、模型配置和当时官方版本说明。[官方入口与模型说明](https://api-docs.deepseek.com/)。

## 配置与边界

| 变量 | DeepSeek 配置 |
| --- | --- |
| `MODEL_PROTOCOL` | `deepseek`；省略时仍为原 `openai` 协议 |
| `MODEL_BASE_URL` | `https://api.deepseek.com`，不要追加 `/chat/completions` |
| `MODEL_ID` | `deepseek-flash` |
| `MODEL_API_KEY` | 仅从当前进程环境注入；Compose 从受保护 secret 文件读取 |

非敏感示例在 `deploy/model.env.example`，项目不会自动加载该文件。协议、地址与模型均须传给 **API 和 analyzer**：API 创建任务时冻结配置，analyzer 使用自己的环境密钥执行。更换配置后需重启这两个项目进程，并新建分析任务；旧任务仍使用原冻结配置。网页目前不提供填写密钥的设置页。

DeepSeek 使用 `max_tokens`、`response_format=json_object` 与普通 Function Calling；不把原 OpenAI 严格 JSON Schema 参数直接发送给它。JSON Output 只保证 JSON 形式，项目仍在本地执行完整结构、工具参数、快照范围与引用校验。不依赖 Beta strict 接口，也不授予模型主机命令、规则写入或任意 SQL 权限。[官方 JSON Output](https://api-docs.deepseek.com/guides/json_mode/)、[官方工具调用](https://api-docs.deepseek.com/guides/tool_calls/)、[官方请求参数](https://api-docs.deepseek.com/api/create-chat-completion/)。

## Windows 开发环境

在仓库目录的 PowerShell 中设置以下变量。密钥在本机遮蔽输入，不发到聊天、不写入脚本或截图：

```powershell
$env:MODEL_PROTOCOL = 'deepseek'
$env:MODEL_BASE_URL = 'https://api.deepseek.com'
$env:MODEL_ID = 'deepseek-flash'
$modelSecret = Read-Host 'DeepSeek API Key' -AsSecureString
$modelSecretPtr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($modelSecret)
try {
    $env:MODEL_API_KEY = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($modelSecretPtr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($modelSecretPtr)
    $modelSecret.Dispose()
    Remove-Variable modelSecret, modelSecretPtr
}
```

环境变量仅作用于该终端及其新启动的子进程。按 `docs/operations.md` 启动 API/analyzer 后，在告警详情中发起分析。已有进程不会自动读取新环境。`dev-start` 会启动本地数据库、执行 Alembic 升级并初始化账号，**不是单纯的模型连通性检查**；当前原应用库仍有升级前数据时，应先备份并安排迁移，不为试 Key 盲目启动。结束使用后可在终端执行 `Remove-Item Env:MODEL_API_KEY`；这不会清除已经启动的子进程中的副本。

## 保留原库的隔离试验

已配置上述环境变量、项目本地 PostgreSQL 可用时，可以运行：

```powershell
.venv/Scripts/python.exe scripts/run.py live-model --isolated-replay
```

它在独立 UUID 临时数据库中迁移并回放固定的四类合成案例，再让真实模型通过只读工具分析冻结快照。不会为此迁移或清理原应用数据库，不要求先运行 `dev-start`。分析结果、工具审计和冻结快照保存到本次 `artifacts/<run_id>` 后，清理临时数据库；以运行记录确认实际结果和清理状态。

单次最多四个分析任务，每任务最多四轮请求、每轮最多 1,500 输出 token，每任务 60 秒截止；重试和 JSON 修复也占用同一预算，不增加原有 36,000 输入/6,000 输出 token 的单任务限额。真实请求会消耗供应商额度，也可能因超时、格式或证据引用不合规而失败，不保证任务用满预算或全部成功。

这条路线标为 **real_model，证据来源为 synthetic frozen replay**：它可以验证真实供应商的请求、工具选择和输出校验，但不是 Linux 实时采集验收，也不是独立留出集上的模型效果实验。没有 Key、项目本地数据库或必要条件时保留 blocked。完整生产告警验收仍可使用不带该参数的 `live-model`，两者必须在记录中区分。

## Linux Compose

在管理节点部署目录中，通过安全编辑器将 Key 写入已有的 `.local/deploy/model_key`。文件只保存 Key，不加引号、变量名或 CRLF。Linux 私有目录为 0700，修改文件前可暂设 0600，修改完成运行 `python scripts/prepare_deploy.py` 恢复 Compose 普通用户可读的 0444 挂载权限；文件由外层私有目录保护。不要把它复制到仓库跟踪文件。

启动管理栈前，在同一 shell 设置：

```sh
export MODEL_PROTOCOL=deepseek
export MODEL_BASE_URL=https://api.deepseek.com
export MODEL_ID=deepseek-flash
.venv/bin/python scripts/run.py up
```

Compose 会把三项配置和同一个 `model_key` secret 注入 API/analyzer；密钥由容器入口转换为 `MODEL_API_KEY`。`up` 会迁移与启动管理栈，已有数据库先备份，完整流程见 [Linux 云主机部署指南](linux-cloud-deployment.md)。仅修改文件而不重新启动服务，不代表运行中任务使用了新 Key。

## 验证口径

- `python scripts/run.py test-analysis` 验证适配器请求、只读工具及输出校验，使用模拟响应时只记 **fixture**。
- `python scripts/run.py live-model` 是 **real_model** 验收。默认需在具备数据库连接、三项模型凭据变量和四类匹配告警的受保护运行环境中执行；命令会创建并执行持久分析任务，向供应商发送该任务的冻结证据。`--isolated-replay` 改用上节的临时库与合成案例，保留原应用库。不能把网页能打开或一次问候调用当成完整验收。
- 验收只认可本轮新 claim 的真实 attempt、实际返回证据 ID 的工具审计与同一 attempt 的结果；已有终态缓存不计通过。缺 Key、网络、匹配告警或新 attempt 时如实 blocked/失败。
- **live** 内核采集单独验证；对 fixture 告警调用真实模型不能证明 Linux 采集已通过。模型失败继续保留规则事实，不回退假模型冒充真实结果。

每次正式验收经统一入口写入 `artifacts/<run_id>`，以本次源码摘要、命令、退出值、模型配置和结果为准；不记录密钥值。当前实际状态查 `progress/stages.yaml` 的 S09 与最新运行证据，适配代码与文档本身不构成真实调用成功。

## 本次实测（2026-11-05）

已用真实 DeepSeek API 在隔离回放中完成四类告警的工具调用、JSON 与引用验收；每类 2 轮、1 次 get_alert，均发布 partial。最终证据为 `artifacts/20261105T041135Z-live-model-a3ec58`，538 项 Python、Go、115 契约样例和全部构建通过。

自然语言不等于后端事实：人工抽查发现敏感文件案例把 `lifecycle_unconfirmed` 解释为进程生命周期，而规则该项指文件对象生命周期；详见该次 `semantic-review.json`。此项需要人工修正，不能据结构校验通过宣称模型解释完全正确。原模型输出保留，不代写成正确结果。Linux 实况、独立模型效果实验及生产稳定性仍未验收。
