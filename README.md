<div align="center">

# ARTEX · 峰巢独立客户端版

AI 自主渗透测试系统（Go 单体后端 + 内嵌 Next.js 控制台）· 峰巢（VulnHub/FengChao）服务密钥客户端

**版本 v0.3.43-vulnhub.20** · Go 1.26.10（钉版）· AGPL-3.0 · 上游基线 RuoJi6/ARTEX v0.3.43（`04ecb98f`）

[简体中文](README.md) | [English（上游 era 镜像，已过期，以中文为准）](README_EN.md)

</div>

---

> ## ⚠️ 使用与合规声明（先读）
>
> 1. **仅限授权测试**：只能在取得书面授权的目标/范围内运行。真实线上测试、生产或商业/闭源使用前请法务确认，并视需要取得上游商业许可（本说明不构成法律意见）。
> 2. **上游声明冲突从严**：上游 README 的「仅限个人学习/本地验证」比本项目「仅限授权测试」更严格，二者冲突以**更严格者**为准。
> 3. **AGPL-3.0 §13**：修改版通过网络提供服务须向使用者显著提供对应源码。当前 UI 无内建源码链接，**部署侧必须在用户入口补齐**（模板见 [docs/VULNHUB-COMPLIANCE.md](docs/VULNHUB-COMPLIANCE.md) 与 [NOTICE-VULNHUB.md](NOTICE-VULNHUB.md)）。
> 4. **上游同步已终止（2026-12-26 决策）**：本仓不再从上游 ARTEX 拉取/同步（upstream remote 已移除、无自动同步任务）。上游 v0.3.43 基线存档仅供合规溯源/对拍；上游修复如需引入须**显式决策**后人工 cherry-pick。归属与修改声明见 NOTICE-VULNHUB.md。
> 5. **分支收敛（2026-12-26）**：唯一根分支 **`main`** = 二开 v0.3.43-vulnhub.20 版本；原 `fengchao/main`、`fix/*` 及其 worktree 已删除。后续开发直接提交 `main`。
> 6. **商标**：ARTEX 名称与标志归属上游；本修改版标识与归属见 NOTICE-VULNHUB.md。

## 1. 定位与边界

ARTEX 是**事件驱动的自主渗透引擎**：双图（全局资产图 + 每任务探索图，锚点相连）→ 图变更唤醒 planner 派意图 → worker 领意图执行写回；planner 跨唤醒共享 todolist 稳定多步攻击链；worker 间可检索彼此执行过程。人在环路：intercept 审批 + guard RoE 硬守卫 + 全量审计。

同时作为**峰巢中台的服务密钥客户端**，只使用中台通用客户端 API 的**提交子集**：

| 能力 | 说明 |
|---|---|
| 漏洞提交 | 单条 / bulk / bulk-async（job 轮询+retry）；本地 10 要素门禁 + 平台权威校验；`externalId=artex:{instance}:finding:{id}` 幂等 |
| 证据上传 | base64 上传 + 主证明/角色关联；**不提供**证据 attach/signed-url/caption 写（平台人工通道） |
| 复测结论 | 经 **ticket callback 的 retest 透传**（子集内唯一写入口）；无活跃工单 → 409 `RETEST_TICKET_REQUIRED`（平台人工建单）；**不提供** retest 直推 |
| 只读 pull | projects/targets/assets/scope/vulns/chains/evidences 元数据读；**不提供**链写/工单回复 |
| 心跳/状态 | 60s 心跳（可配）+ 连败退避 + 可观测恢复（见 §3） |
| 同步页 | 本地 submissions/映射展示（含 bulk 回写，v19）；只读本地，不调平台拉取漏洞 |

**不做**：从峰巢拉取漏洞/攻击链路入库（v8 起移除）、报告撰写（归峰巢）、AI 助手（归峰巢）。

## 2. 架构组件

| 组件 | 职责 |
|---|---|
| `server/` | net/http :8787 控制台 API + JWT + SSE；Manager/引擎生命周期；峰巢客户端端点 |
| `web/` | Next.js 16 + React 19 控制台，静态导出 go:embed 内嵌单二进制 |
| `agent/` | planner/workers/mainagent + ToolSet + goals/todolist（norma SDK） |
| `guard/` | RoE 项目范围硬守卫（preToolUse 前置拦截）+ 审计日志 |
| `intercept/` | 工具调用拦截审批（规则 / LLM 评审） |
| `traffic/` | MITM 代理 :8788 + CA + 归因 + 请求记录；SSRF guard |
| `evidence/` | finding 证据库（独立于一次性流量） |
| `client/vulnhub/` | 峰巢 SDK：门禁/映射/证据/复测透传/工单 callback/批量/心跳/scope/重试/**挑战分类**/**显式代理** |
| `llmhttp/ llmpool/ llmrec/` | LLM 出站客户端 / 故障切换轮询 / 请求录制 |
| `mcphttp/` | 远程 MCP（Streamable HTTP / legacy SSE）客户端 |
| `internal/` | dockerproxy / httpidentity / netguard / sandbox / toolguard / webfetch |
| `enrich/ notify/ report/` | 资产自动补全 / IM·邮件推送 / 探索图 MD 报告 |
| `selfupdate/` | GitHub Release 一键更新（**受管构建禁用**） |
| `sidequestion/` | main-agent 不可变检查点 + 旁路提问 |
| `cmd/` | `artex` 主服务 + `artex-gateway`（TUN/gvisor netstack 透明网关） |
| `skills/` | 内置技能：api-recon / playwright-cli / scopesentry |

## 3. 峰巢客户端行为（v19 口径）

- **认证**：服务密钥（`vh_at_` 前缀）默认头 `x-api-token`（可配 `Authorization: Bearer`）；密钥**不回显、不入日志/提交体/status**；实例标签=中台 clientKey（只读）。
- **代理显式化（v19）**：`vulnhub.proxy` / `ARTEX_VULNHUB_PROXY`（http/https/socks5/socks5h，可带账密）；**默认直连，不再继承进程 `HTTP_PROXY/HTTPS_PROXY`**。原依赖 env 代理的部署须显式配置（CHANGELOG 迁移说明）。status/错误明示 proxy 来源。
- **WAF 挑战分类（v19）**：text/html / 468 / `acw_sc__v2` / `arg1` / `aliyun_waf_aa` / SafeLine 特征 → 本地码 `VULNHUB_WAF_CHALLENGE`（保留原 status）+ actionable 文案；归传输类**不 halt**；专用退避尊重 Retry-After、封顶 2min；UI 挑战横幅。平台侧需对服务客户端豁免 JS 挑战（IP 白名单或特征规则）。
- **重试**：瞬时错误（408/429/5xx/网络/超时/EOF/WAF 挑战）即时 3 次（2s/5s 退避、externalId 幂等）+ 后台 60s 巡扫、总上限 6 次；门禁/权限/校验/冲突**永不重试**；授权解除软连接保留（409 `PROJECT_AUTHORIZATION_REVOKED` / 502 `PROJECT_AUTH_CHECK_FAILED`，平台对应 403 `ARTEX_PROJECT_DENIED`，映射见 docs §16.8）。
- **心跳可观测（v19）**：status 含 `next_attempt_at/backoff_seconds/failure_class/consecutive_failures/halted`；UI 倒计时 +「立即重试」（`POST /api/vulnhub/heartbeat/retry`）；测试连接成功重置退避；连败≥5 经 notify 告警；通用退避封顶 10min（挑战 2min）。**401（吊销/过期）持久化 submit halt 并停循环**（换钥后 restart 或清除 halt）；403（禁用/非 ARTEX 密钥）停循环不动 halt。
- **提交门禁**：本地 10 要素（title/severity/location/desc/repro/remediation/证据/类型主证明等，阈值镜像平台）；**v19 接受 typeDetails 结构化证明**（command 口令列表等）并透传 `cvssScore/typeDetails`（单条+bulk）；平台为最终权威。
- **bulk-async（v19）**：批次带 `X-ARTEX-Verification`（四态 reproduced/evidenced/inferred/unverified，同单条）；job 结果**幂等回写** platform_vuln_id 映射 → 同步页含 bulk（「批量」徽标）。
- **复测期新发现（v19）**：`blockNewInRetest` **默认 false**（平台 D26 已放宽）；显式 saved true / env=1 仍可本地加严。
- **scope 守卫**：`scopeGuard` nil=projectIds 非空时启用；越界工具调用本地 `ARTEX_PROJECT_DENIED` 前置拦截；scope 加载每页间隔 250ms（`ARTEX_VULNHUB_SCOPE_REQUEST_INTERVAL_MS`，0 关）防 WAF 速率挑战；刷新 3600s（可配）。
- **任务↔项目绑定**：每任务绑定一个项目（多任务可共用）；未绑定不可提交（`TASK_PROJECT_NOT_SET`/`TASK_PROJECT_MISMATCH`）；每项目独立 auto_submit/bulk_async/timeout 规则（同步规则连线页）。
- **运维探活（v19）**：`GET /api/health` **无鉴权**返回 `{ok, version, vulnhub_heartbeat{running,…}}`（不含密钥/项目明细）；`/api/version` 保持鉴权。
- **目标偏移治理（v20）**：任务级**目标边界硬闸**（`task_scope.boundary=true`）独立于 `scopeGuard`：工具层 `ARTEX_TASK_BOUNDARY_DENIED` + 录制代理 egress 双拦截；planner 不再拥有 `add_task_scope`/`add_company_scope`；`add_intent` 必填 `goal_id` + 24/8 意图预算 + 结构化去重；worker 只做本意图、侧枝仅 `record_fact(lead:true)`；`prove_goal` 结构校验（证据须来自该 goal 名下意图，旧数据 warn 放行）；`supersede_goal` 人工废弃目标、`acceptance` 验收标准。详见 [docs/GOAL-ALIGNMENT.md](docs/GOAL-ALIGNMENT.md)。

## 4. 快速开始

依赖：Go **1.26.10**（`GOTOOLCHAIN=go1.26.10` 自动下载）、Node ≥20（web）、PostgreSQL 16（独立实例或 compose）。

```bash
# 开发：后端 :8787 + 流量代理 :8788 + 前端 dev :5173
./dev.sh                      # Windows: start.bat / dev.sh via WSL

# 配置（config.json，env ARTEX_VULNHUB_* 优先）
{
  "vulnhub": {
    "baseUrl": "https://vuln.example.com/",
    "apiKey": "vh_at_…",                  # 中台「API 管理」签发；不回显
    "instanceId": "artex-xxxxxxxx",       # 中台 clientKey，只读对齐
    "autoSubmit": true,
    "bulkAsync": true,
    "timeoutSeconds": 30,
    "proxy": ""                           # 空=直连；需代理显式填（v19）
  }
}

# 容器拓扑：postgres16 + docker-socket-proxy(最小权限) + postgres-roles + artex + gateway + sandbox
docker compose up -d
```

任务↔项目绑定、同步规则、提交行为在控制台「功能 → 峰巢同步」维护；连接/密钥/测试连接在「系统设置 → 峰巢对接」。

## 5. 受管构建与发布

```powershell
# Windows（Linux 用 scripts/build-vulnhub.sh）；钉版校验 mismatch≠0 即失败
$env:GOTOOLCHAIN='go1.26.10'
.\scripts\build-vulnhub.ps1 --version 0.3.43-vulnhub.20
# 产物 dist/vulnhub/：linux/amd64 + windows/amd64 zip + SHA256SUMS + BUILD-INFO
# 内嵌前端、自更新禁用（ARTEX_SELFUPDATE_DISABLED=1；/api/update/* 写 403）
```

**升级=发布包替换**（不要用页面一键更新/上游 update.sh）：备份现二进制+config → 替换 → **`restorecon`/`chcon --reference=备份`**（SELinux Enforcing 必做，否则 203/EXEC）→ restart → 验 heartbeat 版本。回滚=备份恢复+同 chcon+restart。

## 6. 部署基线

- 8787/8788 仅回环/内网 + TLS 反代；Yakit MCP（如用）仅内网；推荐 Linux + Docker 沙箱。
- 反代 SSE **关缓冲**（`proxy_buffering off`），否则活动流反复重连；生产 SSE 同源。
- 反代后填「可信代理」才采信 `X-Forwarded-For`（右起第一个非可信地址）。
- systemd drop-in 示例（**无代理 env**；v19 代理走 config）：
  `ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS=3600`、`ARTEX_VULNHUB_HEARTBEAT_SECONDS=120`、`ARTEX_VULNHUB_SCOPE_REQUEST_INTERVAL_MS=250`。
- 备份/升级/回滚/验收清单：[docs/VULNHUB-DEPLOYMENT.md](docs/VULNHUB-DEPLOYMENT.md)。
- 平台 WAF 须对服务客户端豁免 JS 挑战（IP 白名单或「URI 前缀 + 密钥头特征」规则白名单，跳过 Bot/CC 挑战模块、保留基础防护）。

## 7. 安全设计

RoE 硬守卫（preToolUse）· intercept 审批（规则/LLM）· SSRF guard · Docker 沙箱（socket-proxy 最小权限）· 密钥零回显 · 全量审计 · 提交门禁本地+平台双闸 · 挑战/吊销分类退避（不盲目重试）。

## 8. 测试

```bash
GOTOOLCHAIN=go1.26.10 go build ./...
GOTOOLCHAIN=go1.26.10 go test ./client/vulnhub/... ./config/...   # 无外部依赖
GOTOOLCHAIN=go1.26.10 go test ./server/...                        # 部分用例需 ARTEX_PG_DSN（缺则环境性 skip/fail）
cd web && npm run test                                            # vitest
```

平台门禁对拍夹具锁本地 gate 与峰巢 vuln-quality 同口径；契约计数/版本锁见 CHANGELOG 与工程守门测试。

## 9. 目录与文档

```
agent/ client/ cmd/ config/ db/ enrich/ evidence/ guard/ intercept/
internal/ llmhttp/ llmpool/ llmrec/ mcphttp/ notify/ report/
selfupdate/ server/ sidequestion/ skills/ traffic/ web/
```

| 文档 | 内容 |
|---|---|
| [docs/VULNHUB-CLIENT.md](docs/VULNHUB-CLIENT.md) | 峰巢客户端实现/接口/同步规则/错误码映射（§16.8） |
| [docs/VULNHUB-DEPLOYMENT.md](docs/VULNHUB-DEPLOYMENT.md) | 部署/升级/回滚/验收/SELinux |
| [docs/VULNHUB-COMPLIANCE.md](docs/VULNHUB-COMPLIANCE.md) | AGPL §13 源码提供/归属/商标 |
| [docs/VULNHUB-REPORT-MAPPING.md](docs/VULNHUB-REPORT-MAPPING.md) | 报告字段与复测口径对齐 |
| [docs/GOAL-ALIGNMENT.md](docs/GOAL-ALIGNMENT.md) | v20 目标偏移治理：任务级边界硬闸/意图预算/验收治理/可观测 |
| [NOTICE-VULNHUB.md](NOTICE-VULNHUB.md) | 上游归属/修改声明/使用限制 |
| [CHANGELOG.md](CHANGELOG.md) | 版本历史（v20：目标偏移治理；v19：代理显式化/挑战分类/心跳可观测/门禁与 bulk 对齐/休眠路由清理） |

## 10. 生态拓扑与系统架构

ARTEX 为安全生态六系统之一（峰巢中台=业务唯一真相 · 探峰 TSF · ARTEX · Nessus · 守峰 PeakGuard · DSH 底座）。全景拓扑与分系统架构见 TSF 工作区《全生态组件拓扑与系统架构图.md》（官方图标拓扑 PNG + 7 张 Mermaid）；本仓存档：

![生态组件拓扑](docs/architecture/ecosystem-topology.png)

跨域红线：跨域仅守峰→峰巢 443 活动拉取（无入站 Webhook）；ARTEX 以服务密钥直连峰巢提交子集；PoC 不出甲方内网；峰巢为唯一业务真相（本地仅缓存）。

## 11. 界面预览

| 仪表盘 | 任务 | 探索图 | 对话 |
| :---: | :---: | :---: | :---: |
| ![仪表盘](screenshots/dashboard.png) | ![任务](screenshots/findings.png) | ![探索图](screenshots/graph.png) | ![对话](screenshots/chat.png) |

## License

[AGPL-3.0](LICENSE) · 修改版声明与上游归属见 [NOTICE-VULNHUB.md](NOTICE-VULNHUB.md)。上游基线 v0.3.43（`04ecb98f`）；**上游同步已终止**（2026-12-26），本仓为独立维护线。
