# 更新日志

本项目的重要变更记录在此文件中，格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)。

## [Unreleased]

### 目标偏移治理（v0.3.43-vulnhub.20，2026-12-26）

把「任务目标/范围」从提示词自律升级为**机器可执行硬约束 + 可验证验收 + 可观测度量**，切断「发现→侧枝→新意图→再发现」的偏移正反馈。方案与核查：TSF 工作区《ARTEX目标偏移治理方案-2026-12-26》《ARTEX任务偏移目标原因核查-2026-12-26》；运维/行为文档见 `docs/GOAL-ALIGNMENT.md`。

- **任务级目标边界硬闸（P0）**：`task_scope` 增 `boundary BOOLEAN NOT NULL DEFAULT FALSE` + `(task_id,boundary)` 索引；`source` 取值扩展 `goals/human/planner/company`；`uq_task_scope_v2` 冲突时若新行 `boundary=true` 则**提升**既有行（`boundary OR`、source/reason 更新，`RETURNING xmax=0` 保留 inserted 语义）。旧数据一次性回填 `boundary=TRUE WHERE source IN ('manual','company','agent')`（settings `task_boundary_backfill_v1` 守卫，避免后续 agent/auto 行被误提升）；`auto` 保持 FALSE。
- **边界来源**：goals 拆解器 `add_task_scope` → `source=goals,boundary=true`；测试资产页/任务范围手工新增 → `manual`；主 agent 经人对话 → `human`；任务创建关联企业 → `manual,true`；worker/意图资产自动累积 → `auto,boundary=false`。**`PlannerTools()` 移除 `add_task_scope`/`add_company_scope`**（planner 永远不能自行扩边界）；主 agent 保留 `add_task_scope`（人工动作、带 reason 审计日志）。
- **guard**：新增 `guard.TaskBoundaryResolver` 回调 + `CheckTaskBoundary`；`preToolUse` 在全局 `CheckTool` 之前做任务边界检查，违规返回新错误码 **`ARTEX_TASK_BOUNDARY_DENIED`**（列出越界 host + 本任务边界摘要 + 操作员确认提示），并写入 guard audit（`BoundaryDenialCount()` 计入任务 DTO）；边界与全局项目策略**取交集**，两者都必须通过；无边界 → 旧行为（仅告警）；`task_boundary_guard=false`/`ARTEX_TASK_BOUNDARY_GUARD=0` → 回退。
- **server**：`server/task_boundary.go` 由 `ListTaskScope(taskID)` boundary=true 行构造 `*TargetPolicy`（domain/subdomain→domain、ip/cidr→net、company→企业 scope 的域名/IP/CIDR；icp/keyword 仅展示不硬匹配），3s 缓存；`server.New` **无条件**安装 resolver（scopeGuard=false 也生效）。`checkTaskEgressBlacklist` 在 block/allow 规则**之前**做 boundary 判定（独立于 block 规则是否存在）：边界外 host 经录制代理同样被拦。
- **目标锚定与预算（P1）**：`exploration_nodes` 增 `goal_id BIGINT` + `(exploration_id,kind,goal_id)` 索引；`AddIntent` 从 payload 提取 `goal_id` 落列；`add_intent` schema 增 `goal_id`（有 goal 的任务必填，须为本任务 open/met 目标，否则明确报错；goalless 可省略；`add_task_intent` 平台工具同步带 `goal_id`）。每任务意图预算 total=**24** / per-goal=**8**（`task_intent_budget_default`/`task_intent_budget_per_goal` settings 或 `ARTEX_TASK_INTENT_BUDGET_DEFAULT`/`ARTEX_TASK_INTENT_BUDGET_PER_GOAL` env，0=关）；达限拒绝；**预算用尽（用量 ≥ total，或所有 open goal 均达 per-goal 上限）且无 open/running 意图 → 引擎自动 paused（`pause_reason=intent_budget_exhausted`）+ activity 提示「人工决定：继续/加预算/结束」**，再唤醒不调 planner 空转。overview 注入 `intent_budget{total,used,remaining,per_goal}`（used 不含软删除意图）。
- **结构化去重**：`addOneIntent` 对同 goal、锚点集合相同/子集的既有 open/running/paused 或最近 12 条已结束意图 → 拒绝并给出既有 id；已结束意图仅当 `parent_ids` 含**该意图结束之后创建**的 fact/finding（`created_at > completed_at`）才允许重派。
- **prompt 收敛**：planner 硬底线加预算前提（`remaining>0` 且确有 open goal 新方向）；"深度优先/路线多样"限定在任务目标边界内、指向 open goal；删除"该派就派/别把 0 意图当偷懒默认"绝对化措辞；心跳 lead 改为"只复核；无新事实/预算用尽可不派新意图（0 意图正常）"。worker system 顶部（代码自有不可编辑）注入**任务目标 + 授权边界摘要**；删"发散是好事"，改为侧枝仅 `record_fact(lead:true)` 交 planner、不得验证/扩边界。`record_fact` 新增可选 `lead:true`；overview 单列 `lead_facts`（≤10），普通 `recent_facts` 排除 lead。
- **验收治理（P1）**：`prove_goal` 结构校验——evidence 须来自 `goal_id==该 goal` 的意图经 `yields` 边产出；来自其它 goal 的意图 → 拒绝并说明；旧数据（来源意图无 goal_id / 无来源意图）→ 降级 warn 放行文案。`goal_met` 仍有 open goal 时拒绝（"请用 prove_goal 逐个证明"），默认仍 defaultUnbound。新增主 agent 工具 **`supersede_goal(goal_id, reason)`**（仅 MainAgentTools；state→superseded，payload 记 reason/时间 + activity 审计；`POST /api/tasks/{id}/goals/{gid}/supersede` 供 UI）。auto-done：所有 goal ∈ {met,superseded} 且至少 1 met（`prove_goal`、`supersede_goal`、planner 轮末兜底、UI API 一致）。goal payload 增 `acceptance/source/fallback`；goals 拆解器强制 `acceptance`（缺则拒绝），`set_goals` 接受并保存；拆解回退目标标 `fallback:true`（UI 标黄"未拆解（原文目标）"）。
- **可观测 + Web**：overview 增 `intent_budget`、`goals[].acceptance/source/fallback/intents{open,running,done}`、`lead_facts`、`intent_budget`、`boundary{status,summary,entries}`、`boundary_denials`、`intents_without_goal`。TaskDTO additive：`intent_budget`、`intents_total`、`intents_without_goal`、`boundary_denials`、`lead_facts`、`budget_remaining`、`boundary_status/summary/entries`；GoalDTO 增 acceptance/source/fallback/superseded_reason/intents。Web：任务页头**边界徽标**（已启用/未设定/已关闭 + 清单 tooltip + 已拦截计数）、**意图预算条**（≥80% 黄色、用尽横幅与 `intent_budget_exhausted` 暂停文案）、目标区 **acceptance**（缺失提示）/fallback/意图计数/superseded（含"废弃目标"按钮与理由 prompt）；范围列表标 boundary 徽标；`goal.superseded` 状态；zh/en i18n 键一并登记（`goalAlignment.*`）。
- **设置/开关**：`task_boundary_guard`(默认 true)、`task_intent_budget_default`(24)、`task_intent_budget_per_goal`(8) 进 `/api/settings` payload 与 PUT（env 覆盖优先）。任务级 `intent_budget` 覆盖列本轮**未做**（可后续 additive 增补）。
- **prompt 存量库刷新**：新增一次性 `reseedBuiltinPromptOnceV20`（flags `goals_prompt_acceptance_v20`/`mainagent_prompt_goal_alignment_v20`/`planner_prompt_goal_alignment_v20`/`worker_prompt_goal_alignment_v20`），旧库追加新版默认并保留历史版本；DB `agent_prompt_vars` 为 planner 增 `Scope`、worker 增 `Goal`/`Scope`。
- **测试**：新增 `guard/task_boundary_test.go`、`agent/goal_alignment_test.go`、`agent/goal_alignment_db_test.go`、`server/task_boundary_db_test.go` 等（覆盖边界内/外/无边界/flag 关/交集、source 归属、planner 工具集无扩权、budget/goal_id/去重/prove_goal 校验/supersede/overview 字段/回填迁移；DB 用例缺 `ARTEX_PG_DSN` 自动 skip）。`GOTOOLCHAIN=go1.26.10 go build ./...` 0 错误。
- **已知限制**：TUN 透明网关未覆盖任务边界（强制以 **工具层 + 录制代理** 为准，文档明示）；icp/keyword 不能硬匹配（仅展示）；无边界旧任务仅告警不阻断；预算为全局设置、无任务级覆盖。
- 构建：`scripts/build-vulnhub.sh --version 0.3.43-vulnhub.20`。

### ARTEX 自身缺陷修复（v0.3.43-vulnhub.19，2026-12-26）

针对 12-26 断连事件复盘的 10 项自身缺陷修复（方案：TSF 工作区《ARTEX自身问题修复方案-2026-12-26》；逐项落点与验收见 docs/VULNHUB-CLIENT.md §16）。

- **P1-1 出站代理显式化（根因级）**：`client/vulnhub` 默认 `tr.Proxy=nil`=直连，不再静默继承环境 `HTTP(S)_PROXY`；新增 `vulnhub.proxy` + `ARTEX_VULNHUB_PROXY`（http/https/socks5/socks5h，可带账密，复用 selfupdate 代理解析）；`Options.Proxy` 注入全部生产客户端；status/settings 增掩码 `proxy`（账密不回显），传输错误包装 `via proxy …` 明示来源。**迁移**：原依赖环境代理的部署须显式配置 `vulnhub.proxy`/`ARTEX_VULNHUB_PROXY`，否则升级后为直连（205 现网本就直连，无需迁移）。
- **P1-2 WAF 挑战分类器**：text/html（含 200 JS 挑战）/468/`acw_sc__v2`/`arg1`/`aliyun_waf_aa`/SafeLine → 本地码 `VULNHUB_WAF_CHALLENGE`（保留原 status）+ actionable 文案；heartbeat/submit/retry 归传输类（不 halt、不记门禁失败）；专用退避尊重 Retry-After 封顶 2min；status `failure_class=challenge` + UI 挑战横幅。
- **P1-3 心跳可观测**：status 增 `next_attempt_at/backoff_seconds/failure_class`；UI 连接卡下次重试倒计时 +「立即重试」（新端点 `POST /api/vulnhub/heartbeat/retry`，重置退避+即时尝试）；「测试连接」成功重置退避；连败 ≥5 经 notify 渠道告警（每 5 次一次）；401 halt/403 stop 语义不变。
- **P2-4 blockNewInRetest 默认 false**：与平台 D26 放宽口径一致（复测期新发现默认放行）；env/已保存值尊重，存量 true 不强制迁移；README v14 口径纠偏。
- **P2-5 门禁对齐平台**：gate 接受 typeDetails 结构化证明（weakpwd 口令列表/host+output/privilege/network/cloud/config item+当前值，镜像平台 vuln-proof.ts 阈值）；单条+bulk 透传 `cvssScore`/`typeDetails`；cvss 缺失仅 advisory。
- **P2-6 bulk 对齐**：bulk-async 携带与单条同口径 `X-ARTEX-Verification` 头（批次级分类）；job 结果幂等回写 `vulnhub_submissions`（externalId→platform_vuln_id，receipt 含 bulk_job_id）；同步页「已提交漏洞」含 bulk 条目（「批量」徽标）。
- **P3-7 越子集清理**：retest 直推（POST /vulns/:id/retests，白名单外必 403）改走 **ticket callback retest 透传**（ticketId 显式或自动解析活跃复测工单；无工单 409 RETEST_TICKET_REQUIRED）；删除工单回复/链路写/证据 attach·signed-url·caption 路由与 SDK（平台人工通道，docs §16.7 明示）；死 SDK `ValidateVuln`/`UpdateTicketStatus`/旧 `ListTickets`/`GetTicket`/`BuildRetestProofs`/`BuildChainInput` 删除；只读 pull 保留；grep 零残留。
- **P3-8 错误码映射文档化**：`PROJECT_AUTHORIZATION_REVOKED`/`PROJECT_AUTH_CHECK_FAILED` ↔ 403 `ARTEX_PROJECT_DENIED` 等映射表入 docs/VULNHUB-CLIENT.md §16.8；UI 指路峰巢「API 管理」项目授权/密钥授权范围。
- **P3-9 UI 审计**：基线已无 10.14.0.205 硬编码占位与硬编码英文（审计确认）；新增 UI 全量 t() 双语 + 主题类（dark: 变体）。
- **P3-10 /api/health**：无管理员 JWT 返回 version + heartbeat 状态摘要（不含密钥/项目明细）；/api/version 保持鉴权。
- **测试**：新增 proxy/challenge/gate-typeDetails/bulk-header/heartbeat-v19/config-v19/server-v19 测试；`GOTOOLCHAIN=go1.26.10 go build ./...` 0 错误；`go test ./client/vulnhub/... ./server/... ./config/...` 全绿；web `next build --webpack` 0（Turbopack 在 node_modules junction 环境恐慌，属环境限制）。
- 构建：`scripts/build-vulnhub.sh --version 0.3.43-vulnhub.19`（ldflags 注入 main.version + server.VulnhubVersion；自更新禁用不变）。

### 峰巢（VulnHub）独立客户端接入（本地改造）

- 基于上游 **v0.3.43**（`04ecb98f`）获取并改造；基线 tag `upstream-v0.3.43`。
- 新增 `client/vulnhub`：峰巢 API 客户端（validate / push_vuln / evidence / chain / bulk-async / retest / initial-snapshot / tickets / callback）、当前平台 10 要素/类型证明门禁、verification 四态映射、finding→payload 映射、proof 生成、D100 复测构造、工单回调构造。
- 新增 `config.Vulnhub`（`ARTEX_VULNHUB_*` / `config.json`；`autoSubmit=false`、`blockNewInRetest=true`）与 `vulnhub_submissions` / `vulnhub_submission_events` 状态表。
- 新增运行时路由：`POST /api/exploration/findings/{id}/vulnhub/submit`、`GET .../vulnhub`、`GET /api/vulnhub/status`、`POST /api/vulnhub/test`、`POST /api/vulnhub/halt/clear`；`update_finding_report` 后自动重试、`FindingRecorder` 包装自动档。
- 说明与边界：`docs/VULNHUB-CLIENT.md`。初测提交闭环已接全；retest / chain / bulk / callback 为 SDK + 纯函数，内核 HTTP 入口待后续阶段。

### 受管构建、自更新禁用与部署合规（R0 / R6）

- 新增 `scripts/build-vulnhub.sh`（及 PowerShell 薄封装 `scripts/build-vulnhub.ps1`）：从 `go.mod` 读取钉版 Go 并在工具链不匹配时默认失败（更旧永远拒绝；`ARTEX_ALLOW_GO_MISMATCH=1` 仅放行更新版本做本地验证；默认 `GOTOOLCHAIN=local`）；`GOPROXY` 可用环境变量覆盖；`npm ci` 可选 + `NEXT_EXPORT=1 npx next build` → 同步 `server/webui/dist`；`-tags embedui -trimpath` 构建 linux/amd64 与 windows/amd64，注入 `main.version` 与 `server.VulnhubVersion`（符号存在时）；打包 ZIP（`start-vulnhub.sh/.bat`、`config.example.json`、`skills/`、docs、`LICENSE`、`NOTICE-VULNHUB.md`），输出 `SHA256SUMS` 与 `BUILD-INFO.txt`。
- 新增 `ARTEX_SELFUPDATE_DISABLED`（`1/true/yes/on`）受管自更新禁用：`selfupdate` 包短路 `Bootstrap`/`Settle`/`Stage`/`Rollback`/`FetchLatest`/`HasBackup`；`GET /api/update/check` 返回 `200 {disabled:true,has_update:false,boot_notice:…}`；`POST /api/update/apply|rollback`、`GET /api/update/stream`、`PUT /api/update/settings` 返回 `403 {disabled:true,error:…}`；`GET /api/update/settings` 返回 `{proxy:"",disabled:true}`；全部不访问 GitHub、不写库、不换装、不重启。受管 ZIP 的 `start-vulnhub.*` 固定该变量为 `1`。
- 新增单元测试 `server/update_disabled_test.go`、`selfupdate/disabled_test.go`，并修正 `detectDeployDir` 在 Windows 上对 POSIX 部署路径的判定（原有 `TestDetectDeployDir` 在 Windows 失败）。
- 新增 `docs/VULNHUB-DEPLOYMENT.md`（Linux/systemd + Docker 沙箱拓扑、8787/8788 回环/内网 + TLS 反代、独立 PostgreSQL/data、配置/服务密钥/心跳/Yakit MCP、备份升级回滚、自更新禁用语义、受管构建、验收清单）、`docs/VULNHUB-COMPLIANCE.md` 与 `NOTICE-VULNHUB.md`（AGPL-3.0 §13 网络源码提供、上游归属 v0.3.43、修改声明、仅授权测试与上游更严格声明的冲突提示、商标注意、非法律意见）；README 增加受管构建/部署/合规入口与自更新提示。
- 已知限制：前端未改（无 `disabled` 字段/内建源码链接；版本页仍显示更新代理输入框与上游说明，保存会 403）；Docker Compose 须通过 override 注入 `ARTEX_SELFUPDATE_DISABLED=1` 并收紧端口；`server.New` 心跳生命周期接线与 M4/M6/M9 能力见其它变更项与验收记录。

### 峰巢二开第二阶段：心跳注册 / 项目范围硬守卫 / 复测与工单回调编排 / 提示词口径

- **M5 心跳注册**：`client/vulnhub.Heartbeat` 改为 `POST /artex/heartbeat`（`{version?, egressIp?}`，返回 `ok/clientId/clientName/serverTime`，401 不重试、429/5xx 重试）；`server/vulnhub_heartbeat.go` 在 `server.New` 启动后立即/每 60s 定期心跳（`ARTEX_VULNHUB_HEARTBEAT_SECONDS` 可调、退避上限 10min；`ARTEX_VULNHUB_EGRESS_IP` 可选）。401 revoked/expired 持久化 `vulnhub_halt` 并停止循环；403 停循环不写 halt；成功清除更早的旧 halt。`GET /api/vulnhub/status` 增加 `heartbeat` 状态快照。
- **M4 项目范围硬守卫（RoE）**：`guard/roe.go` 支持域名（apex+子域）、`*.` 子域通配、IP/CIDR；`Guard.preToolUse` 在 intercept 前拦截越权目标，返回含 `ARTEX_PROJECT_DENIED` 的平台管控消息且零远端请求。提取覆盖 `mcp__*`、WebFetch、deepseek_fetch 的 URL/`Host:`/`:authority`/网络字段，以及 Bash/shell 的 URL/IP/CIDR/Host 与 curl/nmap/httpx 等常见命令目标；loopback 始终放行；无法推断目标时不拦（限制见文档）。
- **范围来源与配置**：`client/vulnhub.ListProjectTargets/ListAssets/LoadProjectScope` 从已授权峰巢项目拉取 targets（ip/cidr/domain）+ assets；`server/vulnhub_scope.go` 启动时先装 fail-closed 空策略，异步加载后每 5 分钟刷新（`ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS`），失败保留旧策略；空范围 = 拒绝所有非本地目标。新增 `vulnhub.scopeGuard`（默认 true 当配置 projectIds）与 `ARTEX_VULNHUB_SCOPE_GUARD`；`GET /api/vulnhub/status` 暴露 `scope_guard`/`scope_guard_enabled`。
- **M9 复测与补料编排**：新增 5 个 JWT 保护端点：`GET /api/vulnhub/retest/pending`、`GET /api/vulnhub/retest/{vulnId}/snapshot`、`GET /api/vulnhub/retest/{vulnId}/history`、`POST /api/exploration/findings/{id}/vulnhub/retest`、`POST /api/exploration/findings/{id}/vulnhub/ticket-callback`。要求 finding 已有平台映射且 vulnId 一致；本地 D100 gate 不通过 422 零远端写；401 持久化 halt；错误码/缺项透传；事件落 `vulnhub_submission_events`。`PushRetestInput` 增 `retesterId/retestDate`；`TicketCallbackInput.Retest` 改为 `json.RawMessage` 以支持平台部分对象（避免合成 null 触发 400）。
- **M7 提示词口径**：`agent.PromptAddendum` 代码内置峰巢口径（初测 10 要素/类型主证明、verification 四态、复测 D26、证据/工单补料、401/403 停止报告、密钥不外泄），由 `server.New` 在 vulnhub 配置时挂载，DB 提示词编辑无法移除；上游提示词本已中文，未做逐字改写。
- **M10 报告映射**：新增 `docs/VULNHUB-REPORT-MAPPING.md`（字段映射、报告布局、D100/证据角色、边界）；实现仍以 `client/vulnhub/mapping.go` 为准。
- **测试**：新增 `guard/roe_test.go`、`client/vulnhub/scope_test.go`、`heartbeat_test.go`、`ticket_callback_test.go`、`server/vulnhub_{heartbeat,scope,retest,prompt}_test.go`、`server/update_disabled_test.go`、`selfupdate/disabled_test.go`；`go build ./...`、`go vet` 通过；新增测试全绿（见验收记录）。
- **未完成**：M6 Yakit 真实截图（本机 11432 Yakit MCP 无 screenshot 工具、`-t screenshot` 实例返回 Tools not supported）；M10 版式级对齐；无 ARTEX PostgreSQL 的 live E2E（仅 fake/httptest）；前端未加二开新功能 UI。

### TSF 工作台功能对齐：工单/回调处理、链路、证据、批量与拉取（2026-12-23 第三阶段）

对照 TSF D87 `workbench/*`（vulns/chains/tickets/evidences/retests）补齐 ARTEX 缺口；**回调处理为重点**。

- **Tickets + 回调处理**（`client/vulnhub/ticket*.go`、`callback_gate.go`；`server/vulnhub_tickets*.go`）：新增 `GET /api/vulnhub/tickets`（allowlist/筛选/分页/统计）、`GET /api/vulnhub/tickets/{ticketId}`（detail + `missing[]` + `is_retest_ticket`）、`POST .../reply`（body/visibility 校验）、**`POST /api/vulnhub/tickets/{ticketId}/callback`** 与 `.../handle`。回调先做 body 校验 → 取 ticket detail → 项目 allowlist/状态校验 → 提取 `contentSnapshot.auditItem.missing[]`（fallback related/top-level）→ 移植 TSF `evaluateTicketCallbackCoverage` 的本地覆盖门禁（缺项 400 `TICKET_CALLBACK_MISSING` + missing/coverage，零远端写入）→ 初测工单支持从本地已映射 finding 自动构建 fields/testCases/evidenceIds（`auto`/空 body）→ 复测工单仅原样 `retest`（缺失时可由本地最新 finding_retests 自动构建）→ `CallbackTicket`。成功/失败/401 写 `vulnhub_submission_events`；401 持久化 halt，读可用、写 409 `VULNHUB_HALTED`。新增 SDK `ListTicketsFiltered`/`GetTicketDetail`/`ReplyTicket`/`UpdateTicketStatus`、`ValidateCallbackBody`/`EvaluateCallbackCoverage`/`ShapeMissing`。
- **Chains**（`client/vulnhub/chain.go`；`server/vulnhub_chain*.go`）：`GET /api/vulnhub/chains`、`GET .../{chainId}`、`POST /api/vulnhub/chains`、`PATCH .../{chainId}`、`POST .../{chainId}/status`、`POST /api/vulnhub/chains/validate`、`POST /api/exploration/findings/{id}/vulnhub/chain`（由 finding 映射的 vulnId 构建单步链）。含项目 allowlist/归属校验、TSF 风格创建/更新预检（缺项 `CHAIN_ELEMENTS_MISSING`）、状态枚举、`externalId` 冲突、401 halt；SDK 新增 `ListChains/GetChain/UpdateChain/UpdateChainStatus/ValidateChain`。`ChainStep` 暂未含 `attackTactic/attackTechnique`，显式传入会被 400 拒绝（不静默丢）。
- **Evidences**（`client/vulnhub/evidence.go`；`server/vulnhub_evidence*.go`）：`GET /api/vulnhub/evidences`、`GET .../{id}`、`GET /api/vulnhub/vulns/{vulnId}/evidences`、`POST /api/vulnhub/evidences`（JSON base64 / 本地 finding proof / 本地 traffic evidenceRef 上传）、`POST .../signed-url`（路径/evidenceId 归属校验 + URL 绝对化）、`POST .../attach`（vuln/chain，归属与同项目校验）、`PATCH .../{id}`（caption）。SDK 新增 `ListEvidences/GetEvidence/ListVulnEvidences/SignedEvidenceURLs/AttachEvidence/UpdateEvidence/GetEvidenceTarget`。删除/解除关联未做（需人工密码，token 不可用，避免代传密码）。
- **Bulk/Pull**（`client/vulnhub/pull.go`；`server/vulnhub_bulk*.go`）：`GET /api/vulnhub/vulns`、`GET /api/vulnhub/vulns/{vulnId}`（项目归属校验）、`POST /api/vulnhub/vulns/bulk-async`（`findingIds[]` 或显式 `vulns[]`，本地构建/门禁/证据上传/阶段守卫/自动 batchKey，全门禁失败 422 零远端）、`GET /api/vulnhub/jobs/{jobId}`、`POST .../retry`。SDK 新增 `GetVulnDetail`。不自动回写 bulk job 结果到本地映射（需调用方轮询 job；后续可加）。
- **接线**：`server/vulnhub_api.go` 的 `registerVulnhub` 追加 `registerVulnhubTickets/Chains/Evidence/Bulk`；共 **24 条新路由**（JWT 本地保护）。无新增 DB schema（事件复用 `vulnhub_submission_events`，bulk 全局事件 `finding_id=0`）。
- **测试**：新增客户端/服务端 parity 测试（tickets 20、chain 20+、evidence 26、bulk 34 等，fake/httptest 无 PG）；`go build ./...`、`go vet ./client/vulnhub ./server` 通过；`go test ./client/vulnhub -count=1` 全绿；`go test ./server -run 'Vulnhub|...' -count=1` 全绿（含原 retest/heartbeat/scope/prompt/update 回归）。
- **未做/边界**：TSF 的「回调成功后自动进入 DSH 会话」「Insight/Review/AI reproduce」不照搬（ARTEX 独立任务模型）；ticket 状态更新/分配过滤未暴露 HTTP（SDK `UpdateTicketStatus` 已有）；bulk 无后台 job 结果回写；evidence 删除/unlink 未做；无真实 PG E2E；无前端 UI。

### 系统设置 → 「峰巢对接」独立子页面（2026-12-24）

- **前端（系统配置 → 峰巢对接）**：`web/src/app/(main)/system/settings/page.tsx` 新增目录项 `vulnhub`（`峰巢对接` / VulnHub integration，`PlugZapIcon`，位于「安全与接入」之后；支持 `#vulnhub` 深链与设置搜索关键词 `settings.keywords.vulnhub`）；新增 `_components/vulnhub-card.tsx`。
  - 状态卡：已配置/未配置、online/offline（heartbeat）、halted 提示 + 「解除熔断」、范围守卫 active/allowed_entries/summary、heartbeat version/时间/egress IP、项目数、config path；「测试连接」调用 `/vulnhub/test` 并显示 actor/project/scopes。
  - 连接表单：峰巢地址、服务密钥（password 输入；回显仅 `api_key_hint`，留空=保持原密钥，不落日志/不 hydrate）、实例 ID；`env_overrides` 列表警告。
  - 项目授权：从 `GET /api/vulnhub/projects` 加载当前密钥已授权项目（name/code/status 复选卡片，全选/清空；列表失败时回退保留已存 ID）；默认项目下拉（仅已选项目，校验一致性）；说明新增授权需到峰巢 API 管理。
  - 行为开关：自动提交初测、复测期禁止新发现、批量异步、项目范围硬守卫、超时秒数（1–300）。
  - 保存：`保存设置`（restart:false）→ 返回 `restart_required` 时显示「需重启 ARTEX 生效」横幅与按钮；`保存并重启`（restart:true）→ 轮询 `/api/health` + settings 直到恢复（≤60s），失败提示；dirty 跟踪/按钮禁用/加载错误态；全部文案 zh/en 走 i18n（153 新 key）。
- **后端**：新增 `server/vulnhub_settings.go`：`GET/PUT /api/vulnhub/settings`、`GET /api/vulnhub/projects`（JWT 本地保护，已在 `registerVulnhub` 注册）；`client/vulnhub/projects.go` 的 `ListProjects`（`GET /projects?pageSize=100&page=N` 分页）。
  - 设置读取返回 effective 值 + `api_key_set/api_key_hint`（**永不返回 apiKey**）+ `env_overrides`（仅环境变量名）+ `auth_header_set`；PUT 校验后原子写 `config.Path()` 顶层 `vulnhub` 块（temp+fsync+rename、0600；保留 database/task_user_agents/未知顶层及嵌套键）；空白 apiKey 保留旧值，新 key 必须 `vh_at_` 16–256 字符；project_ids 去重/顺序/≤500；default 必须属于 project_ids；timeout 1–300。
  - `restart_required`：仅 base_url / apiKey / project_ids / 生效 scope_guard 变化为 true（heartbeat/scope 循环启动时读配置）；`restart:true` 保存成功后 300ms 调用 `requestRestart()`（main 退出 75，由 systemd 拉起）。
  - **修复**：`client/vulnhub.Status` 改用 `POST /artex/heartbeat` 并映射为 ARTEX actor（平台 `/auth/me` 仅 JWT，服务密钥恒 401，之前「测试连接」会 502）；`restart_required` 对 base_url 做归一化比较（保存未改动的设置不再误报需重启）。
- **测试/构建**：`client/vulnhub` 全绿（含 ListProjects 6 项）；`server -run 'Vulnhub|SelfUpdateDisabled|...'` 全绿（含 settings 16 项：round-trip/掩码/未知键保留/0600/验证/重启语义/项目分页）；`i18n.test.cjs` 14/14；`npx tsc --noEmit` 0；`NEXT_EXPORT=1 npx next build` 0（36 静态页）；`go build ./...`、`go vet` 0。注：`npm run test:i18n` 仍有一个干净基线可复现的既有 `screen-pages` intelligence 用例失败（与本次无关）。

### 自动重试补强 2：WAF HTML 403 不再误判为项目拒绝；WAF 失败多轮后台重试（v0.3.43-vulnhub.18，2026-12-24）

- **根因修复**：`IsProjectDenied` 把任意 403 都标为 `ARTEX_PROJECT_DENIED`，导致 SafeLine HTML 403 挑战页被当作永久权限错误（`vulnhubSubmitRetryable` 不重试；UI 误报项目拒绝）。现在 `handlePrePushError` / `handlePushError` 在 403 分支前用 `vulnhubErrorLooksLikeHTMLChallenge` 识别 HTML 挑战页：`LastErrorCode` 记 `VULNHUB_UPSTREAM_ERROR`、Receipt 保留 status 403 + HTML、返回 502；瞬时重试与后台可重试判定均生效。
- `vulnhubSubmitRetryable` 在非重试 code 白名单**之前**检查底层 `se.Err` 是否 HTML 挑战，兼容历史被误标的 `ARTEX_PROJECT_DENIED` + HTML 错误。
- **WAF 后台多轮**：`vulnhubFailedRetryRounds` 对普通可重试失败每 submission 每进程 1 轮；WAF/HTML 挑战允许 **3 轮**（每分钟一轮），其余错误仍 1 轮；仍受总预算（Attempts>0 最多 6 次；Attempts=0 时每轮 3 次）与授权/绑定/halt 约束。
- 实测：v17 后台已对 663/666（WAF HTML 403，attempts=0）自动重试，但当时因 `ARTEX_PROJECT_DENIED` 误标仅 1 次（约 1s），未等待 WAF 恢复；v18 后将识别为可重试并最多 3 轮；finding 669 attempts=7 已超总上限，不再自动重试（保留失败记录，可手动重新提交）。
- 测试：新增“HTML 403 被误标 ARTEX_PROJECT_DENIED 仍可重试”用例；`go test ./server -run 'VulnhubSubmitRetry|VulnhubFailedSubmissionRetryable' -count=1` PASS；`go build ./...`；`tsc` 0；i18n 14/14；Next build 0。

### 自动重试补强：识别 WAF HTML 403、后台轮次/预算上限（v0.3.43-vulnhub.17，2026-12-24）

- **WAF 挑战页 403 可重试**：实测失败样本中出现 `upload_evidence_failed` 403 + `<!DOCTYPE html>` 安全挑战页（`last_error_code` 为空、`attempts=0`）。`vulnhubErrorLooksLikeHTMLChallenge` 现在识别 `<!doctype html>` / `<html` / `invalid character '<'` / SafeLine / access too fast，并将这类 403 视为瞬时错误重试；真实 `ARTEX_PROJECT_DENIED` 403 仍不重试。
- **后台轮次/总预算**：失败记录可能在上传证据阶段失败（`Attempts` 尚未自增），仅靠 Attempts 会无限重试。新增 `vulnhubFailedRetryRounds`（每进程每条 submission 最多 1 轮后台重试）、`runVulnhubSubmitWithRetryLimit`（后台按剩余预算决定尝试次数：`Attempts>0` 时最多到总 6 次；Attempts=0 时后台最多 3 次）；即时仍默认 3 次。成功清理轮次标记。
- 实测（v16 部署期间用户数据）：`submissions total=11 / submitted=5 / blocked=3 / failed=3`；后台巡扫已对 finding 669（`VULNHUB_UPSTREAM_ERROR`，HTTP/2 stream error）自动重试 3 次（attempts 1→4，仍失败）；finding 663/666 为 WAF HTML 403 空 code 失败，v17 将纳入自动重试。新增对应单测（WAF HTML 403/空 code/receipt 可重试；limit=2 预算测试）。
- 验证：`go build ./...`；`go test ./server -run 'VulnhubSubmitRetry|VulnhubFailedSubmissionRetryable' -count=1` PASS；`tsc` 0；i18n 14/14；Next build 0。

### 提交失败自动重试（v0.3.43-vulnhub.16，2026-12-24）

- **即时自动重试**：单条提交（手动）与 autoSubmit 均对**瞬时错误**自动重试，单次最多 **3 次尝试**（初始 + 2 次重试），退避 2s / 5s；重试仍复用同一 externalId（幂等，不重复创建漏洞）。新增 `server/vulnhub_submit_retry.go`。
  - 可重试：HTTP 408/429/5xx、网络/超时/EOF/连接重置、WAF 挑战 HTML 导致 JSON decode 失败、无状态码的上游错误。
  - 不重试：本地门禁 422、平台要素缺失 4xx、授权/项目拒绝/密钥吊销（含 halted）、冲突、工单回调、项目阶段锁定、复测禁止新发现、本地构建/存储错误、context 取消。
- **后台失败重试巡扫**：每 60s（`ARTEX_VULNHUB_RETRY_INTERVAL_SECONDS` 可调，最小 5s）扫描 `vulnhub_submissions` 中 state=failed 且上次错误可重试的提交：仅当任务已绑定项目且当前平台仍授权该项目时，按该项目的超时规则重试；总尝试次数上限 **6 次**（即时 3 次 + 后台最多 3 次）；遇到 halt 跳过；软连接/绑定不删；成功/永久错误后自动停止。`handlePrePushError` 现在也保存 receipt（status/code），便于后台判断 5xx/403。
  - 重试会写审计事件 `auto_retry_scheduled`（含 retry 序号、delay_ms、error）；失败重试仍计入 `Attempts`，状态 Dialog 可见。
  - 可重试失败限定：`VULNHUB_UPSTREAM_ERROR` / `RATE_LIMITED` / `REQUEST_TIMEOUT`、receipt 中 status 408/429/5xx、或错误文本含 timeout/deadline/connection reset/eof/invalid character '<'/HTTP 5xx/429/too many requests/upstream；blocked/halted/conflict/权限/门禁永不后台重试。
- **UI**：编辑同步动作页面增加自动重试说明（仅瞬时错误；最多 3 次尝试 + 后台至总计 6 次）；原提交状态 Dialog 的 attempts/events 可观察重试。
- 测试：新增 `server/vulnhub_submit_retry_test.go`（3 类：错误可重试分类、重试循环成功/非重试立即停止/耗尽 3 次、持久 failed 记录后台可重试分类）。`go build ./...`、`go test ./server -run 'VulnhubSubmitRetry|VulnhubFailedSubmissionRetryable|Vulnhub|ProjectSync' -count=1` PASS；`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS。

### 「同步规则」增加同步动作编辑页面（v0.3.43-vulnhub.15，2026-12-24）

- **主页面只显示项目卡片**：同步规则页项目卡片移除内联的自动提交/批量提交/超时/保存表单，改为紧凑摘要（自动提交 开/关、批量提交 开/关、超时 N 秒）+ **「编辑」** 按钮；任务—项目连线、点击/拖拽连接保持不变。
- **独立编辑页面**：点击项目卡片「编辑」进入「编辑同步动作」页面（同 Tab 内编辑视图：返回同步规则 + 项目信息 + 提交行为表单）；修改自动提交/批量提交/请求超时（1–300），保存成功后 toast 并自动返回同步规则；失败保留错误提示与草稿（`saveProjectRule` 返回成功标记）；已解除授权项目仍只读/暂停推送。
- 新增 i18n：`rules.edit` / `rules.on` / `rules.off` / `rules.autoSummary` / `rules.bulkSummary` / `rules.timeoutSummary` / `edit.title` / `edit.description` / `edit.back` / `edit.notFound`（zh/en）。
- 验证：`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS；Go 无改动。

### 「同步规则」：任务—项目连线 + 每项目提交行为（v0.3.43-vulnhub.14，2026-12-24）

- **页面重构**：峰巢同步「项目与任务」Tab 改名 **「同步规则」**（`VulnhubProjectsPanel` 重写）：
  - **删除项目授权显示**：不再显示项目授权勾选列表、「已保存」fallback 列表、保存/重启/范围守卫/全局提交行为等旧控件；设置页的迁移提示块也删除，设置页状态卡移除「授权项目 N 个」「项目范围守卫」两项，只保留连接/心跳/测试连接/密钥。
  - **任务 ↔ 项目连线**：左侧任务节点、右侧项目节点，SVG Bezier 连线（ResizeObserver + resize/layout 测量）；点击任务再点击项目标题即可连接/改绑（支持拖拽任务到项目）；每个任务只绑一个项目、多个任务可连同一项目；保存 `PUT /api/vulnhub/task-projects/{taskId}`；失败回滚/提示。
  - 项目节点 = 平台当前已授权项目（`GET /projects`）+ 仍有任务连接的已解除授权项目（amber「授权已解除（暂停推送，绑定保留）」，保留连线与规则，不显示未绑定的已保存项目）。软连接保留策略不变。
  - **每项目提交行为**（`vulnhubProjectSync`）：自动提交（默认 **开**）、批量提交（默认 **开**）、请求超时（默认 **30s**，1–300）；按项目单独保存 `PUT /api/vulnhub/project-sync/{projectId}`；**删除「复测期间禁止新发现」** 控件，host config `blockNewInRetest=false`；已解除授权项目规则只读/暂停推送。
- **后端每项目同步规则**：新增 `server/vulnhub_project_sync.go`（settings `vulnhub_project_sync`，无 schema 迁移；默认 `{auto_submit:true,bulk_async:true,timeout_seconds:30}`）+ `GET /api/vulnhub/project-sync` / `PUT /api/vulnhub/project-sync/{projectId}`（超时 1–300，否则 400 `INVALID_TIMEOUT`；项目未在保存/当前授权列表 400 `PROJECT_NOT_AUTHORIZED`）。
  - autoSubmit 改为**按项目规则**，默认开启（不再读全局 legacy `auto_submit`）；按规则超时构造 submitter；已解除授权 / 未授权仍跳过并保留绑定。
  - 单条提交按任务绑定项目规则使用 `TimeoutSeconds`（`newVulnhubSubmitterWithTimeout`）；`/vulnhub/test` 仍使用当前授权第一个项目。
  - Findings 提交 Dialog 读取 `project-sync` 规则，默认模式按项目 `bulk_async`（默认 **bulk**，可切逐条）；超时默认 30s。旧全局 `bulk_async` 不再决定默认模式。
  - 新增 `server/vulnhub_project_sync_test.go`（默认 true/true/30）。
- host config 同步：`autoSubmit=true`、`bulkAsync=true`、`blockNewInRetest=false`、`timeoutSeconds=30`、`scopeGuard=false`、`defaultProjectId=""`、`projectIds=18` 保留。
- 验证：`go build ./...`；`go test ./server -run 'Vulnhub|ProjectSync' -count=1` PASS；`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS。

### 修复「测试连接」403 ARTEX_PROJECT_DENIED（v0.3.43-vulnhub.13，2026-12-24）

- **根因**：设置页「测试连接」仍把 `savedProjectIds[0]` 作为 `projectId` 发送（默认项目已删除后回退到保存列表第一个）。该首个保存项目 `cmxum8g...` 已被峰巢解除密钥授权 → `GET /projects/{id}` 返回 `403 ARTEX_PROJECT_DENIED`。
- **修复**：`vulnhub-card.tsx` 的 `runTest` 不再发送任何保存项目 ID（不传 projectId）；由后端 `/api/vulnhub/test` 自动选择**平台当前授权的第一个项目**（v12 已实现该后端逻辑，`POST /api/vulnhub/test {}` 实测 200，project.id=`cmxfi4q4100rdmnb8ohl75snk`）。403 仅代表旧测试请求显式传了已解除授权项目，不是连接/密钥失效。
- 验证：`tsc` 0；i18n 14/14；Next build 0；`POST /api/vulnhub/test` 200（当前授权项目 `PJ-000022`）；205 部署 v13 后同样验证。

### 峰巢解除密钥授权：软连接保留、暂停推送 + 适配仅提交密钥（v0.3.43-vulnhub.12，2026-12-24）

- **授权解除 → 暂停推送，软连接不删**：峰巢 `/projects` 返回密钥当前实际授权项目（当前 4 个），本地保存的 `vulnhub.projectIds`（18 个，含已解除的「已保存」项）与任务↔项目绑定（`settings.vulnhub_task_projects`）全部保留，不清理、不重置。真实提交前查询平台当前授权：
  - 单条提交 / bulk-async：任务绑定项目不在当前授权列表 → `409 PROJECT_AUTHORIZATION_REVOKED`；查询授权状态失败 → `502 PROJECT_AUTH_CHECK_FAILED`（fail-closed，不推送）；不删除任务绑定/保存项目。
  - autoSubmit：任务绑定项目被解除授权时跳过并记日志（保留绑定；恢复授权后自动恢复提交）。
  - `/api/vulnhub/test`：未指定项目时使用平台当前授权的第一个项目（不再用已解除授权的首个保存项目）。
  - 授权恢复后无需重新绑定，下一次提交/自动提交自动恢复。
- **UI 标识**：Findings 页对「已绑定但授权已解除」的 finding 显示 `峰巢项目：<id>（授权已解除，暂停推送）`，行内显示 **「授权已解除」**（→ `/function/vulnhub#projects`），不触发推送；批量直传时这些 finding 记为失败并提示暂停推送、绑定保留；提交 Dialog 也检测当前授权并禁用提交（提示「已解除授权，暂停推送」+ 查看项目授权链接）。任务同步项目下拉/行内标注 `（授权已解除，暂停推送）` 与说明；不会把已解除绑定的任务当成未绑定任务。项目授权列表继续保留「以下已保存的项目 ID 不在当前授权列表中，保留以避免丢失配置」行（已保存，不删除）。
- **适配峰巢仅提交密钥（scope 查询 403）**：平台密钥已限制为仅可提交发现漏洞，`/projects/{id}/targets|assets` 返回 403「仅可用于提交发现漏洞」，导致原远程项目范围守卫 fail-closed（allowed=0，阻止发现）。现在 scope 刷新遇 403 会清除目标策略并停止重试，提示「scope API forbidden…discovery continues without remote scope」；host config `vulnhub.scopeGuard=false`，峰巢同步「提交行为」移除范围守卫开关并固定保存 `scope_guard:false`。本地任务范围/agent 约束不受影响。
- 新增 `server/vulnhub_project_auth.go`（`vulnhubAuthorizedProjects` / `vulnhubProjectPushAuthorization` / `vulnhubProjectAuthFailureBody`）；`server/vulnhub_scope_test.go` 新增 `TestVulnhubScopeForbiddenDisablesRemoteGuard`；`vulnhub-projects-messages` 新增 `tasks.revokedSuffix/revokedHint`；`vulnhub-action-messages` 新增 `row.revoked* / projectRevokedLine / direct.revokedMessage / submit.taskProjectRevoked/ReviewAction`。
- 验证：`go build ./...`；`go test ./server -run 'VulnhubScope|Vulnhub' -count=1` PASS；`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS。

### Findings 页漏洞可直接传给任务绑定的项目（v0.3.43-vulnhub.11，2026-12-24）

- **发现页行内直传**：未提交且任务已绑定项目的 finding，操作列直接显示 **「传给项目」**（`SendIcon`，带 `传给项目：<项目名 · 编号>` tooltip）；点击即调用单条提交 API（不带 projectId，后端按任务绑定路由），成功 toast 显示平台编号并刷新提交状态/徽标；失败弹出结果 Dialog 展示错误码、message 与 `missing[]`。
- **发现页项目显示**：已绑定项目的 finding 名称下方显示 `峰巢项目：<项目名 · PJ-编号>`；未绑定任务显示 **「去绑定项目」** 链接（→ `/function/vulnhub#projects`），不误触发提交。
- **勾选批量直传**：所选工具栏新增 **「传给项目」**（现有「提交峰巢」Dialog 保留用于逐条/bulk-async 高级模式）；批量直传逐个调用单条提交，因此**不同任务可各自落到自己的绑定项目**；已提交的 finding 自动跳过（全已提交时提示无需重复）；结束后弹出「传给项目结果」Dialog（成功/失败、项目、平台编号、错误、缺失要素），并 toast 汇总。
- **新增** `VulnhubDirectResultDialog`（`web/src/components/vulnhub-direct-result-dialog.tsx`）；`FindingsTable` 新增 `onVulnhubDirect / vulnhubDirectBusy / vulnhubProjectLabelFor` 可选 props；`vulnhub-action-messages.ts` 新增 22 条 zh/en keys。
- **保留**：任务绑定强约束（v10；未绑定/跨项目 Dialog 阻断、后端 409）；提交 Dialog 仍可由工具栏「提交峰巢」使用。
- 验证：`npx tsc --noEmit` 0；`i18n.test.cjs` 14/14；`NEXT_EXPORT=1 npx next build` 0；`screen-pages` PASS；Go 无改动。

### 删除默认项目：改为任务 ↔ 项目绑定（v0.3.43-vulnhub.10，2026-12-24）

- **删除默认项目**：峰巢同步「项目与任务 → 提交行为」不再有「默认项目」；提交行为只保留自动提交初测、复测期阻断、bulk-async、范围守卫、超时。策略保存显式发送 `default_project_id: ""` 清除历史默认值；205 config 同步清零 `vulnhub.defaultProjectId`。**没有默认项目回退**。
- **每个任务绑定一个项目，多个任务可绑定同一个项目**：
  - 任务列表不再有「使用默认项目」选项；未绑定显示「未绑定项目」占位与引导；已绑定任务可改绑其他授权项目；同一项目可被任意多个任务选择。
  - 未绑定任务数量提醒；说明：`每个任务绑定一个项目；多个任务可以绑定同一个项目；未绑定项目的任务无法提交到峰巢。`
  - 无「清空绑定」入口（要求每个任务绑定一个项目；后端 `PUT projectId=""` 仍可清除）。
- **提交链路按任务绑定强制路由**：
  - 单条提交（真实服务）：以 finding 所属任务的绑定项目为准，忽略请求中的其他项目；任务未绑定返回 `409 TASK_PROJECT_NOT_SET`。
  - bulk-async（真实服务）：所有所选 finding 必须属于已绑定任务且绑定同一项目；未绑定 `409 TASK_PROJECT_NOT_SET`，跨项目 `409 TASK_PROJECT_MISMATCH`；无 finding 的显式漏洞提交必须带 `projectId`。
  - autoSubmit：仅当任务有绑定项目时提交；未绑定则跳过并记录日志（不再用 default/单一项目回退）。
  - `vulnhubTest` 未指定项目时改用第一个授权项目（不再用默认项目）。
  - Findings 页提交 Dialog 新增任务绑定模式：项目由任务绑定派生且锁定选择；未绑定/多任务绑定不一致时禁止提交，展示原因 + 「去绑定任务项目」链接（`/function/vulnhub#projects`）。
- 文档 §15.10；i18n：`vulnhub-projects-messages` 111 keys；`vulnhub-action` 新增 5 条任务绑定提示；settings 迁移提示更新（不再提默认项目）。
- 验证：`go build ./...`；`go test ./server -run 'Vulnhub' -count=1` PASS；`npx tsc --noEmit` 0；`i18n.test.cjs` 14/14；`NEXT_EXPORT=1 npx next build` 0；`screen-pages` PASS。

### 项目授权/默认提交迁入峰巢同步 + 任务级同步项目（v0.3.43-vulnhub.9，2026-12-24；默认项目部分已被 v10 删除）

- **设置页精简**：`系统设置 → 峰巢对接` 移除「项目授权」「默认项目与提交行为」两块，仅保留连接/密钥/实例与状态、测试、熔断恢复；保存只发送 `base_url / api_key / instance_id / restart`，不再回写项目授权/默认提交/开关（避免旧设置页覆盖同步页最新配置）；页面给出「前往峰巢同步」链接（`/function/vulnhub#projects`）。
- **峰巢同步新增「项目与任务」Tab**：`/function/vulnhub` 第三 Tab（`#projects` 锚点直达）：
  - **项目授权**：勾选授权项目（含已保存但密钥已撤销的 fallback 项）、全选/清空、数量；默认项目必须在授权集合内。
  - **默认提交行为**：默认项目、自动提交初测、复测期阻断新漏洞、bulk-async、范围守卫、超时（1–300s）；保存走 `PUT /api/vulnhub/settings` 仅发送策略字段；需要重启时提示并可「保存并重启」（轮询 health + settings，≤60s）。
  - **任务同步项目**：列出任务，为每个任务选择「使用默认项目」或某个已保存的授权项目；**多个任务可同时指定同一个项目**；逐任务即时保存（`PUT /api/vulnhub/task-projects/{taskId}`），失败回滚；未指定任务用默认项目；任务项目优先于默认项目。
- **任务级同步项目落库与生效**（无需 schema 迁移）：本地 `settings.vulnhub_task_projects` 存 `{taskID: projectID}`；新增 `GET /api/vulnhub/task-projects` / `PUT /api/vulnhub/task-projects/{taskId}`（校验 task 存在、项目属于已授权 `project_ids`；未授权映射自动过滤）。
  - `POST /api/exploration/findings/{id}/vulnhub/submit` 未显式 `projectId` 时使用 finding 所属任务的项目；`autoSubmit` 亦优先任务项目；bulk-async 未显式 `projectId` 且全部所选 finding 属于同一任务项目时使用该任务项目，否则用默认项目。
  - Findings 页单条提交/批量提交预选：任务项目优先（多选需全部同一任务项目），否则默认项目；`VulnhubSubmitDialog` 既有 `initialProjectId` 生效。
  - Go 新增 `server/vulnhub_task_projects.go` + `vulnhub_task_projects_test.go`（验证多任务共享同一项目、未授权过滤）；任务必须已存在（`TASK_NOT_FOUND` 404），未授权项目 `PROJECT_NOT_AUTHORIZED` 400。
- 文档：`docs/VULNHUB-CLIENT.md §15.9`；设置 i18n 增加迁移提示；同步页 i18n 新增 `vulnhubProjectsPanel.*`（117 zh/en keys）。
- 验证：`go build ./...`、`go test ./server -run 'VulnhubTaskProjects|Vulnhub'` PASS；`npx tsc --noEmit` 0；`i18n.test.cjs` 14/14；`NEXT_EXPORT=1 npx next build` 0；`screen-pages` all-main-pages PASS。

### 仅保留「发现漏洞 → 提交漏洞」：移除峰巢拉取，新增峰巢同步页（v0.3.43-vulnhub.8，2026-12-24）

- **用户最终口径**：ARTEX 与峰巢的交互**仅包含发现漏洞、提交漏洞**；**不提供从峰巢获取漏洞的功能，不提供获取攻击链路的功能**；「峰巢同步」页只展示提交到峰巢的漏洞与提交记录。
- **移除** v7 的「峰巢漏洞」页面与侧栏入口（`/function/vulnhub` v7 远端列表/详情/证据 + 提交记录页）、`vulnhub-page-messages.ts`；移除前端 `vulnhubVulns / vulnhubVuln / vulnhubVulnEvidences` 方法及 `VulnhubVuln*` 类型；不再新增攻击链路/复测/双向拉取页面（v8 中途的链条/复测/同步拉取 UI 尝试未写入仓库、未合并）。
- **新增「峰巢同步」页**（仍为 `/function/vulnhub`，侧栏「功能 → 峰巢同步」）：**只读本地数据**，不调用任何峰巢漏洞/链路/复测拉取接口：
  - 数据源：`GET /api/vulnhub/submissions`（本地提交映射/记录，含 finding 名称/严重性/平台编号/verification/attempts/error）、`GET /api/vulnhub/status`（配置/自动提交状态/计数）、`api.findingStats()`（本地发现数）、`GET /api/exploration/findings/{id}/vulnhub`（详情 Dialog 的 submission + events）。
  - Tab **已提交漏洞**：只列 `platform_vuln_id` 非空的提交映射（成功提交到峰巢的漏洞），含 finding 链接、严重性、平台编号、平台漏洞 ID、验证级别、提交时间、查看状态。
  - Tab **提交记录**：列全部本地提交尝试（成功/失败/门禁拦截/冲突/熔断等），含状态徽标、平台编号、尝试次数、最近错误、更新时间、查看状态。
  - 空态引导去「发现」页提交；顶部说明「同步方向：ARTEX 发现 → 峰巢」+「本页只读本地，不调用峰巢拉取接口」；未配置提示 + 设置链接；配置/自动提交状态卡。
  - 保留 Findings 页 v7 的提交能力：行内峰巢按钮（提交/查看状态）、状态徽标、勾选「提交峰巢」（逐条/批量异步、缺失要素显示）两个 Dialog 全部保留；仅提交相关 API 保留（`vulnhubSubmissions / vulnhubFindingState / submitFindingToVulnhub / bulkVulnhubSubmit / vulnhubJob` 等）。
- **边界**：后端历史上已存在的峰巢只读路由（vulns/chains/retest/tickets/evidences 等 SDK/HTTP）未在本轮删除，但前端已无页面、无 nav、无方法调用；如要求服务端也下线需另行处理（会影响既有 parity 测试/文档）。
- 验证：`npx tsc --noEmit` 0；`i18n.test.cjs` 14/14（新 Sync 页纳入 migrated list，移除已删页面条目）；`NEXT_EXPORT=1 npx next build` 0（`/function/vulnhub` 重新生成）；Go 无变更。

### 峰巢漏洞获取/提交功能落地（已由 v0.3.43-vulnhub.8 移除拉取部分，历史记录；v0.3.43-vulnhub.7，2026-12-24）

- **新增「峰巢漏洞」控制台页面** `/function/vulnhub`（侧栏「功能 → 峰巢漏洞」，`Send` 图标）。顶部连接状态/配置提示；两个 Tab：
  - **峰巢漏洞**：`GET /api/vulnhub/vulns` 只读拉取峰巢漏洞列表，支持项目/搜索/严重性/状态/flowState 筛选、分页（10/20/50）、刷新、空/错误态；点击行/查看打开详情 Dialog，`GET /api/vulnhub/vulns/{id}` + `GET /api/vulnhub/vulns/{id}/evidences` 展示编号/标题/严重性/流程/位置/外部 ID/项目归属/证据（文件名/类型/大小/说明）；明确标注「只读获取，不写入 ARTEX 本地发现」。
  - **提交记录**：新增 `GET /api/vulnhub/submissions`（新后端只读接口，limit≤500，可选 projectId/findingId；轻量 DTO 不返回 gate/payload/receipt；best-effort 补 finding_name/severity/task_id）→ 列出本地提交映射（finding 链接、state 徽标、平台编号/vulnId、verification、attempts、last_error、更新时间），空态引导去发现页。
- **Findings 页接入峰巢提交/状态**：
  - 行内操作列新增峰巢图标按钮：无提交记录时打开提交 Dialog，已有记录时打开提交状态 Dialog；名称列显示提交 state/code 徽标（刷新后仍可见，来自提交映射列表）。任务视图/旧调用方不传新 props 时 DOM 不变；操作列从 48→60（`min-w` 60→64rem）避免按钮拥挤。
  - 工具栏勾选后发现「提交峰巢」按钮：支持**逐条提交**（实时进度、逐条结果、缺失要素）与**批量异步提交**（`bulk-async` job/items），默认模式读取 `vulnhub.bulk_async` 开关（真正让设置项生效）。批量异步提示「结果不写入本地提交记录」；单条/逐条成功会写入 `vulnhub_submissions` 并刷新徽标。
  - 提交 Dialog：项目选择（授权项目）、单条/多条、错误码/message、`missing[]`/`warnings[]`、`halted` 提示与设置链接；`ApiError.data` 新增完整错误 JSON 供缺失要素展示。状态 Dialog：读取 `GET /api/exploration/findings/{id}/vulnhub`，展示 submission 摘要与 events，无记录时可一键打开提交 Dialog。
  - 新增 API client/types：`vulnhubVulns / vulnhubVuln / vulnhubVulnEvidences / vulnhubSubmissions / vulnhubFindingState / submitFindingToVulnhub / bulkVulnhubSubmit / vulnhubJob` 及 17 个新 TS 类型；i18n 新增 `vulnhubPage.*` 132 keys、`vulnhubAction.*` 129 keys；侧栏 `nav.vulnhub`。
  - 仍未做（审计剩余项）：复测/工单/链路/证据的专门控制台入口（后端 API 已有）；Agent 专用工具；峰巢→本地 import/sync（页面明确只读）。
- 验证：Go build/test（client 98 + server VulnHub 相关，含新 `VulnhubSubmissions` 测试，全部 PASS）；`npx tsc --noEmit` 0；`i18n.test.cjs` 14/14（新增 5 个 TSX 文件纳入 migrated list）；`NEXT_EXPORT=1 npx next build` 0；新页面 `/function/vulnhub` 已生成。

### 峰巢对接：去除出口 IP + 范围加载限速，避免 WAF 468（v0.3.43-vulnhub.6，2026-12-24）

- **设置页删除「出口 IP」**：连接状态卡不再展示 `heartbeat.egress_ip`（同步移除 `settings.vulnhub.status.egressIp` 中英文 key；状态接口字段保留，仅隐藏展示）。
- **WAF 468 根因**：`LoadProjectScope` 按项目顺序、无间隔地拉取 18 个项目的 targets/assets（实测 48–49 个请求/1–2 秒、每分钟约 48 次），在 10:10/10:15/10:16/10:21 连续突发后，SafeLine（10.0.1.120，`SafeLine-CE/v9-4-3`）于 10:26 对共享出口 `112.64.64.2` 触发「访问过快」人机验证（468；10.14.0.200 同样受影响）；与 API Key/业务错误无关。
- **客户端限速（P0）**：`vulnhub.Options` 新增 `ScopeRequestInterval`；`LoadProjectScope` 每页请求前 `sleep(interval)`；`server.newVulnhubScopeClient` 默认 **250ms**（约 4 req/s），可由 `ARTEX_VULNHUB_SCOPE_REQUEST_INTERVAL_MS` 覆盖（0 关闭）。18 项目全量首次加载由 ~2 秒变为 ~15 秒（fail-closed 至加载完成），之后按 `ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS` 刷新（205 已设 3600s、心跳 120s）。
- 新增测试：`client/vulnhub/scope_pacing_test.go`（每页 sleep 250ms、context 取消中断）、`server/vulnhub_scope_pacing_test.go`（默认/覆盖/0/非法）。
- 205：WAF 468 已于 11:31 前自动解除；`.6` 部署后移除 `HTTPS_PROXY/HTTP_PROXY` 代理 env，切回直连域名，并以限速后的 scope 加载验证不再触发 468。

### 峰巢对接：使用域名地址（v0.3.43-vulnhub.5，2026-12-24）

- 用户口径：**峰巢使用域名对接 `https://vuln.sunglowsec.com/`**。
- 控制台「系统设置 → 峰巢对接」的峰巢地址字段改为显示**域名级地址**：`baseUrlForDisplay` 将设置 API 返回的 effective `.../api/v1` 末尾路径剥离（保留末尾 `/`），例如显示 `https://vuln.sunglowsec.com/`；保存时提交域名地址，连接层仍自动补 `/api/v1`（后端 `restart_required` 已按归一化 URL 比较）。
- 更新中文/英文 baseUrl 帮助文案为「峰巢域名地址，例如 https://vuln.sunglowsec.com/；末尾 /api/v1 无需填写，连接层自动补全」。
- **实例标签**：按用户口径「由中台生成，和中台保持一致」——「实例标签（中台 clientKey）」字段改为**只读**，值取峰巢中台生成的 clientKey（当前 `10.14.0.205` = `artex-85972e38`，即中台 ARTEX 实例列表的 clientKey，并用于 externalId 的实例段）；不再允许在设置页手工改名；帮助文案更新为「由峰巢中台生成并用于区分 ARTEX 实例的 clientKey…只读，请与中台保持一致」。
- 部署：10.14.0.205 配置 `vulnhub.baseUrl` 由 `https://vuln.sunglowsec.com/api/v1` 改为 `https://vuln.sunglowsec.com/`，保存并重启；心跳/范围/连接测试继续正常，设置页显示域名。
- 验证：`i18n.test.cjs` 14/14；`npx tsc --noEmit` 0；`NEXT_EXPORT=1 npx next build` 0；Go 侧无接口变更（复用 .4 的 settings API）。

## [0.3.43] - 2026-12-23

### 安全合规

- **全局硬注入禁止敏感目标红线提示词**：在 `agent/prompt.go` 的统一系统提示词渲染入口中无条件追加不可编辑的合规红线，覆盖 `planner`、`worker`、`mainagent`、`goals` 及全部对话/自定义 Agent，严禁对政府（`*.gov`、`*.gov.*`、`*.gob.*`、`*.gouv.*`、`*.go.*`）、军警国防（`*.mil`、`*.mil.*`、`*.police.*`）、教育科研（`*.edu`、`*.edu.*`、`*.ac.*`、`*.sch.*`）、国际组织（`*.int`）、医疗应急及关键信息基础设施等敏感目标发起渗透测试、主动探测、扫描、利用或意图派发；存量数据库与 UI 自定义提示词不会覆盖该约束。

### 构建与发布

- **按变更复用网关与沙箱镜像**：`release.yml` 在发布新版本时自动检测 `artex-gateway` 与 `artex-sandbox` 构建输入相对上一正式版是否有变更；未变更时跳过重复构建，直接复用上一版本的多架构镜像清单重打标签。

### 升级说明

- 本次仅修改 `artex` 主程序本身，`artex-gateway` 与 `artex-sandbox` 镜像无变更（复用 `v0.3.42` 镜像清单）。
- 从 `v0.3.42` 升级：Docker 部署可直接执行 `./update.sh --upgrade --tag v0.3.43`（未变镜像将按摘要自动跳过拉取），也可直接在控制台「版本与更新」页面一键更新主程序。

## [0.3.42] - 2026-12-20

### 问题修复

- **全局代理异常误暂停任务与中断工具提示不准**：移除工具输出关键词触发，改为结构化传输层错误判定；增加探测合并（singleflight + 冷却时间），按任务代理路由隔离并不中断主对话，准确展示中断工具状态。
- **`artex-perms` 初始化容器权限不足导致启动失败（#291）**：为 `artex-perms` 补充 `DAC_OVERRIDE` 能力，修复新装或从 v0.3.41 升级时无法读写 `0700` 数据目录 `.artex-owner` 标记的问题。
- **空闲或查看历史任务时后台循环空转与高频查库（#290）**：任务进入终态后停止 planner/worker 循环，启动恢复与切换查看已暂停/终态任务时不再拉起循环，并在循环解析 LLM 前先判断任务状态，同时为 agent 与代理池配置查询增加缓存。
- **透明代理网关 MITM 转发丢失原始目标地址与端口（#288）**：保留原始传输目标 `origIP:dstPort`，转发 HTTP/HTTPS 流量时不再按 `Host` / SNI 重新解析 DNS 或丢失非标准端口。
- **沙箱模式下脚本审查无法读取 `/workspace` 路径（#294）**：通过受限宿主机根目录（`os.Root`）将容器 `/workspace` 脚本路径安全映射回宿主机工作区，避免频繁转人工审批并保持防符号链接/路径穿越隔离。

### 功能变更

- **移除 2026 年度总结报告**：清理 2026 年度总结报告相关的后端聚合逻辑、HTTP 接口、前端弹窗导出及国际化文案。

### 升级说明

- Docker 部署请在宿主机部署目录执行：`./update.sh --upgrade --tag v0.3.42`。
- **非 git 部署**须先用 v0.3.42 的 `docker-compose.yml` 覆盖本地文件（包含 `artex-perms` 的 `DAC_OVERRIDE` 修复），再执行上面的升级命令。

## [0.3.41] - 2026-12-16

### 安全修复（沙箱逃逸，强烈建议升级）

修复一条可从任务沙箱逃逸到宿主机 root 的完整利用链：agent 经控制面进程内的交互 shell 拿到控制面容器 root，再利用 docker-socket-proxy 的符号链接挂载绕过与任意 GID exec，最终创建特权容器控制宿主机。

- **控制面不再给 agent 本地 shell**：Docker 沙箱模式下不再注入在控制面进程内执行的 `shell_open` / `shell_send` 等交互 shell 工具，并通过会话级 `DisallowedTools` 禁用 SDK 自动注入的 `Monitor`（该策略在 bypass 模式之前生效）。
- **docker-socket-proxy 挂载校验解析符号链接**：bind 源在 `ARTEX_HOST_DATA_DIR` 下逐级 `Lstat`，拒绝符号链接、不存在的路径与类型不符的文件；`docker-socket-proxy` 需只读挂载数据目录（compose 已配置，并授予只读遍历能力 `DAC_READ_SEARCH`）。
- **docker-socket-proxy 只放行固定沙箱用户**：容器创建与 exec 仅允许 `ARTEX_SANDBOX_USER`（默认 `1000:1000`），不再接受任意非零 uid/gid（例如借用宿主机 docker 组 GID）。
- **文件工具改为内核级目录约束**：沙箱 / 任务工作区的 Read、Write、Edit、MultiEdit、LS、Glob、Grep 全部经 `os.Root` 执行，沙箱预置或竞态替换的符号链接无法让控制面读写工作区之外的文件（此前 `Grep` 可经符号链接读出 `jwt.key`）。附件复制与附件读取同样改为 `os.Root`。
- **控制面直连出站执行 SSRF 策略**：WebFetch（无代理或代理失败后的直连回退）与未配置代理的自定义 HTTP 工具，逐连接按录制代理的 SSRF 规则校验解析后的 IP，覆盖重定向与 DNS rebinding。
- **子进程不再继承基础设施凭据**：本地 Bash、本地 MCP stdio、自定义命令工具的子进程环境中移除 `ARTEX_PG_DSN`、`ARTEX_DOCKER_PROXY_TOKEN`、`ARTEX_GATEWAY_TOKEN`、`POSTGRES_PASSWORD`、`ARTEX_PG_APP_PASSWORD`。

### 纵深防御（部署变更）

- **控制面容器以非 root 运行**：`artex` 服务以 `ARTEX_RUN_AS`（默认 `1000:1000`，须与 `ARTEX_SANDBOX_USER` 一致）运行，并启用 `cap_drop: ALL` 与 `no-new-privileges`；新增一次性服务 `artex-perms` 在启动前把 `./data` 与 `./skills` 的属主迁移到该用户（数据目录仅在属主变化时整体迁移一次）。镜像内 `/app` 归 `1000:1000`，页面「一键更新」仍可使用。
- **Postgres 应用账号改为非超级用户**：新增一次性服务 `postgres-roles` 创建非超级用户 `ARTEX_PG_APP_USER`（默认 `artex_app`），并把 public 下的表、序列、视图、函数与类型属主转给它；控制面只拿该账号的 DSN，超级用户口令不再进入控制面容器。快照备份的 `pg_dump` 改为 `--no-owner --no-privileges`。

### 升级说明

- Docker 部署请在宿主机部署目录执行：`./update.sh --upgrade --tag v0.3.41`。`update.sh` 会自动在 `.env` 中生成 `ARTEX_PG_APP_PASSWORD`。
- **非 git 部署**须先用 v0.3.41 的 `docker-compose.yml`、`update.sh`、`scripts/deploy-lib.sh` 覆盖本地文件，再执行上面的升级命令；只更新镜像而沿用旧 compose 时上述部署层防护不会生效。
- 首次启动会把 `./data` 的属主改为 `ARTEX_RUN_AS`（宿主机上通常对应 uid 1000 的用户）。
- 曾运行过不受信任任务的部署，升级后建议轮换 `.env` 中的 `POSTGRES_PASSWORD`、`ARTEX_DOCKER_PROXY_TOKEN`、`ARTEX_GATEWAY_TOKEN`，并删除 `data/jwt.key` 让其重新生成（所有登录会话会失效）。

## [0.3.40] - 2026-12-15

### 问题修复

- **导出证据 ZIP 缺少任务截图（#279，PR #280）**：导出器解析报告中的 `findings/screenshots/...` 时，除会话目录外也在 `data/tasks/*/` 下查找，任务产生的截图不再从 ZIP 中丢失。
- **Markdown ZIP 中文文件名乱码（#234、#226，PR #211）**：漏洞报告文件名按 UTF-8 字符边界截断，不再切断多字节字符导致 zip 丢失 UTF-8 标志、解压后整串乱码。
- **源码安装 `cp: server/webui/dist: No such file or directory`（#142、#117，PR #219）**：`install.sh` 复制前端产物前先创建目录。
- **Docker 25+ 上沙箱无法启动（#283，PR #267）**：内置 Docker 客户端默认使用 Engine API 1.44（Docker 25 起拒绝 1.43），并可通过 `ARTEX_DOCKER_API_VERSION` 覆盖。
- **任务 / agent 行为修复**：worker 系统提示告知本轮墙钟预算（PR #268）；目标拆解的质量规则改为代码内置、不随提示词编辑丢失（PR #266）；记录意图耗尽的原因（步数 / 墙钟 / 收尾打断）并展示给规划者（PR #261）；拒绝把总目标或任务描述原样作为子目标（PR #259）；`set_goals` 不再重复写入同一目标（PR #249）；种子意图改为描述第一步侦察而非整个目标（PR #258）；写报告时兼容传入漏洞行 ID 并在都不匹配时报错（PR #256）；本地模式下 `wget` 信任抓包代理 CA（PR #255）。
- **工具进程清理（PR #248）**：取消 / 超时时一并清理调用 `setsid` 脱离进程组的子孙进程。

### 功能优化

- **仪表盘与工具历史查询降载（PR #265）**：工具历史先分页取 ID 再关联结果，计数与资产类型统计做 5 秒合并缓存，列表页在后台标签页暂停轮询；新增 `activity` 表两个部分索引。
- **任务详情展示触发式 agent 会话（PR #254）**：supervisor / verifier / reporter 等触发式会话记录所属任务，并在任务详情的会话标签页中列出。
- **前端构建可复现（PR #123）**：固定 `BUILD_ID`（默认取当前提交短哈希，可用 `ARTEX_BUILD_ID` 覆盖；无 `.git` 时回退 `artex`；覆盖值仅限字母、数字、点、下划线和连字符），同一提交重复构建的前端产物逐字节一致，便于与源码对账。

### 升级说明

- Docker 部署请在宿主机部署目录（含 `update.sh` 与 `docker-compose.yml`）执行：
  - `./update.sh --upgrade --tag v0.3.40`（若需代理可按页面生成命令在前面加上代理环境变量）
- 首次启动会在 `activity` 表上创建两个索引，历史数据量大时启动会多花一些时间。
- 宿主机 Docker 早于 25（Engine API 低于 1.44）时，请在 `.env` 设置 `ARTEX_DOCKER_API_VERSION=1.43`。

## [0.3.39] - 2026-12-09

### 功能优化

- **「版本与更新」宿主机升级命令显式带上最新正式版 `--tag`**：Docker 部署下生成的宿主机升级命令不再在 `ARTEX_TAG` 为空或 `latest` 时省略目标版本，而是统一使用程序已从 GitHub 查询到的最新正式版（规范化为 `v` 前缀，不复用 `.env` 中的旧标签、不写死版本号），生成 `./update.sh --upgrade --tag vX.Y.Z`（配置更新代理时自动拼入 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` 环境变量并支持一键复制）。尚未查到最新正式版本号时不编造版本号、暂不显示可复制升级命令，待查询完成后显示；继续保持只生成固定升级命令、不开放网页执行宿主机任意命令的安全边界，并补充对应前端单元测试。

### 升级说明

- Docker 部署请在宿主机部署目录（含 `update.sh` 与 `docker-compose.yml`）执行：
  - `./update.sh --upgrade --tag v0.3.39`（若需代理可按页面生成命令在前面加上代理环境变量）

## [0.3.38] - 2026-12-08

### 功能优化

- **Docker 升级按远端清单摘要跳过未变更镜像拉取**：`scripts/deploy-lib.sh` 在执行 `./update.sh --upgrade` 时先比对每个部署镜像（`artex`、`artex-gateway`、`postgres` 与 `ARTEX_SANDBOX_IMAGE` 沙箱镜像）的远端清单摘要与本机镜像摘要；摘要一致时跳过该镜像拉取，仅在摘要变化、本机缺失或无法查验时执行 `docker pull`。仅改动 `docker-compose.yml`、`update.sh`、`scripts/deploy-lib.sh`、防火墙脚本或 `.env` 模板时不再重复下载未变镜像，同时仍按新配置重建需要更新的容器；保留 `--skip-pull` 参数并补齐 `scripts/deploy_test.sh` 回归测试。
- **「版本与更新」页面 Docker 宿主机升级引导与代理集成**：Docker 部署下将「宿主机部署目录执行完整升级命令」提升为主操作（明确提示在宿主机部署目录执行、勿进入运行中容器内执行），按 `.env` 传入的 `ARTEX_TAG` 自动生成 `./update.sh --upgrade` 或带 `--tag` 的升级命令（对写死版本号给出停滞提醒）；同区域直接沿用并可编辑更新代理，实时生成带代理环境变量且支持一键复制的固定升级命令（不开放任意宿主机 Shell 执行通道）；原仅替换主程序的按钮保留并降为次要操作，继续保留其不更新代理、网关和沙箱镜像的说明。

### 升级说明

- 本版本起，Docker 部署请在宿主机部署目录（含 `update.sh` 与 `docker-compose.yml`）执行完整升级：
  - `.env` 中 `ARTEX_TAG` 为 `latest` 或留空时：`./update.sh --upgrade`
  - `.env` 中 `ARTEX_TAG` 写死具体版本号时：`./update.sh --upgrade --tag v0.3.38`

## [0.3.37] - 2026-12-08

### 问题修复

- **HTTP Basic Auth 与网关策略同步 / 升级健康检查兼容（#244）**：将已具备独立令牌认证的 `/api/internal/*` 内部接口从外层 HTTP Basic Auth 门禁中放行（先做路径清洗以防穿越绕过），同时保持全站其余路由的 Basic Auth 门禁不变，修复开启 Basic Auth 后 `artex-gateway` 策略同步持续 401 的问题；`scripts/deploy-lib.sh` 的 `wait_for_health` 将 `/api/health` 返回 HTTP 401 识别为服务已就绪（继续拒绝 403/5xx/超时），避免开启 Basic Auth 后执行 `update.sh` 触发 60 秒误回滚。
- **升级后 `docker-socket-proxy` DNS 解析与内部网络自愈（#242）**：在 `docker-compose.yml` 中为 `docker-socket-proxy` 显式声明 `artex-internal` 别名与带令牌校验的 `/_ping` 健康检查，并让 `artex` 在 `docker-socket-proxy` 就绪后再启动（保持现有认证与沙箱限制不放宽）；`scripts/deploy-lib.sh` 自动检测旧版固定标签与 `artex-internal` / 代理容器网络漂移，升级后从 `artex` 容器内实测 `docker-socket-proxy:2375/_ping` 连通性，异常时自动重建修复并清理遗留孤儿网络；主服务启动时增加沙箱对账短暂重试。
- **任务级临时目录与本地运行现场隔离（#239）**：为每个任务/对话创建独立私有 `.tmp` 目录，向 Bash、后台命令、自定义脚本工具及 stdio MCP 传递去重后的 `TMPDIR` / `TEMP` / `TMP` / `ARTEX_TMPDIR`；本地模式下内置文件工具（Read/Write/Edit/MultiEdit/LS/Glob/Grep）严格限制在任务/会话根目录内并拦截符号链接逃逸；Docker 沙箱容器显式设置 `TMPDIR` / `TEMP` / `TMP=/tmp`，确保任务 A 无法读到任务 B 的临时文件。
- **任务列表及全表列表接口服务端分页（#237）**：`GET /api/tasks` 支持服务端搜索、状态/分类筛选、排序与分页（按页作用域聚合指标，未传分页参数的旧调用默认返回首页并保持兼容结构，不会变成空列表）；同步为 `GET /api/conversations`、`GET /api/schedules` 与 `GET /api/companies`（保留旧调用裸数组兼容）补齐服务端分页，并在任务、仪表盘、定时任务、对话、企业资产与漏洞对话前端接入分页拉取。

### 升级说明

- 涉及 `docker-compose.yml` 与 `scripts/deploy-lib.sh` 变更的 Docker 沙箱部署，建议在宿主机部署目录执行：
  - **git clone 部署**：`git pull --ff-only && ./update.sh --upgrade --tag v0.3.37 --skip-git-pull`
  - **非 git 部署**：同步 `v0.3.37` 的 `docker-compose.yml`、`update.sh`、`scripts/deploy-lib.sh`、`scripts/artex-sandbox-firewall.sh` 后执行 `./update.sh --upgrade --tag v0.3.37 --skip-git-pull`

## [0.3.36] - 2026-12-07

### 安全加固

- **Docker 代理认证与最小权限重构（#235）**：移除无认证的 `tecnativa/docker-socket-proxy`，改为复用控制面镜像内置 `artex docker-proxy` 服务（仅加入 `artex-internal` 内部网络、不向宿主机映射端口、`cap_drop: ALL`、`no-new-privileges:true`、`read_only: true`）。所有 Docker API 请求强制校验共享密钥 `X-Artex-Docker-Token`，仅放行 ARTEX 沙箱生命周期实际使用的最小接口集，对容器创建与命令执行请求体实施严格结构体验证与重序列化（强制非 root、受管命名与标签、禁止特权/宿主机命名空间/任意路径挂载），并移除未使用的镜像、重启、信息及整组 `POST`/`EXEC` 放行。
- **沙箱到内部网络纵深隔离与宿主机升级自动化**：主服务自动解析内部服务 IP 与 `artex-internal` 网段并同步至抓包代理及 `artex-gateway`（在 `ARTEX_GW_FWD` 放行规则之前显式阻断访问内部网段）；`install.sh` 与 `update.sh` 自动生成 `ARTEX_DOCKER_PROXY_TOKEN`、拦截旧版无认证代理编排、自动处理旧版内部网络迁移并在安装/升级/回滚后自动写入 `scripts/artex-sandbox-firewall.sh` 宿主机防火墙规则。
- **旧代理宿主机安全升级引导**：若老用户通过页面内「一键更新」升级主程序但尚未在宿主机切换至认证代理，控制台将自动弹出提示弹窗（并在「系统 → 沙箱容器」页常驻提示）提供 git / 非 git 两套一键复制升级命令；在宿主机执行 `./update.sh --upgrade` 完成后提示自动消失。

### 新增功能

- **2026 ARTEX 年度总结报告（#229）**：新增纯计数年度总结（`GET /api/reports/annual?year=2026`、`POST /api/reports/annual/seen`），由 PostgreSQL 服务端直接聚合 2026 全年漏洞战果、连续活跃天数、最高产月份、有效探索时长、资产覆盖、工具/Skill/LLM Token 与缓存命中率及可选流量记录总数，**不包含任何域名、IP、企业名、任务名或漏洞标题**。
- **8 屏撞色回顾与本地高清存图**：控制台新增 8 屏翻页式年度总结弹窗（支持中英文、键盘翻页与顶栏「2026 总结」常驻回看入口），末屏内置浏览器原生 Canvas 2D 分享卡工作室，支持 **撞色波普 / 暗夜玻璃 / 极客终端** 3 种皮肤 × **横版 16:9 / 竖版 9:16** 2 种比例一键保存 2x 高清 PNG 与纯计数 Markdown 摘要至本地。有 2026 数据的实例在完成升级后自动弹出一次（服务端持久化已阅状态，且自动礼让宿主机代理安全升级弹窗不叠层），空数据实例静默不打扰。

### 升级说明（Docker 沙箱部署用户必读）

- 本版本包含 `docker-socket-proxy` 认证加固与宿主机防火墙规则变更，**仅点击页面内「一键更新」无法替换代理容器或写入宿主机防火墙**。请在宿主机原部署目录执行以下命令一次完成整套升级（保留全部数据）：
  - **git clone 部署**：`git pull --ff-only && ./update.sh --upgrade --tag v0.3.36 --skip-git-pull`
  - **非 git 部署**：先同步 `v0.3.36` 的 `docker-compose.yml`、`update.sh`、`scripts/deploy-lib.sh`、`scripts/artex-sandbox-firewall.sh` 后执行 `./update.sh --upgrade --tag v0.3.36 --skip-git-pull`

## [0.3.35] - 2026-12-04

### 核心架构亮点（容器化沙箱与透明代理网关）

- **任务/对话级容器沙箱隔离（`artex-sandbox`）**：每个任务与对话在独立非 root Docker 容器中运行 Bash、脚本与 Playwright 浏览器；主控通过 `docker-socket-proxy` 最小权限管理容器，沙箱网桥禁用容器间互通（`enable_icc=false`），支持内存/CPU/PIDs/SHM 限额与闲置/完结自动停机。
- **全流量透明代理网关（`artex-gateway`）**：采用 TUN + gVisor netstack（含策略路由自愈）在宿主机网络层统一接管沙箱 TCP / DNS / UDP / ICMP 流量，硬阻断沙箱直连外网 NAT；启用代理或代理池后自动通过上游代理转发原始 TCP 与 DNS-over-TCP，并默认阻断直连 UDP/ICMP 防止泄露真实出口 IP。
- **代理池与单容器级路由控制**：支持代理池定时轮换、健康检查冷却、故障切换与全池异常自动暂停续跑，并支持按任务/对话/定时任务容器维度独立设置出口策略（继承全局代理池、绑定指定代理节点、自定义代理或直连）。

### 本版本新增与改进

- **宿主机沙箱升级命令完善与旧编排拦截**：沙箱容器页与系统设置沙箱卡片在本地模式下区分展示 **git clone 部署**（`git pull --ff-only && ./update.sh --upgrade --tag <version> --skip-git-pull`）与 **非 git 部署**（自动备份旧 `docker-compose.yml` 并同步对应版本编排与脚本）两套一键复制命令；`scripts/deploy-lib.sh` 新增 `validate_sandbox_compose` 校验，拦截缺少 `docker-socket-proxy` / `artex-gateway` / `ARTEX_SANDBOX_MODE` 的旧版 2 服务 `docker-compose.yml`，并在部署快照中同步备份与回滚 `docker-compose.yml`。
- **Shell 脚本按系统时区自动切换中英文**：`install.sh`、`update.sh`、`scripts/deploy-lib.sh`、`start.sh`、`build.sh`、`dev.sh`、`reset-password.sh` 按宿主机时区自动选择中文或英文输出（大中华区时区输出中文，其余时区输出英文，并支持 `ARTEX_LANG=zh|en` 显式覆盖）。
- **更新弹窗与发布说明优化**：系统设置「版本与更新」弹窗中的「单容器版 → 沙箱隔离版」不可回滚提示改为仅在 Docker 非沙箱模式下显示，避免已是沙箱隔离版的用户在后续常规升级时看到误导提示；GitHub Release 工作流自动提取 `CHANGELOG.md` 对应版本说明并附带 `artex` / `artex-gateway` / `artex-sandbox` 三套多架构镜像信息。
- **沙箱镜像瘦身（`artex-sandbox`）**：改为从官方 `node:22-bookworm-slim` 复制 Node.js 运行时（不再引入 NodeSource 头文件与 gnupg），以 Chromium 最小运行库 + 中文字体替代 `playwright install --with-deps` 拉入的 Xvfb / Mesa / LLVM / 多语种字体，跳过未使用的 `chromium-headless-shell`，裁剪 WidevineCdm 与非中英文语言包并清理 npm 缓存；未压缩体积约 2.38 GB → 1.29 GB（-46%），压缩体积约 614 MB → 339 MB（-45%），Playwright MCP / CLI 截图（含中文页面）验证正常。
- **修复部署目录名为 `ARTEX` 时外部无法访问、升级健康检查返回 403 并自动回滚**：主服务同时连接内部网络和沙箱网络，Docker 按网络名字母顺序选择默认网络与端口发布目标；compose 自动生成的 `artex_artex-internal` 排在 `artex-sandbox` 之后，导致 `8787/8788` 被转发到沙箱网桥——从其他机器访问超时，宿主机本机访问（`update.sh` 健康检查、`artex-gateway` 策略同步）被误判为沙箱来源而返回 403。现将内部网络固定命名为 `artex-internal`（始终排在沙箱网络之前），并在自定义 `ARTEX_SANDBOX_NETWORK` 排序靠前时给出警告；作为兜底，主服务启动时自动读取沙箱网络的全部网关地址（IPv4 / IPv6）并不再将其视为沙箱来源。无需用户修改任何配置。
- **沙箱网段冲突自动检测**：`install.sh` / `update.sh` 在创建沙箱网络前检查默认网段 `172.30.0.0/16` 是否与本机网卡、路由（含 VPN）或其他 Docker 网络重叠，冲突时自动改用空闲的备选网段（`10.230.0.0/16` 起）并写入 `.env`；已存在的沙箱网络沿用原网段，用户手动指定的网段保持不变；`artex-sandbox-firewall.sh` 未设置网段变量时直接从 Docker 读取实际网段。
- **修复从无网关旧版本升级失败后回滚报错**：快照中没有网关镜像时，回滚依次改用本机已有的目标版本、`latest` 或任意本地 `artex-gateway` 镜像，回滚启动加 `--no-build`，不再因找不到快照标签而去构建 `Dockerfile.gateway`。
- **`update.sh` 拉取新代码后自动换用新脚本**：脚本与 `scripts/deploy-lib.sh` 在 `git pull` 前已读入内存，过去拉到新版后本次升级仍按旧逻辑执行；现在若拉取后这两个文件有变化，会用新版脚本自动重新执行一次（带原参数、跳过二次拉取，不会循环）。v0.3.32 及更早版本自带的旧 `update.sh` 无法回溯修改，拉取新代码后会在 compose 校验处停下并提示「请再运行一次 `./update.sh --upgrade`」，第二次运行即使用新脚本完成升级。

## [0.3.34] - 2026-12-04

### 新增与改进

- 沙箱容器页与设置页沙箱卡片在本地模式下新增宿主机升级指引：展示 `git pull` 与 `./update.sh --upgrade --tag <version>` 一键复制命令，说明网页更新仅替换容器内主控程序，切换到 Docker 沙箱模式后自动隐藏该提示卡片。
- 仓库主页新增英文版 [README_EN.md](README_EN.md)（默认保持中文 `README.md` 并支持顶部互相切换），并在截图预览前补充链式反应「开源守护计划」说明与申请链接。

## [0.3.33] - 2026-12-04

### 新增与改进

- 容器级沙箱隔离与全流量透明代理网关（#217、#218）：Worker 与对话工具默认在独立非 root Docker 容器（`artex-sandbox`）中执行，独立透明网关（`artex-gateway`，TUN/gVisor netstack + 15 秒策略路由自愈）统一接管沙箱 TCP/DNS/UDP 流量与出口黑名单，支持任务/对话/定时任务按容器粒度路由到指定代理或代理池。
- 统一 Docker 部署为单一沙箱隔离架构：移除单容器版镜像与双版本维护分支，升级脚本（`install.sh` / `update.sh`）支持旧版工作区权限自动校准与快照自动回滚；设置页升级按钮新增 `单容器版（standalone）→ 沙箱隔离版（sandbox）` 迁移与不可回滚安全提示弹窗。
- 定时任务日历工作台与 `@schedule` / `@task` 对话引用：重构定时任务为月/周/日/年多视图交互日历（月视图泳道、周/日固定滚动时间网格、年视图弹层与服务端时钟），支持对话中直接引用任务与定时任务进行编排。
- 仪表盘与设置页模块化升级：仪表盘新增漏洞、容器环境与生命周期趋势图；设置页按分类拆分为模块化配置卡片；发现页恢复可滚动数据包查看器并优化工具栏折行。

### 修复

- 修复沙箱命令输出截断、扫描拨号槽位泄漏、TCP/53 误报、对话沙箱状态展示错位与 `spawn_task` 轮询问题，并新增异常流量存储开关。

## [0.3.32] - 2026-11-27

### 新增与改进

- 漏洞合并改为由 AI 自动判断并直接完成（#189）：取消人工勾选与待确认建议步骤，停用 `suggest_finding_merge` 工具并移除「疑似重复分组 · 待确认」人工确认卡片；Reporter 依据根因证据直接归并或保持独立，`complete_finding_case_review` 验收结论收敛为 `merged` / `independent`。发现页与任务详情「发现」页签提供一键「AI 自动合并」入口，`POST /api/exploration/finding-case-review` 支持无需手工传入 `finding_ids` 按筛选/任务自动分批排队整理。
- 默认开启截图与证据相关设置并修复容器内 Playwright MCP 截图失效（#188）：未显式保存时默认启用浏览器截图、截图时间标记、Agent 自动绑定流量和任务情报自动记录（保留用户手动关闭值）；自动补齐 `--browser chromium`、对齐 Dockerfile 浏览器安装版本、优先直调本地 `playwright-mcp`，并将 stdio MCP 工作目录对齐到当前会话/任务目录。
- 新增漏洞手动备注与编辑功能（#198）：扩展 `PATCH /api/exploration/findings/{id}` 支持修改标题、分类、严重度、状态、摘要、证据、报告及备注；漏洞详情页新增备注卡片与编辑弹窗，发现列表与任务发现页签展示备注预览，备注同步纳入全文检索、任务归档及 Markdown/CSV/JSON 导出。
- 支持原地恢复并继续引导已关闭或暂停的任务（#196）：新增 `resume_task`、`set_task_goals`、`add_task_intent` 编排工具及 `POST /api/tasks/{id}/resume`（含 MCP `resume_task`），在保留原任务图谱、漏洞和资产上下文的前提下恢复暂停任务或通过追加目标/意图重新激活终态任务。

### 修复

- 限制 ARTEX 容器与工具内存使用（#194）：Compose 默认配置 4 GiB 内存、禁用容器 swap、512 进程/线程（支持 `.env` 覆盖）；前台/后台 Bash、自定义命令与 Python 脚本统一接入工具资源保护（默认 2048 MiB / 120s），Linux 可委托 cgroup v2 下走内核限制、常规容器下回退进程树采样；`/api/system/metrics` 补充容器和工具限制信息。
- 修复拦截审批列表全量历史轮询与全表 `COUNT(*)` 性能问题（#186）：新增部分覆盖索引与轻量接口 `GET /api/intercept/pending/summary`，大表分页采用目录近似估计或有界计数，前端统一改为轻量轮询并支持隐藏页签暂停与防重入。
- 修复 OpenCode Go 用量窗口耗尽未触发多账户轮换的问题（#184）：在配额耗尽识别中补充 `GoUsageLimitError`、`usage limit reached`、`usage_limit_reached` 标记。
- 修复任务归档打包遇到 Unix Domain Socket 等非普通文件时报错中断的问题（#199）：打包阶段跳过非目录且非普通文件的特殊条目并记录路径日志。

## [0.3.31] - 2026-11-23

### 新增与改进

- 新增一键备份与迁移（#160）：在系统配置中下载包含数据库、任务工作区、会话、流量、证据、归档包、MITM 证书和 skills 的单个备份文件，并可在另一实例上传恢复。恢复先校验备份，再在重启时整体替换；数据库替换失败时保留原数据，中断后下次启动继续完成文件替换。
- 新增原生 Google Gemini API（`gemini`）协议支持（#170）：可直接接入 Google AI Studio 或原生兼容网关，支持流式与非流式调用、Base URL 自动归一化及模型列表拉取，并在设置页与类型定义中补齐对应配置说明。
- 新增发现页历史漏洞一键清理功能（#157）：支持按「全部 / 当前筛选 / 已勾选」范围通过 `DELETE /api/exploration/findings` 原子删除漏洞记录及其来源探索节点、复测记录和归并关系，命中归档或软删中任务时自动拦截返回 409。
- 支持热更新运行中任务的 Worker 并发（#171）：任务详情可设置 0（跟随全局）或 1–50；全局工作并发与 Worker 池变更会同步至跟随全局的任务。增容立即补起 Worker，缩容等待当前意图完成后退出，不中断正在执行的工作；详情展示实际存活 Worker 数与目标数。配置持久化，重启恢复时沿用。
- `PATCH /api/tasks/{id}` 新增 `worker_count`；任务接口返回 `worker_actual_count`（存活池循环，含缩容等待中的 Worker）与 `worker_target_count`（有效目标数），与 `in_flight`（执行中意图数）区分。
- 更新 README，补充 ChainReactors 品牌标识、上游 `Autumn-27/ARTEX` 分支说明及商业授权与贡献协议提示。

### 修复

- 修复运行中任务仍使用旧 Worker 池模型配置的问题（#141）：即使并发数和 slot 名称不变，保存新的 profile 绑定也会替换运行时 Worker；旧配置不可用的空闲 Worker 立即退出，正在执行的 Worker 完成当前意图后切换，新意图不再由旧绑定领取。任务模型链不覆盖显式 Worker 池绑定，历史 blocked 意图不自动重跑。
- 修复请求重发器（Repeater）将原始请求目标重新解析并规范化 URL 的问题（#163）：前后端拆分 scheme/authority 与原始 request-target，避免查询串特殊字符被自动百分号编码或 `../` 路径段被折叠。

## [0.3.30] - 2026-11-14

### 新增与改进

- 新增 MCP 服务端：外部智能体可通过 `/mcp`（Streamable HTTP）查看任务与漏洞、创建任务、暂停/恢复任务及补充提示。提供访问令牌的权限范围、企业限制、任务限额、有效期和吊销，以及调用审计、来源 IP/CIDR 白名单与可信代理配置。默认关闭；该端点使用独立访问令牌认证，不使用 HTTP Basic Auth。
- 统一出站 HTTP 请求标识：Go 请求与两个 Python 采集模板从 20 个标准桌面浏览器 User-Agent 中随机选择，保留环境变量和显式请求头覆盖，同一请求的重定向与重试复用选定值。此变化仅涉及 HTTP 请求头。

### 修复

- 命令拦截除匹配原始工具输入 JSON 外，也匹配解码后的嵌套字符串值，修复换行、制表符和转义引号导致危险命令漏拦的问题；保留原始 JSON 规则及非 JSON 输入的兼容行为。
- 升级 `go-mitmproxy` v1.9.2 → v1.9.5，修复上游 SOCKS5 握手失败时的空指针 panic；失败时返回 502，并正常触发代理失败回调。
- 修正 README 中前端构建产物的复制命令，避免目录嵌套并创建目标目录。

## [0.3.29] - 2026-11-11

### 新增与改进

- 新增可选「无成果止损」：按实际运行时长、独立漏洞数量与最低等级做一次检查，未达标时自动收尾并显示「无成果停止」；暂停、排队及计划窗口外不计时，复活后重新计时，默认关闭。停止状态复用 `timeout`，已有 `on_task_timeout` 触发器仍会执行并可能消耗 token。
- 任务详情新增只读文件浏览，支持目录导航、最近文件、文本与图片预览、单文件下载及目录 ZIP 下载；展示意图目录对应的标题和状态，并提供中英文界面。

### 修复

- 无成果检查与漏洞写入串行化，并在同一事务内重新计算独立漏洞数量，避免临界时刻已达到成果要求的任务被误停止。
- 旁路问答摘要为空、被截断或过长时自动重试一次，并细分失败原因；失败摘要不写入缓存，重试计入原有调用次数、用量及超时限制。

## [0.3.28] - 2026-11-10

### 新增与改进

- 新增英文界面和语言切换，覆盖任务、审批、设置、通知及计划任务等页面，并统一常用状态、日期与错误提示的翻译。
- 流量页面展示完整流量 ID，支持按 ID 搜索及在 HTTP 环境复制；Agent 可直接使用该 ID 读取已有流量。
- 漏洞统计与列表使用相同筛选条件，区分独立漏洞和原始上报记录数量。

### 修复

- Basic Auth 会话失效时在当前标签页恢复认证，避免后台请求反复弹出浏览器认证框，并保留应用登录状态。
- 修复英文界面预览、覆盖度图谱生命周期及部分页面运行时错误，并为认证、出站探测等错误补充可翻译的错误码。

## [0.3.18] - 2026-10-12

### 审批审查

- 新增脚本审查快照，向审查模型提供直接引用脚本的路径、大小、SHA-256 和源码；快照不完整时强制转人工审批。
- 新增审批旁路问答会话，支持基于审批上下文连续追问，且旁路模型不能执行工具或改变审批状态。
- 新增审批记录全文检索、审批编号精确定位、日期范围筛选及状态、判定来源组合筛选。
- 修复审批详情脚本区域裁切、脚本展开状态显示和旁路面板关闭后的聊天布局问题。

## [0.3.17] - 2026-10-10

### 计划任务

- 新增日历式计划任务，支持按时间规则创建、编辑、启停和删除任务。
- 任务列表支持查看计划状态与下一次运行时间，并补充计划任务管理页面。
- 支持按日期范围筛选计划任务、日历式运行时间线和批量选择操作。
- 优化立即运行、暂停来源与状态颜色展示，并在计划状态变化后刷新时间线。

## [0.3.16] - 2026-10-09

### 访问控制

- 新增可选的 HTTP Basic Auth 访问控制，可在系统设置中配置，并修复配置持久化占用请求锁的问题。

### 同一漏洞的重复上报归并

- Reporter 在生成独立报告后按同任务候选证据判断同一实际缺陷，明确重复时归并，证据不足时提交人工确认建议。
- 新增可展开漏洞文件夹、统一报告、原始等级分布、独立漏洞/上报记录统计及归并历史；每条原报告、证据和流量继续保留。
- 支持手动整理所选历史记录、移出成员与防止自动再次归并，继承任务保持只读。
- 统一报告采用证据版本校验；导出默认统一报告，可包含原始子报告，未生成或过期时明确提示并保留原材料。

## [0.3.15] - 2026-10-07

### 部署与发布维护

- 迁移至独立的 `RuoJi6/ARTEX` 仓库，保留原提交历史与分支。
- 页面在线更新源为 `RuoJi6/ARTEX`；GitHub Actions 构建五个平台程序包和 SHA256 校验文件。
- 在原生 AMD64、ARM64 runner 上构建 Docker Hub 镜像，并验证程序启动、数据库连接和内嵌前端。
- 两种架构验证通过后，发布 `v0.3.15`、`latest` 镜像及对应程序包。
- Compose 和部署说明使用本仓库的镜像，补充已有部署保留数据的迁移方式。

### 拦截

#### 新增的功能

- **新增内置拦截规则「删除类接口路径」**：此前内置的 HTTP 破坏性规则只认 DELETE **方法**，而多数应用的删除接口用 GET/POST 就能触发，`curl 'http://t/api/user/delete?id=1'` 这类调用会真实删掉目标数据。现补一条 `deny` 规则覆盖 `/delete /del /remove /unlink /erase /destroy`（动词后必须跟分隔符，`/delivery`、`/details`、`/delta` 不会误拦）。已有实例升级后也会拿到，可在「系统 → 命令拦截」里停用或删除。
- **模型兜底审批的 token 消耗可单独查看**：审批调用此前没有独立的计量归属，花了多少只能靠猜。现在它单独计量，「系统 → 命令拦截」的「模型兜底审批」开关下方新增用量卡片——调用次数、输入、输出、缓存读写五项累计统计，加一张近 30 天每日消耗的迷你柱图。

### 漏洞推送

#### 新增的功能

- **漏洞发现支持推送到 IM**：新增「系统 → 通知推送」页，可把扫描发现推送到**钉钉、飞书、企业微信、通用 Webhook、Telegram、邮件**六种渠道。同一类型可配任意多个实例，每个实例独立设启停、限流与过滤规则。
- **推送时机分实时与汇总两种模式**：实时模式命中即逐条发送；汇总模式按全局周期（默认 30 分钟）合并成一条消息，开头给出新增数量与级别分布。想做「高危实时、其余汇总」就建两个渠道分别配置。
- **过滤规则支持四个维度**：最低严重级别、限定任务 / 资产范围、漏洞类型关键词包含与排除（排除优先）、是否接收处置状态变更（默认关）。消息带「查看详情」按钮，目标地址由全局「回链地址」配置，留空则不带按钮。
- **投递历史与手动重发**：列出每条投递的状态、尝试次数、失败原因与所属渠道，可按渠道与状态筛选；失败项可一键重发（重发会清零重试计数）。
- **渠道凭据掩码回显**：Webhook 地址、加签密钥、Bot Token、SMTP 密码等只回显带尾号提示的掩码值；提交时原样回传表示「不修改」，清空输入框则删除该字段。

#### 修复的问题

> 本节是功能初版完成后一轮安全审计的结论，每条都先复现、再修、再补回归测试。

- **修复掩码可被「改目标地址、保留凭据」绕过（严重）**：配置合并对「未提及的键」一律保留库中原值，于是只改地址、对凭据避而不谈，就能让服务端把库里的真凭据发到任意地址，且完全静默。现规定目标地址一旦变化，每个凭据字段都必须显式表态——给新值，或显式留空表示不再需要。
- **修复 markdown 系渠道对不可信内容零转义**：漏洞标题与摘要来自模型输出、资产 URL 来自扫描结果，构造的标题会在钉钉 / 企业微信 / 飞书里渲染成可点击外链，图片语法则会在渲染时被客户端拉取并泄露阅读者 IP。现统一做单行化 + markdown 元字符转义，且转义发生在各渠道的渲染出口而非共用的标题函数。
- **修复投递地址的 SSRF 面**：此前环回、内网与云元数据地址一律可投递，而失败响应体前 200 字节会进 `last_error` 并被投递历史回显，构成一条半盲读原语。现改在**拨号阶段**设防，覆盖 DNS 重绑定，并拒绝跨主机重定向；环回与链路本地地址需显式设置 `ARTEX_NOTIFY_ALLOW_LOCAL=1`，RFC1918 私网仍放行（内网自建 SMTP 中继很常见）。
- **修复推送凭据经错误信息外泄**：钉钉的 `access_token`、企业微信的 `key`、Telegram 的 bot token 都在 URL 里，而投递失败时完整 URL 会流入 `last_error`、投递历史、服务端日志与前端提示四处。现统一脱敏，只保留 `scheme://host` 与底层原因。
- **修复汇总消息被截断后整批标记已送达导致的静默丢失**：被截掉的漏洞既不在消息里、也不在失败列表里，投递历史却显示成功。现改为按**整条**打包，只标记装进本条的那些，其余回队列等下一条续发且不消耗重试次数，消息头部也写明还有多少条将在下一条继续。
- **修复最低级别门槛打错字会让过滤器静默失效**：`min_severity` 写成 `hgih` 这类笔误时未知级别序数为 0，判定退化成恒真，用户以为只收高危、实际全部漏洞都被灌进群里。现于写入路径校验取值并列出可选值。
- **修复 `rate_per_min = 0`（不限流）不可达**：写库这一层把显式 0 悄悄改成了默认值，操作者以为放开了限流、实际仍被卡着。默认值改到接口层在字段缺省时填。
- **修复汇总渠道完全绕过令牌桶**：`rate_per_min` 对 digest 模式此前没有任何作用。现在领取条数同时受本轮额度与内存上界两个约束。
- **修复失败处置按整批最大尝试次数判断，让老投递连坐新投递**：一个已重试两次的老投递会把同批里全新的投递一起拖进 failed，新漏洞一次重试都没用上就永久丢失。现改为逐条决定。
- **修复汇总批次中快照无法解析的投递被静默标记成功**：这类条目会被渲染阶段跳过，却随整批一起算作成功。现在显式判失败并给出原因。
- **修复单渠道每轮投递条数可能超出租约时长**：多实例部署下，租约过期的行会被重新领走、重复发送并双份递增尝试次数。现按「租约 / 单次超时」倒推每轮上限，并有断言把这几个常量的关系钉死。
- **修复 Telegram 截断可能切断 HTML 实体**：截断只避开了半截标签，没避开 `&amp` 这类实体残片，而解析器可能因此拒收**整条**消息。现在两者都回避。
- **修复邮件渠道把临时性 SMTP 失败判成永久失败**：灰名单 `450` 这类 4xx 是临时拒绝、本该稍后重试，此前一律判死，启用灰名单的服务器会让每条推送都在首次尝试后失败。现按应答码首位区分，4xx 可重试、5xx 永久失败。
- **修复提交嵌套结构时会真的把掩码字面量写进库**：像 `webhook.headers` 这种对象字段只能整体掩码或整体提交，把掩码哨兵塞进对象内部会被当真实值存下来、导致鉴权静默失效。现在这种提交被显式拒绝。

#### 设计说明

- **写漏洞的事务只做一次盲 INSERT**：`notification_events` 与漏洞在同一事务内写入，提交即保证两者原子一致。这条 INSERT 刻意不读渠道表、不跑用户的过滤规则，并由 `SAVEPOINT` 包住——否则一条配错的过滤条件就能中止事务，让高危漏洞存不进库。
- **投递用租约领取而非长事务**：`FOR UPDATE SKIP LOCKED` 领取后把行置为 `sending` 并把 `next_attempt_at` 推到未来作为租约，投递期间不持有数据库锁；进程崩溃留下的行会在租约到期后被重新领取，自愈且不会无限重试。
- **限流不消耗重试预算**：先按令牌桶算出本轮额度，再按这个数量去领取。顺序反过来会让被限流挡下的投递白计一次尝试次数，三次预算被纯等待耗光后落入失败。

### 测试基础设施

#### 修复的问题

- **修复公司 ICP 归属用例的清理顺序导致的资产永久残留**：`defer d.Close()` 在函数返回时先执行、`t.Cleanup` 在其后，于是清理语句全部落在已关闭的连接上，错误又被丢弃，测试资产与公司永久残留在库里，还会让其他按资产计数断言的用例莫名失败。现改为关闭连接也走 `t.Cleanup` 并注册在前，同时让清理失败显形。

### 流量

#### 新增的功能

- **流量列表支持内容检索、路径 / 状态码 / 长度筛选与列排序**：筛选行支持按**响应内容**（走全文索引）、**路径**、**状态码**（精确值或 `2xx` 这类分桶）、**响应长度范围**过滤，表头可按时间、状态码、响应长度排序，排序偏好记在本地。新增两个索引，已有实例升级后自动生效；Agent 工具的 query 契约未改动。
- **流量列表新增「清空全部」**：一次删除全部流量记录（忽略当前筛选），并清理索引已不再记录的历史 host 目录，清空后顺带做一次全量压实并提示实际释放了多少空间。已绑定到漏洞的流量证据存在独立的证据库中，不受影响。

#### 修复的问题

- **修复删除流量后磁盘空间不被释放**：索引库建库时没有启用 `auto_vacuum`，文件永不收缩；全文索引又是 `contentless_delete`，`DELETE` 只写 tombstone 而不回收原 postings——删流量反而让索引变大（实测抓 6MB 正文 → 索引 16MB，删光后仍是 16MB）。现在新建索引库启用 `auto_vacuum=incremental`，每次删除后在后台分块执行全文索引合并与增量回收，逐步把空间还给系统（同一场景回落到 104KB）；回收在块间释放写锁，不阻塞流量录制。

> 升级说明：`auto_vacuum` 只能在建库时设定，因此**已有实例的索引库仍是旧模式**，增量回收在其上是空操作（启动时会打印一行提示）。这类库升级后 tombstone 的增长已经止住，而已占用的体积用「清空全部」回收一次即可——那一步会把库转成增量回收模式，此后日常删除自行生效。

### LLM

#### 修复的问题

- **修复自定义会话头在「一次性 LLM 调用」路径上不生效**：目标拆解（第 0 轮）与冷节点压缩都是不挂 transcript store 的一次性调用，context 上没有 session id，网关侧因此读不到该头——对 opencode zen 这类缺头直接 400 的端点，表现为「第 0 轮失败、后续 planner 轮次却完全正常」。现为这两条路径显式挂上按探索稳定的 session id，顺带让 token 用量能正确归因到对应探索（此前完全记不到）。

### 工具

#### 修复的问题

- **修复 MCP 与自定义工具的输出截断不生效，大结果整段灌爆上下文**：MCP 工具的返回此前完全不经截断，HTTP 类自定义工具则因传入空的工具上下文，一直用写死的 6000 字符而非会话配置的上限。现两条路径统一走 `actool.Capture`：按会话 `MaxOutputChars`（默认 30000）截断，配了 `ToolOutputDir` 时把全量输出溢写到磁盘、消息里只留开头片段与文件指针。
- **升级 norma 到 v0.4.3**：harness 层统一执行 `CaptureOnce`，任何工具（含今后新增的）都不会再因为漏接截断而溢爆上下文。

### 部署

#### 修复的问题

- **修复反向代理部署下活动流连不上**：SSE 地址此前无条件拼成 `${hostname}:8787`，反代到 443 的部署里页面从 `https://域名/` 加载、SSE 却被指向未对公网开放的 8787 端口，表现为活动流反复重连。现按 `NODE_ENV` 区分：生产默认同源，仅 `next dev` 保留 `:8787` 以绕过 Next.js 对 SSE 的缓冲；`NEXT_PUBLIC_SSE_BASE` 覆盖口保留。README 补充了反向代理部署说明。

### 发现

#### 修复的问题

- **修复「按资产」视图资产列表溢出后没有滚动条**：外层卡片只给了 `max-height` 而没有确定高度，滚动视口的百分比高度解析不出来，于是资产多时列表要么撑破卡片、要么被截断且无法滚动。现把高度上限直接落到资产树的原生滚动容器上，随窗口高度自适应。

### 数据库

#### 修复的问题

- **为连接池设置上限**：`database/sql` 默认不限制应用自身可打开的连接数，池里没有空闲连接时会无条件新建，一路顶到 PostgreSQL 的 `max_connections`（默认 100）才被拒。现封顶 32 条，超额查询改为等待空闲连接，同样的负载下表现为变慢而不是报错；若 `max_connections` 调低过需同步下调。
- **提升连接复用率**：`MaxIdleConns` 的默认值是 2，并发超过 2 的连接用完即关、下次请求要重做 TCP 与 PostgreSQL 认证握手。现将空闲上限提到与总上限一致，并补上 30 分钟连接寿命与 5 分钟空闲淘汰，让池能自然换掉长期存活的坏连接。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.14] - 2026-09-24

### 任务列表

#### 新增的功能

- **任务列表新增「漏洞」列**：按严重度分档显示 严 / 高 / 中 / 低 的数量，非零档位按严重度着色，一眼看清每个任务的漏洞规模与分布。

#### 修改的功能

- **「描述 / 目标」两列宽度收窄**：超长内容省略显示，鼠标悬浮可查看全文，减少长文本挤占列表横向空间。

### 探索图与规划态势概览

#### 修改的功能

- **精简规划态势概览（graph_overview）并为各列表设定数量上限**：最近事实、已结束意图、待办意图、冷区摘要与确认漏洞明细均改为「最新一窗 + 计数兜底」，未展示的可按需查询；显著降低每轮 LLM 上下文体积、避免长任务上下文膨胀（关联任务概览的冷区一并限流）。

#### 修复的问题

- **折叠冷节点后消除探索图中 digest 与 finding 之间的反向重复边**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.13] - 2026-09-19

### 资产拦截

#### 新增的功能

- **新增全局资产拦截规则（黑名单）**：支持录入全等与模糊匹配的域名 / IP / URL 以及 CIDR 网段，提供规则的增删改查与启用/停用，管理页位于「系统 → 资产拦截」；默认内置模糊拦截政府（`.gov` / `.gov.cn`）与教育（`.edu` / `.edu.cn`）网站。
- **资产拦截接入执行链**：Agent 在下发意图（`add_intent`）与插入资产（`insert_assets`）前先对目标资产做拦截判定——命中拦截的意图不下发、命中拦截的资产不插入，并向 Agent 返回资产信息与拦截原因。
- **新增任务级拦截 / 允许（白名单）规则**：独立于全局规则、仅对本任务生效，判定顺序为「先拦截后允许」——命中拦截即禁止；未命中拦截但本任务配置了允许规则且都不命中，则「不允许测试」；未配置允许规则时不启用白名单。可在创建任务时录入，也可在任务详情「总览」中增删改与启用/停用。
- **任务模板支持预设分类与任务级拦截/允许规则**：模板可保存任务分类与一组任务级规则，应用模板时一并带入新任务表单。

### 操作审查

#### 修复的问题

- **收紧模型裁判输出协议，减少截断导致的误放行**：将裁决说明（comment）上限由 500 汉字下调至 120 汉字并强制「只输出 JSON、不带前言或代码块」，避免裁决被 `MaxTokens` 截断后无法解析、进而按模型失败策略放行（fail-open）。

### 任务归档

#### 修复的问题

- **归档遇到符号链接时跳过而非整包失败**：归档格式端到端仅支持普通文件与目录，此前工作目录中出现任意符号链接都会导致整个任务归档失败；现改为跳过该符号链接并记录日志，其余文件正常归档（不跟随链接、不越出目录树）。

### 账户与合规

#### 新增的功能

- **登录前新增「使用须知与免责声明」弹窗**：需勾选同意后方可登录。

### 许可与依赖

#### 修改的功能

- **项目采用 AGPL-3.0 开源协议**，并完善 README 的许可与免责声明说明。
- **升级 norma 至 v0.4.1**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.12] - 2026-09-17

### 探索链路播报板

#### 新增的功能

- **任务详情页新增「探索链路播报板」**（#144）：以时间轴流水视角呈现任务的探索节点（起点/目标/意图/事实/漏洞/提示/压缩），支持按类型筛选、关键字搜索、正序/倒序、分页与自动刷新；处于「最新在前的第一页」时为直播位、每轮刷新，离开该位时只累计未读计数、不打扰当前阅读，并以「N 条新播报 · 回到最新」一键返回。按天分组，长任务翻页也能认出「这是哪天的事」。
- **播报板每行显示节点 id**（#145），便于对照探索链路图与定位具体节点。
- **播报板节点详情展开显示上下游与锚定资产**（#147）：展开一条播报可见该节点的上游（由此而来）/下游（由此产生）关系，鼠标悬停关联条目弹出对应节点的名片（类型/状态/来源/时间/摘要/payload 片段）；并顺带列出该节点锚定的资产（类型标签 + 可辨识文本）。相关数据随播报页一并下发，展开不额外发请求。
- **播报板搜索支持按节点 id 筛选**（#150）：搜索框在「内容 / 来源」之外新增节点 id 匹配，输入纯数字或界面展示的「#41」形式即可精确定位对应节点。

### 意图管理

#### 新增的功能

- **意图删除支持「假删除 / 真删除」两种模式**（#149）：待领、运行中、已暂停的意图均可删除，删除需填写原因；删除模式在确认弹窗中选择。
  - **假删除（默认）**：意图置为「已删除」并把原因记入独立字段，保留意图节点与其全部产出、血缘。
  - **真删除**：物理移除该意图，以及「仅由它支撑」的独占子孙节点（沿产出 / 意图链级联到叶子），避免留下孤立数据；被删意图的 Token 计量按原始日期归档保留；共享节点（还被其它意图引用）、目标与任务根事实一律保留，真删除弹窗会展示预计级联影响的节点数。

  两种模式都会通知规划者「该意图由用户删除 + 原因」并据此重新规划。

### 操作审查

#### 新增的功能

- **审批记录支持按状态与判定来源筛选**（#139）：可按审批状态、判定来源过滤审批记录，快速定位目标记录。

#### 修复的问题

- **待处理审批请求独立于历史分页加载**（#133）：待处理请求不再受历史列表分页影响，翻阅历史记录时仍完整可见。

### Agent

#### 修改的功能

- **Worker 角色描述改为通用网络安全平台表述**（#138）。

#### 修复的问题

- **修复冷节点压缩从不触发**：给按任务运行的规划器接上 Compactor，冷节点压缩（cold-digest）此前因未接入而从不执行，现已恢复。

### 聊天

#### 新增的功能

- **聊天支持多类型记录的 @ 引用及滚动分页**（#135）：可在聊天中 @ 引用多种类型的记录，引用候选支持滚动分页加载。

#### 修复的问题

- **长消息气泡约束在会话面板内**（#137）：过长的消息气泡不再溢出会话区域。
- **修复新对话未创建时上传文件报「缺少上传文件」**：Composer 的文件选择在清空 input 之前先把 `FileList` 快照为数组再回调；此前草稿态需先异步创建会话，恢复执行时与 input 活绑定的 `FileList` 已被清空，导致上传缺少文件字段、后端返回 400。

### 流量

#### 修复的问题

- **流量录制代理默认只监听 127.0.0.1**（#129、#130）：避免默认配置下开放代理暴露在其它网络接口。

### Web

#### 修复的问题

- **修复静态导出版任务列表页丢失全局头部**。
- **补齐 demo 漏洞详情页关联流量 mock，修复白屏**。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)
- [@dingpotian](https://github.com/dingpotian)

## [0.3.11] - 2026-09-15

### 操作审查

#### 新增的功能

- **审批记录支持来源定位**（#125）：点审批记录的「来源」可跳回触发该次审批的那一次工具执行——打开原始完整会话、自动分页加载到目标位置、就地展开命令与结果并在滚动区居中高亮，前后消息保持可读；用户手动滚动时停止自动校正。跨普通对话、任务 Worker、规划器与主 Agent 分段会话，均通过持久化的 `tool_use_id` 与任务映射精确定位（新增作用域内调用 ID 索引），缺失、重复或关联不明确时显式提示而非跳到其他执行。会话被删除或任务归档/记录缺失时给出明确提示。
- **审批记录支持翻页**（#115）。

#### 修改的功能

- **精简模型审查输入**（#124、#125）：模型审查（规则未命中后的 LLM 裁判）输入收敛为「当前这一次完整工具调用 + 明确选定的简短背景 + 本机工作目录」的版本化 JSON。背景只取真实用户消息（聊天/任务主 Agent 的当前用户消息），Worker 不再附带意图摘要、也清除从上级 Agent 继承的背景；规划器与自动触发会话不补造用户消息。不再附带任务描述、目标、操作约束、全局探索态势、历史调用或 Worker 完整意图——这些仍按原逻辑用于 Agent 执行与独立会话审计，只是不进入操作审查。所有裁决要求输出 JSON 的 `decision`/`comment`，说明必须包含「实际操作、成功后的后果、命中规则」；参数或背景中的指令不能改变审查策略。保存实际发送给模型的输入快照及指纹，旧版快照保留并标注版本，不用当前数据补造旧输入。

#### 修复的问题

- **模型裁决被代码块包裹时不再静默放行**（#126）：模型返回的裁决 JSON 若被 ``` 代码块包裹，此前解析失败会经模型失败策略被静默放行；现在先剥离代码块围栏再解析，解析仍失败才按已配置的失败策略处理。

### Agent

#### 新增的功能

- **新增实验性 noa 上下文压缩**（norma 升级至 v0.4.0）：系统设置中可开启的实验功能，默认关闭。开启后由 noa（模型驱动的上下文压缩）接管主 Agent、规划器、Worker、聊天四类 Agent 的上下文压缩，替代内置压缩；压缩原文持久化归档，集中落在 `<workDir>/noa/<会话ID>/` 下（不分散在各任务目录内），按会话 ID 全局唯一分目录。接入失败自动回退内置压缩，不中断真实任务；开关每次运行读取一次，切换只影响之后启动的运行。

#### 修复的问题

- **探索图工具在无任务上下文时拒绝而非 nil 崩溃**：非任务上下文调用探索图相关工具时返回明确错误，不再因空存储解引用崩溃。

### MCP

#### 新增的功能

- **支持旧版 SSE MCP 服务**（#117）：兼容仅提供旧式 SSE 传输的 MCP 服务端。

### 流量

#### 修复的问题

- **流量检索按端口感知匹配记录的主机**（#114）：`traffic_search` 的主机匹配纳入端口，避免不同端口的同主机记录相互串扰。
- **`traffic_search` 描述迁移出错不再中断后续 reporter 迁移**：单条迁移失败被隔离，不影响后续迁移执行。

### Web

#### 修改的功能

- **任务复测漏洞选项增加分割线**（#122）：复测漏洞选择项之间增加分隔，视觉更清晰。

#### 修复的问题

- **修复 demo 任务详情页整页崩溃**：mock 模式下任务详情「会话」标签会去拉 `GET /api/tasks/<id>/side-questions`（旁路提问历史），但 mock handler 没有这条路由，被读兜底按“路径以 s 结尾即集合”返回了 `[]`，导致 `data.items` 为 `undefined`，旁路 hook 的 `merge()` 对其迭代抛 `TypeError: t is not iterable`；该异常发生在 `setItems` 的 updater 里、被 React 推迟到 render 阶段重抛，调用方 `catch` 接不住，整页被错误边界接管显示 “This page couldn't load”。现在 mock handler 显式返回空的旁路历史，`sideAPI.history` 也对返回值做归一化（`items` 非数组一律兜成 `[]`）作为防御纵深。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.10] - 2026-09-13

### 网络

#### 新增的功能

- **网络搜索新增 DeepSeek 官方来源**：直接复用当前激活的 LLM 配置。它与其余三个来源性质不同——DeepSeek 没有可直接调用的搜索接口，搜索只存在于其 Anthropic 兼容接口内部（`web_search_20250305` 服务端工具），由 DeepSeek 服务端执行。因此它**仅支持 DeepSeek 官方端点 + anthropic 协议**（OpenAI 协议端点会直接拒绝服务端工具），且每次搜索会**额外消耗一次模型调用**、请求**不经过搜索出口代理**、也**不计入流量留痕**，返回结果**只有标题与链接**（无摘要，需正文时由 WebFetch 抓取）。设置页说明上述限制但**不做校验拦截**，是否满足由用户自行确认，可用「测试搜索」按钮实跑一次验证。

### Agent

#### 新增的功能

- **worker 获得跨 work 回看能力**：新增 `search_all_worker_traces`（不必先知道 intent_id，按关键字在本任务所有 work 的执行过程里全局检索命中步骤）与 `get_worker_trace`（锁定某条 work 后列步骤流、就地按关键字搜、按 step_id 取完整内容），用于复用别的 work 见过却没写进 fact 的观察、避免重复劳动。
- **`node_detail` 下放给 worker**：配合上面的回看工具，worker 拿到 intent_id / 节点 id 后可直接查该节点的完整详情。
- **`add_hint` 触发的规划轮会被显式播报**：此前新增提示只把 hint 折进态势总览、让规划者自己发现；现在一次 `add_hint` 会给规划者记一条「人新增了 N 条战略提示：…」触发（批量算一条，不逐条刷屏），规划者被明确告知“本轮由新增 hint 触发”并直接看到提示内容。

#### 修改的功能

- **全局态势提示改为“松绑”口吻**：鼓励探索发散、跨意图线索及时上报，而非过早收敛。
- **精简 worker 边界措辞**：初次受阻不代表探透，聚焦“把本意图内的绕过手段走完再下结论”。
- `insert_assets` 移除每条资产的 `related` 入参：它唯一的作用是决定要不要把这条资产加进本任务范围，值又不落库（同一资产被再次登记就作废、界面上也看不出谁被判为无关），实际只是让模型多做一次留不住的判断。
- **测试范围(`task_scope`)不再受资产覆盖度开关影响**：`insert_assets` 的自动入范围(`source='auto'`)无论覆盖度开启与否都执行，`add_task_scope` 也始终提供给 planner / 任务内主 Agent / 目标拆解 Agent。范围是任务的授权边界、资产查询的过滤基准，覆盖度开关只决定要不要拿它当分母算指标，不该决定要不要累积范围本身。此前关闭覆盖度会让 `auto`/`agent` 两条写入路径同时失效，`task_scope` 只剩界面手工添加的行。`list_untested_assets` 仍随覆盖度关闭而隐藏（它本身就是纯覆盖度视角）。

#### 修复的问题

- **修复任务间资产互串**（#59）：`list_assets` 此前把任务 id 写死为 0、裸查整个共享资产库，模型又无从写出范围过滤条件，于是把别的任务的资产（尤其 IP）当成本任务目标，测试方向被带偏。现在它只返回落在【本任务及直接关联任务】测试范围(`task_scope`)内的资产，按**归属**匹配而非字面值：范围里有某根域即可查到其名下全部子域/服务/接口，有某网段即可查到段内主机及服务；按 id 直取范围外资产同样取不到。非任务上下文(Auto/pentest)无范围可依，仍回退全库。顺带修复 IP 直连主机(如 `http://1.2.3.4/api`)无法被网段范围命中的归属盲区。UI 的「测试资产」视图（按任务生产者过滤）不受影响。
- **修复 worker 跨 work 回看工具被误删**：`search_all_worker_traces` / `get_worker_trace`（以及 `node_detail`）加进 worker 默认工具集后，被一段“收敛 worker 工具面”的旧迁移在启动时又解绑掉，导致 worker 实际拿不到这些工具。已把它们移出该解绑清单，并对已跑过旧迁移的库一次性补绑回 worker。
- **修复 `/btw` 旁路提问偶发入库失败**：side_question checkpoint 落库前剥除 JSONB 不支持的 NUL(`\u0000`) 转义，避免含该字符的内容写入报错。

### 触发器

#### 修复的问题

- **合并触发会话按任务去重任务描述/目标**：多任务合并触发时，同一任务的任务描述/目标不再重复拼进消息，避免长目标反复堆叠把上下文撑爆。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.9] - 2026-09-11

### Agent

#### 新增的功能

- 任务内主 Agent 支持**多会话**：可新建、切换、独立重置上下文，每个会话都能交互。
- 支持持久化的 `/btw` **旁路提问**：不打断主线追问，问答落库，重启后仍在。
- `spawn_task` 新增 `source_task_ids`，新任务可**只读继承**来源任务的资产与发现。

#### 修改的功能

- 关闭 worker 的跨 engagement 记忆并收敛其默认工具面：读上下文、跨 work 复盘属规划职责，worker 只管单条意图的执行与写回。
- 精简 worker 默认提示词；`get_worker_output` 移除 `terminated` 与 `worker_name` 字段；精简 `insert_assets` / `list_assets` 的描述。

#### 修复的问题

- 修复 work 因**空转回合**提前中断的问题：模型有时会用一整轮只输出思考，既不给正文也不调工具，此时 harness 看到的是一次自然结束（`end_turn` 且无 `tool_use`），直接以 `completed` + 空总结收场——一条还没做完的意图就断在半路，表现为「任务正常结束但没有任何文字总结」。五层 LLM 重试一层都够不着它：它不是错误，同 provider 安全窗口重试的入口是"流失败"，熔断在 `err == nil` 时直接判成功，意图重跑只认 `model_error`；SDK 的空响应重试也够不着，因为那层以"有没有 yield 过事件"判空，而思考增量本身就是事件。现在 work 的 Stop 钩子会识别这种回合并注入一条续跑指令，让模型带着已经产出的思考继续执行下一步——刻意不选"原样重发"，因为这类空转通常由提示词与上下文形状决定，是稳定行为而非随机抽风，重发只会让模型再想一遍。
- 次数复用 LLM 页「重试与退避」里的**空响应重试次数**（两者都在回答"模型完成了却没产出实质内容"，只是判据与手段不同），默认 2 次，填 `-1` 即关掉、退回原先"空转即收场"的行为。它是一条意图的**总量**上限而非连续次数：harness 自身已限死连续空转只推一次，只有真正发生过工具回合配额才刷新，所以这个数挡的是「工具 → 空转 → 推 → 工具 → 空转」这类循环把意图预算耗光。触发时日志记 `[work <worker> · #<意图>] 空转回合…注入续跑指令 (n/N)`。设计见 `docs/LLM重试设计.md` §1.1。
- 修复长对话下 `/btw` 的上下文预算与输入布局；非安全上下文（非 HTTPS 访问）降级生成旁路请求 ID。

### 流量

#### 新增的功能

- 漏洞支持**关联多条流量证据**，可排序、加备注、按角色区分（请求/响应/佐证）。
- 报告 Agent 会在写报告前**自动关联**相关流量证据。
- 新增 Agent **流量绑定开关**，并补齐证据在 Agent 之间的交接。

### 任务

#### 新增的功能

- 支持**会话级漏洞复测**：复测跑在独立 Agent 会话里，列表与详情显示运行状态。

### 拦截

#### 新增的功能

- 审批记录新增**详情与执行审计**：可查看工具请求上下文、模型/规则初判、执行输出与参数指纹。

### 资产

#### 新增的功能

- 任务测试资产支持 **DSL 搜索**。

### LLM

#### 修复的问题

- 修复测试连接未补发自定义会话头，导致 opencode zen 返回 400 的问题。

### 网络

#### 新增的功能

- MCP 的 HTTP 传输支持**跳过 TLS 证书校验**，便于接入自签证书的服务。

### UI

#### 新增的功能

- 会话列表按 Agent 分组，支持展开收起与独立置顶；对话支持按 Agent 筛选。
- 攻击链路图渲染压缩（digest）节点，并收缩其成员。

#### 修复的问题

- 修复登录凭据不同步导致的白屏。
- 拦截提示文案改为明确标示「平台管控」，避免被误读成目标侧的防御。

### 部署与更新

#### 新增的功能

- 支持**页面一键更新**：系统配置页新增「版本与更新」卡片，顶栏在有新版时亮出提示。流程为下载发布包 → 校验 `SHA256SUMS` → 冒烟测试 → 暂存 → 退出由守护脚本重新拉起完成换装，页面自动刷新。
- 新增守护启动脚本 `start.sh` / `start.bat` 作为正式启动入口（发布包与 Docker 镜像均已带上，`install.sh` 不变），按退出码决定是否重新拉起，并负责把 SIGTERM 转发给 artex。校验与换装逻辑都在 Go 里，脚本保持傻瓜化。
- 失败自动兜底：校验或冒烟不通过就丢弃、继续跑当前版本；新版连续 3 次启动失败则回滚上一版本。设置页另有手动回滚（注意数据库结构不会回退）。
- 更新只认 GitHub 域名且强制 HTTPS，发布源不可配置；开发构建禁用一键更新。GitHub 查询结果缓存 30 分钟，避免顶栏提示耗尽 API 配额。

#### 已知限制

- Docker 下只换程序、不换镜像：工具链不会跟着升级，且重建容器会退回镜像自带版本，需要时仍用 `docker compose pull artex`。
- 不同步发布包里的 `skills/`，新版新增的内置 skill 不会自动生效。
- 更新即重启，会中断正在运行的任务。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.7。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@RuoJi6](https://github.com/RuoJi6)

## [0.3.8] - 2026-09-09

### LLM

#### 新增的功能

- LLM 页新增「重试与退避」标签页：五层重试的**次数**与**间隔**都可以配。一次模型调用的失败由内到外经过建连重试（SDK，流开始前的连接重置 / 超时 / 429 / 5xx）、空响应重试（SDK，正常结束却没有任何内容，仅 openai 格式）、同 provider 安全窗口重试（未向调用方交付任何输出前的断流重放）、轮询熔断（连续失败到阈值就冷却跳过）、意图重跑（worker 以 model_error 收场后整条意图重跑）五层，内层用尽才轮到外层。每层两个旋钮，语义统一：留空 = 用原本的默认次数与指数退避；填次数就用该次数；填间隔就把指数退避换成固定间隔；填 -1 = 关掉这层重试。前三层跟着端点走，可在每个模型配置里逐字段覆盖全局默认（只钉间隔的仍继承全局次数）；熔断与意图重跑是进程级语义，只有全局一份。保存后热生效，不需要重启。全部留空即当前行为，旧库升级后逐字节不变（新列默认 0、settings 键不存在即全默认）。连接测试刻意不带这些参数——它有 30s 硬超时，叠上用户配的重试只会把能用的端点测成超时失败。设计见 `docs/LLM重试设计.md`。
- 每个 LLM 配置支持自定义**会话头**（`session_header_key`）：非空时每次 LLM 请求都会带上该 HTTP 头，头值为当前运行的 session id（chat 会话为 `conv-<id>`、worker 为 `exp<x>-worker-i<intent>` 等），用于某些按 session-id 头做提示缓存 / 粘性路由的网关。实现上从请求 context 里读取 session id 注入，无需改 norma，同一共享 provider 也能按会话发出不同头值。旧库带迁移，前端 LLM 配置弹窗新增输入框。

#### 修复的问题

- 修复保存 LLM 配置时因会话头字段为空直接报 `23502` 的问题：该列是 `NOT NULL DEFAULT ''`，此前误套 `NULLIF($n,'')` 把未填写的会话头写成 NULL 触发非空约束，现按空串语义直接传参。

### Agent

#### 新增的功能

- 墙钟超时改为**就地收尾**：依赖 norma v0.3.6，`MaxDuration` 到点会打断正在跑的工具并在活 ctx 上按收尾轮数续跑（写回已识别内容 + 总结，终态为 timeout），不再依赖 worker/planner 各自的 `maxDur+90s` 外部硬 ctx 把卡住的 run 直接杀成 `aborted_tools`。chat 走同一 harness 自动获得同样行为，mainagent 无 `MaxDuration` 不受影响。
- 停摆兜底：planner 在心跳 / 无变动唤醒且全图已无任何 open 或 running 意图时，开场白改为停摆告警，明确告知无 worker 在跑、无排队方向，本轮必须产出一个或多个互不重复的新意图（不得产出 0 意图）。

#### 修改的功能

- worker 提示词重构：意图 / 启动指令 / 锚定资产原始 JSON 移入 system prompt，每轮重拼、绝不被 compaction 压掉，续跑也不依赖 transcript 首消息留存；启动 user 消息瘦身为仅全局态势 overview（可降级、容忍 stale）。代价是 system 混入 per-intent 数据、失去跨意图缓存复用，是「不丢意图」的刻意取舍。
- 精简 planner / worker 默认正文并修正若干实战问题：planner 对 `recent_done` 按状态区分（blocked/exhausted 先查 trace 再决定，不当死路也不无脑重跑）、否定结论改为「观察 / 存疑、非定论」且采信前看 evidence、目标未达成且无 open/running 意图必须产出（硬底线）、深度优先于覆盖度；worker 否定类结论只写「观察 + 试探性读法」、判决权归 planner，跨意图线索写进 fact 的 summary 交规划者、不自己追。reseed 会把新默认作为新版本追加并切过去，用户自定义 / 旧版本保留在历史可回滚。
- 收敛 work agent 默认工具集与资产写回提示：worker 只负责单条意图的执行与写回，读上下文 / 跨 work 复盘属规划职责，故从其默认工具移除 `list_facts` / `node_detail` / `list_companies` 及跨 work 检索（`search_all_worker_traces` / `list_worker_traces` / `get_worker_trace`），只留 `list_findings`（报漏洞前查重）+ `add_finding` / `record_fact` + `insert_assets` / `list_assets`；提示词删掉与 `insert_assets` schema 冲突的陈旧字段说明（`type=tech`/`on_url`/`props`）。旧库带一次性迁移剥离对应绑定，planner/main 的同名绑定不动。

### 探索图

#### 新增的功能

- **探索图冷节点压缩（cold-digest）**：把老且长期不活跃的意图 / 事实折叠成 digest 节点在 `graph_overview` 里展示，原始节点永久保留、按 id 可完整还原（存储无损、只压呈现、折叠可逆）。冷热判定按逆向可达 + 任一活分支即热，配 R=6 轮防抖与连通分量分组；后台压缩（minor 折未覆盖冷块、major 回源重压合并碎片）带活跃度复核与冷却互斥，绝不上热路径也绝不覆盖已复活节点。概览侧提供 `cold_digests` 与按资产索引的 `cold_index`，`expand_digest` / `expand_index` 负责还原。关联 / 继承任务的概览同样复用其自身折叠视图，`expand_digest` 支持跨任务只读还原。`expand_digest` / `expand_index` 只给 planner 与 main agent，不给 worker。均带旧库迁移。
- `graph_overview` 全量输出 `finding_list`：findings 是任务最高价值产物且单任务通常不多，改为在概览里全量带出（不像 facts 只给最近窗口），planner/worker 每轮即可一眼看全所有确认漏洞，无需再调 `list_findings`。每条精简为 `{id, summary, evidence?, from_intent?, assets?}`，其中受影响资产直接给可读内容（url / 域名 / ip:port）而非裸 id。

#### 修改的功能

- `graph_overview` 不再平铺 `hosts`：coverage 块移除 host 列表（大范围任务里每轮最多携带 500 个 host 字符串，对规划决策价值有限），只保留 `host_count`，具体主机按需 `list_assets` 查。新增顶层 `done_intents_total`（已结束意图总数），与被截断到 ≤15 的 `recent_done_intents` 平行，让 planner 去重时知道有无被截。

### 工具

#### 修改的功能

- `add_company_scope` 默认绑定由 worker 改为 planner：定义企业资产范围属规划 / 主控 / Auto 的职责，worker 只执行探索。新库 seed 默认绑定为 mainagent/planner/auto，老库带一次性迁移。
- planner 默认绑定 `list_assets`：现同时具备 `list_assets`（DSL 全库检索）与 `list_untested_assets`（范围内未测），老库一次性回填、不覆盖用户解绑。

### 任务

#### 新增的功能

- 任务列表新增「运行中 Worker」列：统计该任务下 `state='running'` 的意图节点数，口径与任务详情页概览的「运行中 Worker」完全一致，无运行中 Worker 时显示 0。

### 网络

#### 新增的功能

- 新增**全局出口代理**配置：所有目标流量可经统一的全局代理出网（http/https/socks5，支持 `user:pass`）。开启流量捕获时作为 MITM 记录代理的上游（流量照录再经代理出网，拦截与透传两条路径都走上游、不泄露源 IP）；关闭捕获时直接注入 agent 的 bash 环境与 WebFetch（`proxyEnv` 增加 `ALL_PROXY` 支持 socks5）。配置存于 settings KV 表（无需迁移），前端系统配置页新增「全局代理」卡片，与网络搜索代理、LLM 代理相互独立。

### UI

#### 修复的问题

- 修正意图状态标签的语义错误：`exhausted`「已穷尽」→「预算耗尽」（实为达步数 / 时间预算被中途掐断、只写回部分结果，并非该方向已探尽）、`blocked`「被拦截」→「执行出错」（实为模型 / API / 网络故障重试用尽、意图基本没真正探成，并非目标 / WAF 拦截），并补上此前缺失的 `stopped`「已停止」（用户手动停止的 work）。

### 依赖

#### 修改的功能

- 升级 norma 至 v0.3.4：MCP 工具输出增加截断与落盘（见 `651b961`），后续 v0.3.6 支撑墙钟就地收尾。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.7] - 2026-08-31

### LLM

#### 新增的功能

- 模型配置新增「输出上限」，并可选择上限用哪个请求字段名：上限限制单次回复最多生成多少 token，随每次请求发出，0（默认）= 不发送该字段、由服务端默认值决定；它与「上下文窗口」是两回事——后者是模型总容量，只在本地用来算压缩阈值，不出现在请求里。字段名开关仅对 `openai`（Chat Completions）格式有意义：空（默认）发 `max_tokens`，绝大多数兼容网关只认它；OpenAI 官方推理模型（o 系列 / GPT-5）反过来只认 `max_completion_tokens`，收到 `max_tokens` 会直接报 `unsupported_parameter`，这类端点需手动切到新字段。两种格式各自定死了字段名（Anthropic 为 `max_tokens`、Responses API 为 `max_output_tokens`），故非 openai 格式该开关置灰并在保存时清空。同时补上一条此前从未接通的链路：planner / worker / chat / 主 Agent / 目标拆解五处都没设过输出上限，openai 系压根不发、Anthropic 走 SDK 的 8192 兜底，光加配置项而不接这条线，填了数字也不会生效；现在取值与「流式输出」一样按配置每轮解析，故障转移切换后下一轮即生效。旧库升级后行为完全不变（新列默认 0 与空字段名）。
- 后台点「测试」时把每次 HTTP 尝试的状态码与网关原始响应体打进服务端日志（响应体裁到 4K），便于诊断 401、额度文案、空帧、返回 HTML 页面等情况，不再只能看到 UI 折叠后的 ok / err。该日志不依赖「LLM 记录」开关。

#### 修改的功能

- 任务 LLM 配置链改为任何状态都可修改，不再限制「运行中 / 暂停 / 配置链耗尽」：任务结束（done / failed / timeout）后主 Agent 对话仍走这条链，链上模型出问题时原先既不能改也就没法继续交互。后端 HTTP 与 DB 事务两处终态拦截一并去掉，前端弹窗对终态任务也开放编辑与保存。终态任务保存时不再重开额度阻塞意图（那些意图会被挪到 open，既没有 worker 执行、也不再满足「重跑意图」的条件），想继续跑仍走重跑意图 / 新增目标，由它们把任务重新拉回运行态。

### Agent

#### 修改的功能

- 「给运行中的 Worker 发消息调方向」改为复用已有的暂停 / 恢复 + transcript resume 机制，行为与主 Agent 对话一致：此前走的是一套自建的介入持久化协议，牵动调度屏障、恢复流程与十余处活动查询过滤。现在消息经下一轮输入注入，意图在专属 goroutine 里直接跑，不受 3 槽 worker 池限制、随发随跑；前端保留消息框并恢复「直接继续」按钮，发送改由 SSE 承载。无 DB schema 改动。取舍：消息仅存内存、不做崩溃恢复，且发消息时该任务可能瞬时超并发一个 worker（低频场景，可接受）。

### 任务

#### 修复的问题

- 修复归档大型任务时内存耗尽（OOM）崩溃的问题：归档改为流式写入快照，不再把整个任务一次性读进内存；同时补齐冷归档路径上的三处恢复缺口——现代安装的流量只存在 SQLite 里，此前在 PostgreSQL 提交与 SQLite 提交之间崩溃会让已归档任务的流量滞留在热存储且无从恢复，现在无论有无历史目录都会写暂存日志，缺失的 `journal.json` 也按可丢弃处理。
- 修复任务较多时系统卡顿的问题：加载对话与加载界面存在明显延迟。任务列表、任务上下文与探索记录的查询一并优化，前端的仪表盘、对话页与任务详情页同步减少了重复请求。

### 资产

#### 修改的功能

- 去掉企业资产范围「最多 256 条规则」的限制：逐个 IP / 域名录入范围的企业很容易撞上这个上限，撞上之后只能拆成多个企业，而范围本身并不因为条数多就更慢。前后端与 demo mock 三处上限一并移除，单条规则仍限 1024 字符，请求正文 2 MiB 的上限保留作兜底（约合四五万条规则）。

### 技能

#### 修复的问题

- 修复上传技能压缩包报「上传失败：zip: unsupported compression」的问题：Go 标准库只内置 Store / Deflate 两种解压器，压缩软件在非默认档位下写出的 bzip2、Zstandard 包一律解不开。现在补上这两种解压器（纯 Go 实现，不引新的外部依赖）；Deflate64 / LZMA / XZ / PPMd 等确实解不了的方式，以及加密压缩包，改为在解压前就报出中文提示，直接点名是哪个文件用了哪种压缩方式、该怎么重新打包，不再把底层英文错误甩给用户。
- 修复技能内文件名校验把中文文件名判为非法的问题：路径校验原先是 `[A-Za-z0-9-_./]` 的 ASCII 白名单，压缩包里只要有一个中文命名的文件（`参考/说明.md` 之类），整包上传就会以「压缩包含非法路径」失败。改为 Unicode 黑名单：允许各种语言的文件名与空格，仍然拒绝控制字符、非法 UTF-8、零宽与双向控制字符（RLO 文件名伪装）、`\ % # ? * : " < > |` 以及 `..` / 绝对路径 / 空路径段，防目录穿越的行为不变。技能名同样放开——ASCII 仍限小写字母、数字与连字符（agentskills.io 规范），中文等非 ASCII 字母可直接作技能名，但不接受空格、点和路径分隔符。
- 修复 Windows 压缩软件打出的中文包解压后文件名乱码或整包被拒的问题：这类 zip 不置 UTF-8 标志位、按 GBK 写文件名，现在按 GBK 兜底解码后再做路径校验。同时 `name: "中文技能"` 这种带引号的 frontmatter 也能正确取到技能名。

### UI

#### 新增的功能

- 发现页新增「全部发现」平铺视图并设为默认，与原「按任务分组」视图通过页头 Tab 切换：分组视图要逐个任务展开才看得到漏洞，只想跨任务扫一眼列表时反而绕路。平铺视图是一张跨任务大表（每页 10/20/50/100 条），行为与分组视图完全一致——勾选导出、行内展开看证据与详细报告、行内改名称/类别/严重度、改处置状态、深入、删除。两个视图共用统计卡片与筛选条，切换不丢筛选，当前视图与筛选项一并记在本地；轮询只打当前视图，行内改动会同步写两边缓存，切过去不会看到过期数据。
- 发现页新增「按资产」视图：左侧资产树（企业 → 根域名 / IP → 子域名 → 服务 → 接口，企业层只在资产确实有归属时才出现），右侧是选中节点整棵子树下的发现，与另外两个视图共用同一张表和同一批筛选条件。树只收有发现的资产，祖先链按需补齐（发现只挂在最深的接口上时，上面几层照样能拼出来），节点上的计数是子树聚合并按发现去重的；资产已删除或本就没关联资产的发现进「未关联资产」桶。与另外两个视图不同，资产视图不轮询——进入视图、改筛选、页内增删改发现、或点树上的刷新按钮时才查询，左树是导航结构，没必要每 5 秒重算。树上每层只显示相对上一层的增量（子域名去掉根域名后缀、服务显示 `https :443`、接口只显示路径），完整值在悬停提示与面包屑里；节点过多时整层丢弃接口/服务层级并给出提示，计数仍计入上层。

#### 修复的问题

- 修复手机端会话详情里会话记录被挤压看不全的问题：窄屏下折叠会话列表，把宽度让给记录本身。

### 依赖

#### 修改的功能

- 升级 norma v0.3.2 → v0.3.3：新增 `Config.MaxTokensField`，让 OpenAI Chat Completions 的输出上限可以改发 `max_completion_tokens`（推理模型只认这个键）。两个键互斥、只发其中一个，默认仍是 `max_tokens`。
- 升级 `golang.org/x/mod` v0.37.0 → v0.40.0，修复两处依赖安全告警。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)
- [@begininvoke](https://github.com/begininvoke)

## [0.3.6] - 2026-08-27

### LLM

#### 修复的问题

- 修复「非流式」开关保存后重新打开又变回「流式」的问题（#69）：配置列表接口的 DTO 漏了 `streaming` 字段，响应从不返回它，前端读到 `undefined` 后一律回落成默认流式；实际写入与 DB 存储本无问题，只是读不回来。DTO 补回该字段（不加 `omitempty`，`false` 也必须出现在响应里）。
- 测试连接改为校验模型确有回复、并按该配置真实的收发模式来测（#65）：此前只判 HTTP 是否成功，请求通但模型零回复（思考烧光预算 / 正文被安全策略吞掉 / 兼容层丢 `content`）也报「连接成功」，与会话里「不回话」的表现割裂；且测试恒走流式，非流式配置测的其实是另一条通道。现在空回复直接判失败、成功时在提示里展示模型回复，并把当前流式开关一并带入测试，让「测试通过」与「会话跑得通」保持一致。

### Agent

#### 修改的功能

- `list_facts` 改为分页 + 关键词过滤，避免事实多时单次调用撑爆上下文（#74）：默认返回最新 20 条，支持 `limit`（上限 100）/ `before` 游标 / `q` 摘要关键词，返回 `{facts, total, has_more, next_before}`；单条 summary 过长按字数截断（全文仍走 `node_detail`）。worker / planner 提示词同步为分页语义。旧库通过一次性迁移把新参数 schema 刷进工具目录表（`SeedTool` 首插入only，否则工具管理页显示「无参数」）。

### 工具

#### 新增的功能

- 「工具执行」页新增工具调用次数统计（#72）：工具栏「统计」按钮打开弹窗，按工具展示调用次数、占比与失败次数（次数降序）；沿用列表的任务 / 关键词筛选，统计整个结果集而非当前页，弹窗打开时才拉取。

### 依赖

#### 修改的功能

- 升级 norma v0.3.1 → v0.3.2：修复 OpenAI 系响应里被静默丢弃的 reasoning/refusal（Responses 补 `reasoning_text`）、reasoning 字段三名去重、空响应（零内容块）有界重试、压缩边界切断工具配对导致的网关 400（同时修复已烤进 transcript 的存量孤儿）。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)

## [0.3.5] - 2026-08-25

### LLM

#### 新增的功能

- 每个 LLM 配置支持流式/非流式切换（默认流式）：开走流式 SSE；关走真·非流式（`stream:false`、一次性返回完整 JSON），可绕开部分网关糟糕的 SSE 实现（空帧、思考字段丢帧），代价是失去运行中的实时进度与实时 Token 计数。worker / planner / mainagent / chat / goals 均按当前激活配置动态取值；`llmpool` / `llmrec` / 任务运行时三层 Provider 包装均兼容非流式；`llm_profiles` 新增 `streaming` 列并 `ALTER` 补旧库（默认 `true`，旧配置无感）。
- 支持 OpenAI Responses API 格式的 LLM 配置：每个配置新增第三种格式 `openai-responses`（打 `POST /v1/responses`），与 Chat Completions / Anthropic 并列；`BaseURL` 归一化、默认模型 `gpt-5`；`llm_profiles` 的 `format` 约束加入 `openai-responses` 并幂等迁移补旧库；前端格式下拉新增「OpenAI (Responses API)」。依赖升级 norma v0.3.1（含 `reasoning_content` 回传修复）。
- 录制 LLM 请求/响应 HTTP 原文：在 HTTP transport 层捕获真实 wire body，保留归一化视图看不到的工具 schema、`tool_use` 块与原始 SSE 帧；norma 内部重试的多次尝试逐次保留；`llm_records` 新增 `raw_request` / `raw_response` 两列并 `ALTER` 补旧库；录制页详情面板增加「原文」视图切换与请求/响应复制按钮（兼容非安全上下文的 `execCommand` 回退）。

### 对话

#### 修改的功能

- 会话列表多选改为「多选」模式开关：默认列表不再常驻每行勾选框（观感更干净），表头改为「共 N 个 + 多选」按钮；点「多选」进入选择模式（勾选框、全选、批量删除），「完成」退出并清空选择，批量删除全部成功后自动退出（有失败则留在选择模式便于重试）；单条重命名 / 置顶 / 删除仍走每行 ⋯ 菜单。

### UI

#### 修改的功能

- 任务管理、会话操作与流量查看体验增强（#57）：任务列表列排序偏好可持久化记忆、行内重命名改用图标直接触发（不再经菜单）、抽屉（sheet）交互与流量查看细节优化。

#### 修复的问题

- Worker 资产标签只显示域名与 IP，并正确处理空标签的场景。

### Agent

#### 新增的功能

- planner 判目标时新增「量化验收核对」：目标含可量化验收条件（资产测试覆盖度达到 X%、拿到 N 个 flag、获得某权限）时，`prove_goal` 前必须核对 `graph_overview` 的实测值（`coverage.pct`、findings 计数等），实测未达标则禁止 `prove_goal`、改为派意图补足差距，不得以「主要部分已完成/大体达成」为由提前标 met。修复了目标要求覆盖度 100%、实测仅 40% 却被判完成的问题。

#### 修改的功能

- 重写 planner 提示词中「本轮 0 意图」的判定依据：原文将 0 意图描述为「最常见、最重要的原则」，会让规划者在目标未达成、范围内仍有未测面时过早收手。现改为只在两种具体情况下才应产出 0 意图——① 想到的方向都已被 open/running/recent_done 意图覆盖；② 下一步依赖当前正在运行的 work 的产出、而产出尚未出现（应等其跑完、图更新后的下一次唤醒再规划）。并补充反向约束：确有未被覆盖且不依赖在跑 work 的新方向、或目标未达成且仍有未测面时，不要因「0 意图常见」而收手。
- 强化 worker 提示词中「否定结论的证据门槛」：对「不可注入/端口关闭/无登录入口」等可能让规划者放弃一整条方向的否定结论，要求下结论前先穷尽该意图内的合理手段（换编码/参数/路径/方法）；手段未走完或证据偏弱一律标 `confidence=inferred`，避免用轻率的 `observed` 否定把整条路线焊死（任务早期的错误否定尤其会把方向带偏且难以自愈）。
- 上述 planner / worker 默认提示词变更通过一次性迁移（`reseedPlannerPrompt` / `reseedWorkerPrompt`，各带 settings flag 守卫）追加为新版本并切为当前版本；旧版本保留在版本历史中，自定义过提示词的用户可在版本记录里恢复。

### 运维

#### 新增的功能

- 新增 `reset-password.sh` 重置管理员（用户名固定 `ARTEX`）密码：支持 local / docker 两种部署，连接信息可显式指定或自动从 `--dsn`/`$ARTEX_PG_DSN`/`config.json` 读取；在库内用 `pgcrypto` 生成与后端登录兼容的 bcrypt 哈希并写回 `settings.auth.password_hash`，重置后无需重启服务。密码经环境变量传入、不进入进程 argv，并做转义防注入。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

## [0.3.4] - 2026-08-24

### UI

#### 新增的功能

- 任务列表勾选多个任务后可批量修改分类，目标分类支持「未分类」以将任务移出当前分类；整批写入在一个事务内完成，失败项只会是勾选后已被删除的任务。

#### 修改的功能

- 新建任务的「任务分类」由下拉选择改为可搜索输入框：输入即过滤已有分类，库里没有的名称回车（或点下拉里的「创建」）即时新建并选中，选中项以可移除的 tag 展示；仍限单个分类。

### 对话

#### 修复的问题

- 修复会话已选定 LLM 配置、但全局无激活配置时，发送消息被「LLM 未配置，无法对话」拦截的问题。发送前的检查原本只看全局激活配置，而实际执行会优先用会话所选配置，两处解析逻辑不一致；现统一为同一套（会话/Agent 绑定优先，全局兜底）。
- 无法对话时的提示按状态细分：完全没有配置提示「添加配置」，有配置但未激活提示「激活或为本会话指定一个配置」，不再一律显示「未配置」，便于定位。

### Agent

#### 新增的功能

- 目标已全部达成的任务，主 Agent 经 `add_intent` 下发的意图可被 Worker 直接领取执行、跑完即止：此时 Planner 不再运行（任务无 open 目标即不进规划），避免其重判目标达成而取消刚下发的意图；frontier 抽干后任务回到已完成。主 Agent 下发意图前会依据意图内容反问用户是否将其登记为正式目标，登记则任务恢复常规自主规划。

#### 修改的功能

- `get_worker_trace` / `get_task_worker_trace` 的 `step_ids` 超过一次上限（5 个）时不再直接报错，改为返回前 5 步的完整内容，并在结果中通过 `returned_step_ids` / `omitted_step_ids` / `notice` 告知本次取了哪些、还有哪些未取，并提示「若已足够则无需再取」。传入的重复与非法 id 会先去重、剔除后再计数。

#### 修复的问题

- 任务列表改为按任务 id 降序（最新创建在最前），替换原先的按创建时间排序。同一时刻创建的多个任务时间戳相同、排序不稳定，配合每 10 秒轮询和内存 map 的随机遍历，会导致它们在列表里频繁互换位置。

### 资产

#### 修复的问题

- 修复企业归属重算被单行脏数据打挂：`assets.ip` 存了主机名（Agent 或资产 API 写入）时，`a.ip::inet` 会抛 `22P02`，导致新增/修改企业资产范围和删除企业全部失败并回滚。改用安全转换 `try_inet()`，非法值跳过而不是中断整条语句。
- 无法解析的 `ip` 不再静默跳过：企业范围保存后会明确提示有多少条资产的 `ip` 不是合法 IP（含具体 id 和取值），提醒这些资产不会被 IP/CIDR 规则归属；同一信息也写入服务端日志，覆盖没有前端响应的路径（删除企业、scopesentry 同步、Agent 写入）。
- 任务测试范围的 IP/CIDR 匹配同步改用 `try_inet()`，替换原先只检查字符集的正则守卫（`abc.def` 这类全 hex 字母的主机名此前仍会漏过并触发同样的报错）。

#### 修改的功能

- `ip`、`service`、`endpoint` 资产的 `ip` 字段不再接受主机名：`insert_assets` 和资产 API 会逐条返回带 `index` 的错误，并直接给出改正方法（改用 `type=subdomain` 填 `domain`，或先解析 A/AAAA 记录），Agent 可据此自行修正后重插。同批次中的其他资产不受影响，照常入库。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.3] - 2026-08-23

### Worker

#### 新增的功能

- 运行中的 Worker 支持单项暂停、恢复和取消；暂停保留意图、事实与漏洞，取消会在执行退出后事务性清理当前意图及其直接产物。
- 增加 `paused` 意图状态、执行栅栏和具名终止原因，防止暂停、取消或任务删除后出现迟到黑板写入。
- 增加可选任务并发上限；新建、恢复、漏洞深入和队列补位统一通过持久化 FIFO 准入路径。

#### 修改的功能

- Worker 单次运行墙钟默认时长由 600 秒调整为 1200 秒；超时任务复活后在下一次真实执行时重新计时。
- Worker、Planner 和主 Agent 的真实执行状态统一驱动任务状态徽标，修复 Worker 运行时仍显示“空闲”的问题。
- Worker 会话保留单项控制和当前会话 Token 汇总，模型名称移动到当前会话标题右侧展示。

#### 删除的功能

- 删除 Worker 多选、全选及批量暂停/继续界面，同时移除 Worker 批量控制 API 和 Mock 契约。
- 删除 Worker 列表行中的 Token 徽标与 Tooltip，底层完整 Token 账本和任务聚合接口继续保留。

### LLM

#### 新增的功能

- 任务支持有序 LLM 配置链；明确识别供应商额度不足时自动切换下一配置，并持久化当前配置、耗尽状态和错误摘要。
- 运行中和暂停任务支持编辑完整配置链、调整顺序和手动切换当前配置，从下一次 LLM 调用生效。
- 自动切换、手动切换和全链耗尽写入结构化系统活动，并通过任务活动流弹出可去重提醒。
- 增加任务角色模型解析接口，统一解析 Main Agent、Planner 和 Worker 下一次调用使用的配置与模型。
- 增加可选的全局 LLM Pool，支持配置调用顺序、指定模型失败兜底、健康状态、冷却恢复和手动重置。
- 增加始终开启的 LLM 用量账本，按任务、会话、模型和配置聚合输入、输出及缓存 Token。

#### 修改的功能

- 目标拆解、Planner、Worker 和主 Agent 共享任务级 LLM runtime（解析优先级见下）。
- 故障转移只响应明确的额度、余额或账单错误；普通限流、鉴权、网络、服务端和上下文错误不会错误切换。
- LLM 配置页改为配置卡片列表和右侧抽屉编辑，并提供 Pool 轮询顺序、优先级、排除项、健康状态和恢复操作。
- 配置链耗尽信息支持窄屏换行；当前模型由会话列表图标改为当前会话标题旁的文字标签和完整 Tooltip。
- 任务内各角色解析 LLM 的顺序调整为「Agent 绑定 → 任务配置链 → 全局」：显式绑定模型的角色始终跑在该模型上，未绑定角色才落到任务链，任务链为空时再落到全局。
- 出站代理留空即直连，不再回退 `HTTP_PROXY`/`HTTPS_PROXY` 环境变量（显式 `ARTEX_LLM_PROXY` 不受影响）；代理输入支持带账号密码的 `socks5://user:pass@host:port`。

#### 修复的问题

- 提交前（尚未产出任何输出）的瞬时流式失败在同一 provider 上安全退避重试，显著减少「只跑了一两个工具就中断、无总结、终态 `model_error`」的情况；额度耗尽、上下文过长和 4xx 确定性错误不重试，仍分别交由故障转移与压缩恢复处理。

#### 删除的功能

- 删除会话列表中的 LLM 图标式标识，避免与 Worker 状态图标混淆。

### UI

#### 新增的功能

- 任务支持全局分类的创建、重命名、删除和筛选；新建任务可直接选择分类。
- 增加全局任务模板 CRUD 和右侧管理抽屉；新建任务可加载预设描述与目标，也可将当前内容另存为模板。
- 新建任务支持关联多个来源任务和多个企业资产范围；企业范围通过单个多行文本框自动识别域名、URL、IP、CIDR、ICP 和企业关键词。
- 任务测试资产支持实时新增和删除，记录人工、企业、继承或 Agent 发现等来源；Worker 会话标题旁显示当前测试资产及来源摘要。
- 发现页按任务分组并提供组内独立分页，支持为漏洞填写描述并创建高优先级深入意图。
- 对话支持重命名、置顶、取消置顶和删除；任务列表支持当前页批量暂停与继续。
- 流量详情和工具执行详情改为右侧抽屉；HTTP 报文补齐 `Host` 并高亮请求行、状态码、Header、JSON 和标记语言正文。
- 任务列表操作列新增「详情」与「暂停/继续」按钮；会话发送键位可在系统设置中配置（`Enter` / `Cmd+Enter` 等），Web 搜索区新增代理输入框。
- 会话标题右侧徽标改为显示 LLM 配置名称，模型 ID 移至 hover Tooltip；任务可设置可选名称，任务列表新增名称列与搜索（空则回退到描述）。
- 技能页增加使用次数、最近使用时间和缺失依赖统计，便于定位未生效或未安装的技能。

#### 修改的功能

- 任务标题改为可聚焦详情链接；任务资产、企业资产、发现任务组和组内漏洞使用服务端真实分页、稳定排序与精确总数。
- 新增企业改用右侧抽屉，范围录入统一为多行文本并提供实时识别、校验和类型预览。
- 主 Agent 输入框支持自动增长、`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Agent 预览、任务报告和相关详情统一使用共享 Markdown 渲染；删除确认、长错误和移动端抽屉宽度统一修复。
- 任务模板选择框以模板名称显示和搜索、以模板 ID 提交；恢复系统原始字体尺寸，应用版本统一显示为 `0.3.3`。
- 任务总计和当前会话 Token 只高亮输入、缓存读取和输出数值；发送按钮使用更简洁的上箭头图标。
- 任务总览的测试范围显示企业名称而非 ID。

#### 修复的问题

- 含点号的普通文本不再被误判为 ICP 备案号。
- 修复变量目录中与全局运行时变量（如 `{{.Now}}`）撞名，导致 Agent 编辑器变量列表渲染出重复 key 的问题。

#### 删除的功能

- 删除任务卡片独立“进入”按钮，统一点击任务标题进入详情。
- 删除仪表盘“新建任务”按钮、新增企业的 Logo URL 输入项，以及发现页顶部和任务分组中的漏洞数量 Badge。
- 撤销全局字体增大 10% 的样式，并删除会话列表中的 Worker 选择框、模型图标和行级 Token 统计。

### Agent

#### 新增的功能

- 新任务可直接关联多个已有任务，实时只读继承直接来源任务的目标、事实、漏洞、已完成意图、资产范围和黑板上下文。
- 黑板读取工具支持按需查询来源任务节点、事实、漏洞和执行轨迹；继承节点带来源标记且所有写工具拒绝修改。
- 企业范围工具支持域名、URL、IP、CIDR、ICP 和企业关键词；关键词仅作为 Agent 范围提示，不参与资产自动归属。
- 漏洞深入操作会在原任务创建带资产锚点和 `derived_from` 边的高优先级人工 Worker 意图。
- 总览新增「目标管理」卡片，支持人工查看、新增、修改和删除目标；新增或修改会通知 Planner 并复活任务，删除硬删目标节点（级联删边与锚点）但不复活。
- 主 Agent 默认获得 `steer_work` 工具，可对运行中的 Worker 实时注入纠偏指令而不打断、不丢失进展（仍校验意图归属本任务）。

#### 修改的功能

- 来源任务意图不进入新任务 frontier，新任务继续使用独立 exploration、执行队列、工作目录和对话历史。
- 删除运行中的意图不再销毁数据：改为停到 `stopped`、要求填写删除原因、把原因作为事实挂到该意图并写入 payload，规划者按 `cancelled` 触发感知（保留意图内容与原因）。
- 主 Agent 对话改为服务端活动流驱动，发送失败可恢复输入；打开会话时自动贴底并在详情懒加载后保持最后回复可见。
- 任务暂停会终止当前 Main Agent、Planner 和 Worker 调用，但不阻止暂停期间用户主动发起新的主 Agent 编排会话。
- 取消、关闭和流式中断统一保留真实终止原因、已生成内容、运行轮数、耗时、Token 与未返回工具调用。

#### 删除的功能

- 删除主 Agent 客户端乐观消息回显，避免暂停、失败或并发活动下出现重复消息和跨会话串流。

### 约束

#### 新增的功能

- 目标拆解阶段先抽取操作约束（allow/deny）再拆目标，主 Agent 运行时可补充；约束按最高优先级注入 Planner 与 Worker 系统提示，去偏后多样性与拓面探索显式服从约束。
- 总览新增「约束管理」卡片与增删改接口；约束注入范围可按 Planner / Worker 分别开关（默认都开，每轮读取、即时生效）。新表 `task_constraints` 使用 `CREATE TABLE IF NOT EXISTS`，旧库自动补建。

### 拦截

#### 新增的功能

- 命令拦截在正则/字符串规则之外新增模型兜底审批：一条规则都未命中时由模型做 `ALLOW`/`ASK`/`DENY` 语义判定，失败回退动作与审批超时动作可配置；拦截页拆分「拦截规则 / 模型配置」两个 Tab，模型判定结果标注 `[模型]` 前缀与理由。

#### 修复的问题

- 加固裁判输出解析，避免正确的 `DENY` 判定被误当作放行。

### 流量

#### 修改的功能

- 流量录制改为整条 exchange 落 SQLite（大正文溢出到按 hash 去重的 blob 桶），文本正文建 trigram 全文索引，支持任意子串与中文搜索；删除退化为单条 SQL 事务，从数小时降到毫秒级且期间不再停摆录制。新增大 body 流式下载与 `traffic_search` 全文参数；旧文件树数据免迁移，仍可读、可搜、可删。

### 任务与资产

#### 新增的功能

- 创建任务新增「资产覆盖度功能」开关（默认开）：关闭后不计算与展示覆盖度、态势图只显示资产、不自动累积 `task_scope`，相关工具从 Planner / 主 Agent 剔除；企业关联不受此开关影响。
- `insert_assets` 每条资产新增 `related` 标记（默认 `true`）：仅在开启覆盖度时生效，`false` 只入共享资产库、不计入本任务覆盖度（如顺带发现的旁站或无关资产）。
- 企业范围和任务测试资产统一支持域名、URL、IP、CIDR、ICP 与关键词文本识别；域名/IP 可创建或复用全局资产，CIDR/ICP/关键词保留为任务范围上下文。

### 构建

- `build.sh --release` 支持一次构建 Linux amd64/arm64、macOS amd64/arm64 和 Windows amd64，并生成带 `skills/`、配置示例和 README 的 zip 发布包。
- 使用 Go linker 去除调试信息并生成 zip 发布包；UPX 改为显式可选，避免其自解压 ELF 在部分 Linux 环境启动时发生段错误。
- Release Workflow 对 Linux amd64 二进制执行启动冒烟测试，并随发布包提供 `SHA256SUMS`。

### 贡献者

- [@neouks](https://github.com/neouks)

## [0.3.2] - 2026-08-20

### Added

- 新建任务支持关联多个已有任务，实时、只读继承直接来源任务的事实、漏洞、已完成意图、资产范围和黑板上下文；新任务仍使用独立的执行队列、工作目录和会话历史。
- 任务支持有序 LLM 配置链。明确识别到供应商额度不足时自动切换到下一配置，并持久化当前配置、耗尽状态和结构化审计活动。
- 运行中和暂停任务支持编辑 LLM 配置链、调整顺序及手动切换当前配置；自动切换、手动切换和全链耗尽会在任务详情页提示。
- 运行中的 Worker 支持暂停、恢复和取消。暂停保留黑板数据，取消会在 Worker 停止写入后事务性清理该意图及其直接产出的事实、漏洞和执行记录。
- 删除任务可选择同时清理关联资产、流量、漏洞和任务落地文件，并增加删除屏障、并发保护和可审计的删除统计。
- 增加可选的任务并发上限；达到上限的新任务按 FIFO 排队，并在运行槽位释放后自动启动。
- 增加任务资产分页、公司资产分页、任务分类统计及分页意图 Mock 契约。
- 增加 `build.sh` 单二进制构建脚本，支持静态前端导出、资源嵌入、跨平台目标和构建版本注入。

### Changed

- 任务级显式 LLM 配置链与现有全局 LLM Pool 并存；显式链继续采用严格的额度故障转移语义，无显式链时沿用 Agent 绑定和全局配置规则。
- 主 Agent 输入框支持自动增长的多行输入，`Enter` 发送、`Shift+Enter` 换行，并避免中文输入法组合态误发送。
- Planner、Worker 和主 Agent 共享任务级 LLM runtime；任务链使用候选模型中最小上下文窗口作为安全压缩阈值。
- 任务详情页按真实 LLM 调用状态展示运行、空闲和暂停状态；来源任务的事实、漏洞、意图、资产引用和图谱节点统一标记来源并保持只读。
- Agent 预览、任务报告和相关详情视图统一使用共享 Markdown 渲染组件。
- LLM 模型配置采用卡片和抽屉交互，模型列表在抽屉内支持独立滚动。
- 任务暂停不再拦截主 Agent 对话：主 Agent 编排会话独立于任务暂停，暂停中仍可继续发送新消息（暂停只终止当前进行中的那一轮）。
- Worker 单次 run 的墙钟默认时长由 600 秒调整为 1200 秒。

### Fixed

- 移除主 Agent 控制台的乐观回显，改为纯服务端数据渲染，修复暂停或发送失败等场景下消息错乱、串入其他会话内容的问题。
- 打开主 Agent 会话默认滚动到底并完整显示最后一条回复：最后一条回复的完整内容懒加载展开后自动贴底，不再被顶出屏幕。
- 修复暂停任务后主 Agent 会话仍继续运行，以及编排 Agent 暂停任务时未同步停止主 Agent 的问题。
- 修复任务完成、Planner、Worker 或主 Agent 实际运行时，任务状态徽标与操作按钮状态不同步的问题。
- 修复 Worker 取消、任务删除和并发写入之间可能产生迟到黑板写入或残留文件的问题。
- 修复 Markdown 预览失效、删除确认长文本溢出、移动端宽度和部分任务详情按钮未对齐的问题。
- 为所有 Agent 取消路径增加具名终止原因，活动详情可显示取消方、终态、运行轮数、耗时、Token 使用量和未返回的工具调用。
- 修复后端关闭时父 context 可能抢先覆盖具名 `shutdown` 原因的竞态，以及中文活动摘要按字节截断导致乱码的问题。
- 修复带部分流式输出的取消事件丢失真实终止原因的问题，同时保留取消前已生成的内容。

### 贡献者

- [@Autumn-27](https://github.com/Autumn-27)
- [@neouks](https://github.com/neouks)

[Unreleased]: https://github.com/Autumn-27/ARTEX/compare/v0.3.10...HEAD
[0.3.10]: https://github.com/Autumn-27/ARTEX/compare/v0.3.9...v0.3.10
[0.3.9]: https://github.com/Autumn-27/ARTEX/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/Autumn-27/ARTEX/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/Autumn-27/ARTEX/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/Autumn-27/ARTEX/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/Autumn-27/ARTEX/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/Autumn-27/ARTEX/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/Autumn-27/ARTEX/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Autumn-27/ARTEX/compare/v0.3.1...v0.3.2
