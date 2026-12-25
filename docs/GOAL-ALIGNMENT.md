# ARTEX 目标偏移治理（v0.3.43-vulnhub.20）

> 方案依据：TSF 工作区《ARTEX目标偏移治理方案-2026-12-26》《ARTEX任务偏移目标原因核查-2026-12-26》。
> 目标：把「任务目标/范围」从提示词自律升级为**机器可执行的硬约束 + 可验证的验收 + 可观测的度量**，切断「发现→侧枝→新意图→再发现」的偏移正反馈。

## 1. 一句话行为

- **任务边界**：`task_scope.boundary=true` 的行是任务的**授权边界**；工具层（`ARTEX_TASK_BOUNDARY_DENIED`）+ 录制代理 egress 双闸拦截边界外目标。该硬闸**独立于** `vulnhub.scopeGuard`（现网 scopeGuard=false 也生效）。
- **边界只由人工/目标拆解器定义**：goals 拆解器（`goals`）、测试资产页/任务范围手工新增（`manual`）、关联企业（`company`）、主 agent 经人对话（`human`）。**planner 没有 `add_task_scope`/`add_company_scope`**；worker 自动发现只进覆盖度（`auto,boundary=false`）。
- **意图必须挂目标**：有 goal 的任务 `add_intent` 必填 `goal_id`（本任务 open/met 目标）。
- **意图预算**：total 24 / per-goal 8（可调、0=关）；用尽且无 open/running 意图 → 任务自动 `paused`（`pause_reason=intent_budget_exhausted`），人工决定继续/加预算/结束。
- **结构化去重**：同 goal + 相同/子集锚点 + open/running/recent done → 拒绝并返回既有 id；仅当带该意图结束之后新产出的 fact/finding 作 parent 才可重派。
- **验收有结构**：`prove_goal` 的 evidence 必须来自 `goal_id==该 goal` 的意图（经 `yields` 边）；旧数据来源意图无 goal_id → warn 放行。`goal_met` 有 open goal 时拒绝。目标可被主 agent（人）`supersede_goal(goal_id, reason)` 废弃。
- **worker 侧枝纪律**：只做领到的这一条意图（边界内）；侧枝只允许 `record_fact(lead:true)` 交 planner；不得主动验证侧枝或扩大边界。

## 2. 数据模型

| 变更 | 说明 |
|---|---|
| `task_scope.boundary BOOLEAN NOT NULL DEFAULT FALSE` | TRUE=授权边界；FALSE=仅覆盖度分母；索引 `idx_ts_task_boundary(task_id,boundary)` |
| `task_scope.source` CHECK | 扩展为 `auto/agent/manual/goals/human/planner/company`（旧库内联约束按定义重建，幂等） |
| 旧数据回填（一次性） | `UPDATE task_scope SET boundary=TRUE WHERE boundary=FALSE AND source IN ('manual','company','agent')`；由 `settings.task_boundary_backfill_v1` 守卫，之后新写入的 agent/auto 行不会被误提升 |
| `uq_task_scope_v2` 冲突语义 | `ON CONFLICT DO UPDATE`：`boundary = old OR new`，新行为 boundary=true 时更新 source/reason（不会吞掉边界升级）；`RETURNING (xmax=0)` 保持 inserted 语义 |
| `exploration_nodes.goal_id BIGINT` | 仅 intent 写入；索引 `idx_expnodes_goal(exploration_id,kind,goal_id)`；旧数据 NULL |
| `ck_node_state` | goal 状态新增 `superseded`（每次启动幂等重建约束） |
| goal payload（additive） | `acceptance`（可量化验收标准）、`source`（decomposer/human）、`fallback`（bool，原文回退）、`superseded_reason/superseded_at` |
| 意图计数 | 一律**排除** `state='deleted'`（软删除归还预算） |

无编号迁移：上述变更全部写入 `db/schema.sql`，每次启动幂等执行（DDL + 一次性回填由 settings 标记守卫）。

## 3. 边界硬闸

### 3.1 解析（`server/task_boundary.go`）
- `taskID → ListTaskScope(taskID)` 取 `boundary=true` 行：
  - `root_domain`/`subdomain` → domain 条目（domain 规则允许其子域）
  - `ip`/`cidr` → net 条目
  - `company` → 企业 `company_scope` 的 domain/ip/cidr；icp/keyword 仅作展示 notes
  - `icp`/`keyword` → 仅展示（不能硬匹配文本），**不参与硬匹配**；只有 notes 无匹配项时硬闸不启用（fail-open 并在 summary 标注）
- 3 秒缓存（`taskBoundaryFor`），`taskScopeAdd/Delete` 与 `task_boundary_guard` 设置变更时立即失效。
- 状态：`enforced`（有匹配项，硬闸生效）/ `unset`（未设定，仅告警）/ `off`（开关关闭）。

### 3.2 工具层（`guard/task_boundary.go` + `guard/guard.go`）
- `guard.TaskBoundaryResolver(ctx) (*TargetPolicy, bool)` 由 server 注入，闭包用 `agent.RunInfoFrom(ctx).TaskID` 取任务。
- `guard.preToolUse` 在现有全局 `CheckTool` **之前**调用 `CheckTaskBoundary(policy, tool, input)`；违规 → `ARTEX_TASK_BOUNDARY_DENIED`，消息含：越界目标、本次识别目标、本任务允许清单摘要、"操作员在任务页确认后添加（人工动作，可审计）"、"请勿绕过"。
- 与全局项目策略**取交集**：两者都定义时都必须通过；边界未定义 → 回落旧逻辑。
- 审计：沿用 guard audit（`block` + reason 含错误码 + command）；`Guard.BoundaryDenialCount()` 供 DTO `boundary_denials`。
- 无边界任务：`[task-boundary] task=N boundary unset → task-level guard inactive` 每任务记一次日志；overview/DTO 标 `unset`。

### 3.3 egress 第二道闸（`server/egress_blacklist.go`）
- `checkTaskEgressBlacklist` 在 block/allow 规则**之前**、**独立于 block 规则存在与否**判定：有边界且 `rawHost` 不在内 → 返回 `task #N target boundary: host not in task boundary`。
- 覆盖范围内：经录制代理的 HTTP(S) 出站。**TUN 透明网关本轮不覆盖**（`loadTaskEgressRules` 仍只支持 block 规则）——边界强制以「工具层 + 录制代理」为准。
- loopback/unspecified 始终放行（同 TargetPolicy 语义）。

## 4. 意图预算与去重

- 设置（`/api/settings` 可读写，env 覆盖优先）：

| setting | env | 默认 | 说明 |
|---|---|---|---|
| `task_boundary_guard` | `ARTEX_TASK_BOUNDARY_GUARD` | `true` | `0/false` 关任务边界硬闸（回旧行为） |
| `task_intent_budget_default` | `ARTEX_TASK_INTENT_BUDGET_DEFAULT` | `24` | 每任务意图总数上限；0=关 |
| `task_intent_budget_per_goal` | `ARTEX_TASK_INTENT_BUDGET_PER_GOAL` | `8` | 每 goal 意图数上限；0=关 |

- `addOneIntent` 顺序：目标校验（goal 存在性/状态）→ 锚点校验 → 去重 → 预算 → 落库。预算拒绝文案含 used/total 与"由操作员决定：继续/加预算/结束"。
- 去重候选：同 `goal_id` 的 open/running/paused 全部 + 最新 12 条已结束（done/blocked/exhausted/stopped）。锚点规则：新锚点集合 == 既有集合，或为既有集合的子集（空集只与空集相等）。
  - open/running/paused → 直接拒绝（错误含既有 intent id）。
  - 已结束 → 仅当 `parents` 中至少一个节点 `created_at > 该意图 completed_at` 才放行；否则拒绝并给出既有 id 与结束时间。
- 预算用尽暂停（`server/engine.go` plannerLoop）：`agent.IntentBudgetExhaustedFor && !HasActiveIntent` → `pauseTaskIntentBudgetExhausted` → `Engine.Pause(AbortPausedByIntentBudget)` + `ApplyTaskPauseOriginReason("intent_budget_exhausted")` + activity "意图预算已用尽，任务已暂停。人工决定：继续（提高…后恢复）/ 加预算 / 结束任务。"。恢复走既有控制端点（提高预算后 resume）。"预算用尽" = 总预算达限 **或** 所有 open goal 的 per-goal 预算均已用尽（即使 total 还有余量，避免 per-goal 饱和后空转）。
- overview 注入：`intent_budget{total,used,remaining,per_goal:[{goal_id,used,remaining}]}`。

## 5. Prompt 关键句

- planner 硬底线：「仅在意图预算内（remaining>0，且该 goal 的 per_goal remaining>0）且存在与 open goal 直接相关、未被覆盖的新方向时，才必须补一条意图（goal_id 必填）；预算用尽或无正当新方向 → 不派，输出总结；此时 0 意图是正常结果。」
- planner：「深度优先于覆盖度（仅限任务目标边界内、指向 open goal）」「路线择优、不过早收敛（仅限任务目标边界内、指向 open goal）」「不得为边界外/无 goal 归属的资产开意图」；无"该派就派/别把 0 意图当偷懒的默认"。
- planner 心跳 lead：「本轮是定时巡检：只复核在跑意图与目标；无新事实或预算用尽时可不派新意图（0 意图正常）」；0 意图不再被要求"必须产出"。
- worker system 顶部（代码自有）：`【本任务目标】…【授权边界（硬）】…`；worker prompt：删除"发散是好事"，改为「可联想，但侧枝只允许用 record_fact(lead:true) 记一条 lead…不得动手验证/扩展侧枝，不得为侧枝新建目标或扩大范围」「只在任务目标边界内操作」。
- goals 拆解器：每个 goal 必须带 `acceptance`（可量化验收条件）；缺失的 goal 对拆解器拒绝落库（`set_goals` 校验 `worker=="goals"`）。主 agent 人工补目标 acceptance 可选但建议。
- 存量库：一次性 `reseedBuiltinPromptOnceV20` 将上述四个内置 prompt 追加为新默认版本（旧版本仍在历史中；flags 见 CHANGELOG）。

## 6. 验收与目标生命周期

- `prove_goal(goal_id, evidence_id, reason)`：
  1. 沿 `exploration_edges(rel='yields', dst_id=evidence)` 找来源意图；
  2. 任一来源意图 `goal_id == goal_id` → 通过；
  3. 无来源意图 / 来源意图 `goal_id=0`（旧数据）→ **warn 放行**（返回文案含"警告…已降级放行"）；
  4. 来源意图都属于其它 goal → 拒绝并列出 `意图 #x（goal #y）`，提示用 `add_intent(goal_id=...)` 取证。
- `goal_met`：存在 open goal → 拒绝并提示 "请用 prove_goal 逐个证明"；不适用目标须由操作员经主 agent `supersede_goal` 废弃。默认 `defaultUnbound` 不变。
- `supersede_goal(goal_id, reason)`（仅 MainAgentTools）：仅 open 目标；reason 必填；state→superseded，payload 记 `superseded_reason/superseded_at`，写一条 mainagent activity 审计；`POST /api/tasks/{id}/goals/{gid}/supersede`（UI）。
- auto-done：`goalsResolvedForDone` = 所有 goal ∈ {met,superseded} 且至少 1 met。触发点：`prove_goal`、`supersede_goal`（tool+HTTP）、planner 轮末兜底（覆盖 supersede 后由 notify 唤醒的轮次）。
- `fallback`：LLM 目标拆解无产出时 server 用原始 goal 回退 → payload `{fallback:true, source:"human"}`；UI 标黄"未拆解（原文目标）→ 建议人工确认验收标准"。

## 7. 可观测

- `graph_overview` 新增：`intent_budget`、`goals[].acceptance/source/fallback/intents{open,running,done}`、`lead_facts`（≤10，普通 `recent_facts` 排除 lead）、`boundary{status,summary,entries}`、`boundary_denials`、`intents_without_goal`。
- `TaskDTO`（additive）：`intent_budget`、`intents_total`、`intents_without_goal`、`boundary_denials`、`lead_facts`、`budget_remaining`、`boundary_status`、`boundary_summary`、`boundary_entries`。
- `GoalDTO`：`acceptance`、`source`、`fallback`、`superseded_reason`、`intents{open,running,done}`。
- Web：任务页头边界徽标（enforced/unset/off + tooltip 清单 + 拦截计数）、意图预算条（≥80% 黄；用尽横幅 + `intent_budget_exhausted` 暂停原因文案）、目标区 acceptance（缺失提示）/fallback/意图计数/superseded（「废弃目标」按钮 + 理由 prompt）、范围行 boundary 徽标。
- 漂移度量：`intents_without_goal`（有 goal 任务应为 0）、`boundary_denials` 突增 → 模型仍在尝试越界、`lead_facts` 计数。

## 8. 开关 / 兼容 / 回滚

- `task_boundary_guard=false` 或 `ARTEX_TASK_BOUNDARY_GUARD=0` → 任务边界硬闸关闭（工具层+egress 都不拦；overview `boundary.status=off`）。既有全局 `vulnhub.scopeGuard` 行为不变。
- 无 boundary 行旧任务：不拦（legacy），日志/DTO/overview 标 `unset`。
- 旧意图无 `goal_id`：不参与新预算的 per-goal（只计 total）；`prove_goal` 对其证据降级 warn 放行；新建意图必须有 goal（有 goal 任务）。
- 旧 goal 无 `acceptance`：UI 显示"未定义验收标准"；`prove_goal` 文案提示按文本核验。
- 无破坏性 API 变更；`client/vulnhub` 平台契约零改动。

## 9. 已知限制（诚实声明）

1. **TUN 网关未覆盖**任务边界（仅工具层 + 录制代理）。
2. **icp/keyword** 无法按目标文本硬匹配 → 只展示；仅含这类边界行的任务硬闸不启用。
3. **无边界旧任务**仅告警不阻断（兼容旧任务）。
4. 任务级 `intent_budget` 覆盖列本轮未做（只有全局 settings/env）。
5. guard 目标抽取是文本启发式（同既有 RoE）：抽取不到目标时放行；由 egress 第二道闸兜底经代理的请求。
6. `boundary_denials` 来自内存 guard audit 环（重启清零，上限 2000 条审计窗口）。

## 10. 验收对照（DoD 摘要）

- 边界内/外/无边界/flag 关：`guard/task_boundary_test.go`
- 边界来源归属 & planner 无扩权：`agent/goal_alignment_test.go`（工具集）、DB 用例 `agent/goal_alignment_db_test.go`
- add_intent goal_id/预算/去重、prove_goal 结构校验、goal_met/supersede/auto-done、overview：`agent/goal_alignment_db_test.go`
- 缓存/egress/回填/DTO：`server/task_boundary_db_test.go`（缺 `ARTEX_PG_DSN` 自动 skip）
- 构建：`GOTOOLCHAIN=go1.26.10 go build ./...`；Web：`cd web && npx next build --webpack`（或 `npm run build`）
