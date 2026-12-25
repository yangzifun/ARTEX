# ARTEX → 峰巢（VulnHub）客户端 · 实现与使用说明

> **基线**：上游 ARTEX **v0.3.43**（commit `04ecb98f`，2026-12-23 获取）＋本仓 VulnHub 改造（`git log` 中 `feat(vulnhub)` 提交；基线 tag `upstream-v0.3.43`）。
> 本说明对应 `client/vulnhub`、`config.Vulnhub`、`vulnhub_submissions` 与 `POST /api/exploration/findings/{id}/vulnhub/submit`；上游 0.3.43 既有功能与安全修复保留。

本文件对应 `client/vulnhub`、`config.Vulnhub`、`vulnhub_submissions` 和
`POST /api/exploration/findings/{id}/vulnhub/submit` 的实现。目标是把 ARTEX 的
finding 作为初测漏洞提交到当前峰巢 API，并保留 externalId 幂等、门禁、
证据上传、复测/工单/批量/攻击链 SDK 能力。

## 1. 边界与纠偏

- **记录器不是 `report/findings.go`**（该文件只负责 Markdown/CSV 导出）。
  实际落库是 `evidence.Store.Record` → `db.RecordFindingTx`。
  自动提交的挂载点是 `server/vulnhub_auto.go` 的 `FindingRecorder` 包装器
  （`server/task_llm.go` 的 5 处 `SetFindingRecorder` 已改为 `s.findingRecorder()`）
  以及 `update_finding_report` 保存成功后（`server/orchestration.go`）。
- 当前平台 API 不再持久化 `verification`。ARTEX 只在本地计算
  `reproduced / evidenced / inferred / unverified`，并通过 **`X-ARTEX-Verification`**
  请求头发送，供平台监控；**不写入 push JSON**。
- 本次没有改 `report/findings.go`，没有改 `/mcp`，没有改找前台 UI（前端面板留作后续）。
- 初测提交（`POST .../vulnhub/submit`）是完整 P0 闭环；bulk/retest/chain/ticket
  的 **SDK 与纯函数已实现**，但尚未新增对应的 ARTEX HTTP 端点（见 §11）。

## 2. 配置

`config.json` 顶层新增 `vulnhub` 块（示例见 `config.example.json` 的
`_example_vulnhub`）；环境变量优先于文件：

| 字段 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `baseUrl` | `ARTEX_VULNHUB_BASE_URL` | — | 建议写成 `https://host/api/v1`；缺少 `/api/v1` 会自动补 |
| `apiKey` | `ARTEX_VULNHUB_API_KEY` | — | `vh_at_…` 服务密钥（峰巢 API 管理签发）；不会回显/入日志/入 payload |
| `projectIds` | `ARTEX_VULNHUB_PROJECT_IDS`（逗号） | — | 允许提交的项目白名单；不填时不做本地白名单校验 |
| `defaultProjectId` | `ARTEX_VULNHUB_DEFAULT_PROJECT_ID` | — | 多项目时用于手动/自动提交；必须在 `projectIds` 内 |
| `instanceId` | `ARTEX_VULNHUB_INSTANCE_ID` | `default` | externalId 中的稳定实例段（会 sanitize） |
| `autoSubmit` | `ARTEX_VULNHUB_AUTO_SUBMIT` | `false` | 开启后，finding 入库/报告更新后自动尝试提交 |
| `blockNewInRetest` | `ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST` | `false`（v19 起） | 项目 phase=`retest` 时，无平台映射的新 finding 本地硬拦；平台 D26 已放宽，默认放行，显式 `true` 才收紧 |
| `timeoutSeconds` | `ARTEX_VULNHUB_TIMEOUT_SECONDS` | `30` | HTTP 客户端超时（≤600） |
| `authHeader` | `ARTEX_VULNHUB_AUTH_HEADER` | `x-api-token` | 也可设 `X-ARTEX-Key`；`bearer` → `Authorization: Bearer` |
| `bulkAsync` | `ARTEX_VULNHUB_BULK_ASYNC` | `false` | 保留开关；当前单条提交为主路径 |
| `proxy` | `ARTEX_VULNHUB_PROXY` | 空=直连 | 显式出站代理（http/https/socks5/socks5h，可带账密）；**不继承环境 HTTP(S)_PROXY**（v19，见 §16.1） |

`config.LoadVulnhub()` 做 env 覆盖、默认值、URL 规范化与校验；`baseUrl` 必须
是 http/https 绝对地址，不能带 query/fragment/userinfo。`projectIds` 会自动去重；
只填 `defaultProjectId` 时会自动加入项目列表。未配置 `baseUrl`+`apiKey` 时
`LoadVulnhub` 不报错，接口返回 `configured:false`；只配一半则报错。

服务端状态接口只返回 `api_key_hint`（末 4 位），不返回明文 key。

## 3. 新增/修改的文件

新增：

```
client/vulnhub/client.go        HTTP 核心、重试、错误解析/脱敏、重定向拒绝
client/vulnhub/api.go           ValidateVuln/PushVuln/UploadEvidence/GetVuln/ListVulns/
                                GetProject/Status/Heartbeat/PushChain/Bulk*/Retest*/Ticket*
client/vulnhub/types.go         请求/响应类型
client/vulnhub/errors.go        APIError、IsRevoked/IsProjectDenied/IsTicketCallbackRequired
client/vulnhub/gate.go          EvaluateGate（镜像当前 10 要素/类型 proof）
client/vulnhub/verification.go  MapVerification
client/vulnhub/mapping.go       BuildVulnSubmission / BuildExternalID / VulnTypeOf / BuildProofs / HashSubmission
client/vulnhub/ticket.go        BuildTicketCallback
client/vulnhub/retest.go        BuildRetestPayload / EvaluateRetestGate / BuildRetestProofs / BuildChainInput
config/vulnhub.go               config.Vulnhub + LoadVulnhub + 校验
db/vulnhub.go                   vulnhub_submissions/events/halt 存取
server/vulnhub.go               FindingView 构建、提交状态机、错误映射
server/vulnhub_api.go           鉴权路由与 status/test/halt-clear
server/vulnhub_auto.go          可选自动提交与 FindingRecorder 包装器
docs/VULNHUB-CLIENT.md          本文件
```

修改：`config/config.go`（Config 增 `Vulnhub`）、`config.example.json`、
`db/schema.sql`（追加 `vulnhub_submissions`、`vulnhub_submission_events`）、
`server/server.go`（注册 5 个路由）、`server/task_llm.go`（recorder 包装器）、
`server/orchestration.go`（报告更新后触发自动重试）。

## 4. 手动提交 API（P0）

全部位于既有 `/api/*` JWT 鉴权后；不走 `/mcp` 的 Bearer token。

### `POST /api/exploration/findings/{id}/vulnhub/submit`

body：`{ "projectId": "可选", "force": false }`

流程：

1. 取 finding（含 report）、资产、流量绑定及 request/response 正文（从 evidence
   store 读取；单侧正文最多 8 MiB，超出截断并 warning）、报告截图（复用
   `prepareFindingExportReport` 的安全解析，文件来自 task/session 的
   `findings/screenshots`）。
2. 纯函数构建 `PushVulnInput` + `GateInput` + `Verification`；`Policy`：
   - `false_positive / ignored / duplicate` 处置状态 → 409 `FINDING_NOT_SUBMITTABLE`。
3. **本地门禁**（`EvaluateGate`）：不通过 → **422** `{code:"LOCAL_GATE_FAILED", missing[], warnings[]}`，
   **零远端调用**（连 GetProject 都不打）；状态写 `blocked`。
4. 读项目 `GET /projects/:id`（只读）：
   - phase 不是 `first_test`/`retest`（`not_started/in_progress/delivered/archived`）→
     **409 `PROJECT_TSF_LOCKED`**；
   - phase=`retest` 且没有既有平台映射（`platform_vuln_id` 为空）且
     `blockNewInRetest=true` → **409 `RETEST_NEW_VULN_FORBIDDEN`**（零写）；
   - 已有映射（含 `state=failed` 但 `platform_vuln_id` 非空）→ 允许补料/更新；
   - phase 为空 → 允许并 warning。
5. 上传证据：`BuildProofs` 优先截图；无截图时回退 `finding.evidence` 文本 /
   report Markdown / 首条 HTTP 流量；每份 `POST /projects/:id/evidences` 拿 `id`。
6. `POST /projects/:id/vulns`（`evidenceIds` 已带上；`X-ARTEX-Verification` 头）。
7. 校验响应 `externalId`：非空且 ≠ 请求值 → `state=conflict`、**409 `EXTERNAL_ID_CONFLICT`**；
   响应无 `id` → 502。
8. 成功 → `state=submitted`，保存 `platform_vuln_id`（平台 id）、`platform_code`（R-xx）、
   receipt、时间；返回 200：

```json
{"ok":true,"submission":{...},"idempotent":false,"verification":"reproduced",
 "platform_vuln_id":"...","platform_code":"R-01","warnings":[]}
```

**幂等重放**：若同一 finding+project 已有 `submitted` 记录，且
`PayloadHash`（payload + verification + proof sha256，**不含 evidenceIds**）
和 externalId 未变，直接返回既有记录，**零远端请求**（`idempotent:true`）。
`force:true` 仅跳过该短路、重新提交；**永不放宽门禁**。平台对同一 externalId
的 create/upsert 返回 `dedup: created|updated|unchanged` 与 `idempotent`。

**错误映射**：

| 场景 | ARTEX HTTP | code |
|---|---|---|
| 本地门禁 | 422 | `LOCAL_GATE_FAILED`（带 missing[]） |
| 项目 phase 非 first_test/retest | 409 | `PROJECT_TSF_LOCKED` |
| 复测期新发现 | 409 | `RETEST_NEW_VULN_FORBIDDEN` |
| 项目不在 projectIds | 403 | `ARTEX_PROJECT_DENIED` |
| 活跃工单（平台 409） | 409 | `TICKET_CALLBACK_REQUIRED`，带 `ticket_id`/`callback_url`；不循环重推 |
| 平台 400 带 missing | 422 | 平台 code（通常 `VULN_ELEMENTS_MISSING`）+ missing |
| 平台 403 | 403 | 平台 code / `ARTEX_PROJECT_DENIED` |
| 平台 401（含 `ARTEX_KEY_REVOKED`） | 502 | 平台 code；`halted:true`，并持久化熔断 |
| 平台 5xx/网络 | 502 | 平台 code 或 `VULNHUB_UPSTREAM_ERROR` |

401 熔断：`settings` 表写 `vulnhub_halted_code/_message/_at/_key_hash`；
后续手动/自动提交在远端调用前返回 409 `VULNHUB_HALTED`。更换 API key（hash 变化）
会自动清掉旧熔断；也可调用 `POST /api/vulnhub/halt/clear`，或 `POST /api/vulnhub/test`
成功后清除。

### `GET /api/exploration/findings/{id}/vulnhub`

返回 `{submission, events[≤30], configured, auto_submit, default_project_id}`。
`submission` 为 `vulnhub_submissions` 行（含 `gate/payload/receipt`，不含 key）；
`events` 为追加写审计。

### `GET /api/vulnhub/status`

返回 `configured, base_url, api_key_hint, project_ids, default_project_id, instance_id,
auto_submit, block_new_in_retest, bulk_async, timeout_seconds, halted, halt, counts`。
**不返回 apiKey**。`counts` 为按状态聚合（total/submitted/blocked/failed/conflict/halted）。

### `POST /api/vulnhub/test`

body `{projectId?}`。调用 `GET /auth/me` 验证凭据，再按需 `GET /projects/:id`
返回项目 `status/phase`；401 会写 halt；成功会清除旧 halt。

### `POST /api/vulnhub/halt/clear`

清除持久化熔断（操作员确认后使用）。

## 5. 自动提交

`autoSubmit` 默认 **false**。开启后的触发点：

1. `vulnhubFindingRecorder.Record` 成功落库 finding 之后（`server/vulnhub_auto.go`）；
2. `update_finding_report` 成功保存报告之后（`server/orchestration.go`）。

触发只调度 goroutine（`s.ctx` 3 分钟超时），**不阻塞** finding 入库或报告保存；
错误只记日志，不改变上游结果。门禁未通过时记录 `blocked`，报告/证据更新后再次
触发即可重评（`PayloadHash` 变化才会继续；门禁失败不会产生远端写）。
多项目且没有 `defaultProjectId` 时自动路径跳过并记日志。

自动路径没有任何“绕过”：同样走门禁、phase、D26、上传、externalId 校验与熔断。

## 6. 门禁（本地镜像，平台仍是最终权威）

当前平台 `validateVulnCompleteness`（VulnHub `vuln-quality.ts` / `vuln-proof.ts`）的
必填要素与本实现：

1. `title` ≥4（≤300）
2. `severity` ∈ critical/high/medium/low/info
3. `location` ≥2
4. `description` ≥20
5. `reproduction` ≥10
6. `remediation` ≥10
7. **补充证据** `evidenceIds ≥1`（本地按“可上传的 proof 计划数”判定）
8. **类型主证明**：
   - `http`：≥1 条成对 testCases（request/response 各 ≥20 字符）或
     accessProof ≥60 且含观测信号，或 reproduction 含完整 HTTP 请求+响应
   - `command`：复现含命令+输出（≥60 字符），或 evidenceCount≥1 且 reproduction≥40
   - `config`：复现/描述写明配置项与当前值（≥20 字符），或 evidenceCount≥1
   - `generic`：evidenceCount≥1 或 reproduction≥40

缺项 key 与平台对齐：http → `pocPackets`，其他 → `proof`；基础项为
`title/severity/location/description/reproduction/remediation/evidence`。
`warnings`（描述偏短、复现缺可执行信号等）不阻断；`CVSS`/`tags` 等当前未映射，
不产生提示。

**`vulnType` 映射**：`VulnTypeOf(vulnclass + " " + title)` 识别中英文常见词
（SQL 注入→injection、XSS→xss、命令执行→rce、越权/IDOR→auth、任意文件读取→fileread、
弱口令→weakpwd、配置→misconfig 等 27 类）；无法确定时返回空并从 payload 省略，
由平台按 `other` 处理，**不把自由文本直接当枚举发送**。

**截图不是硬门禁**（与平台一致）；但 `evidenceIds≥1` 是硬门禁。`BuildProofs` 会
在无截图时上传 evidence 文本 / report / 首条流量作为补充证据，确保满足。

## 7. verification 映射（仅监控）

ARTEX finding 没有 `confidence` 字段；`verification` 按证据形态计算：

| 值 | 条件 |
|---|---|
| `reproduced` | 存在 role ∈ {proof, verification} 的流量绑定，request 与 response 均 ≥20 字符 |
| `evidenced` | 不满足 reproduced，但至少有流量绑定 / 报告截图 / 非空 evidence 文本 |
| `inferred` | 仅有 summary 或 report 文本 |
| `unverified` | 都没有 |

发送位置：`X-ARTEX-Verification` 请求头（`ValidateVuln`、`PushVuln` 可带）。
`PushVulnInput` 没有 `verification` JSON 字段；数据库
`vulnhub_submissions.verification` 记录本地判定供审计。

## 8. externalId 与冲突

- 公式：`artex:{sanitizedInstanceId}:finding:{findingID}`；`instanceId` 默认 `default`；
  非法字符替换为 `-`；超过 48 字符的实例段替换为 sha256 前 12 位；总长 ≤200。
- 首次保存后 **永不漂移**：后续提交若配置的 instanceId 改变，仍复用
  `vulnhub_submissions.external_id`。
- 响应 `externalId` 非空且与请求不一致 → `state=conflict` + 409 `EXTERNAL_ID_CONFLICT`，
  不会覆盖平台记录。
- 重试/编辑/重新生成报告只改变 payload hash，不改变 externalId；平台按 externalId
  幂等 upsert。

## 9. 持久化

`db/schema.sql` 追加（幂等，启动时由 `db.Open` 执行）：

- `vulnhub_submissions`：`finding_id, case_id, project_id, external_id,
  platform_vuln_id, platform_code, state(blocked|submitting|submitted|failed|conflict|halted),
  verification, gate jsonb, payload jsonb, payload_hash, receipt jsonb, attempts,
  last_error_code, last_error, submitted_at, created_at, updated_at`；
  `UNIQUE(project_id, external_id)`、`UNIQUE(finding_id, project_id)`；
  **不建 finding 外键**：删 finding 后仍保留平台映射/审计。
- `vulnhub_submission_events`：追加写审计（`gate_failed`, `submitting`, `submitted`,
  `push_failed`, `platform_rejected`, `ticket_callback_required`, `halted`,
  `external_id_conflict`, `phase_locked`, `retest_new_finding_blocked` 等）。
- 熔断状态存 `settings`（`vulnhub_halted_*`），与其它运行时设置共用。

## 10. SDK 方法（`client/vulnhub`）

所有方法接受 `ctx`；`...CallOption` 目前支持 `WithVerification`（写 header）。

| 方法 | HTTP |
|---|---|
| `PushVuln(ctx, projectID, in, opts...)` | `POST /projects/:id/vulns` |
| `UploadEvidence(ctx, projectID, EvidenceUpload)` | `POST /projects/:id/evidences`（JSON base64） |
| `GetVuln` / `GetVulnDetail` / `ListVulns` | `GET /vulns/:id` / `GET /projects/:id/vulns` |
| `GetProject` / `ListProjects` / `Heartbeat` / `Status` | `GET /projects/:id` / `GET /projects` / `POST /artex/heartbeat`（Status 复用心跳映射 actor） |
| `PushVulnBulkAsync(opts...)` / `GetJob` / `RetryJob` | `POST .../vulns/bulk-async`、`GET .../bulk-async/:jobId`、`POST .../retry` |
| `ListRetestPending` | `GET /projects/:id/vulns?flowState=retest_pending` |
| `GetInitialSnapshot` | `GET /vulns/:id/initial-snapshot`（404→`ErrNotFound`） |
| `ListRetests` | `GET /vulns/:id/retests`（只读；**写复测走 CallbackTicket 的 retest 成员**，v19） |
| `ListTicketsFiltered` / `GetTicketDetail` / `CallbackTicket` | `GET /report-tickets`、`GET /report-tickets/:id`、`POST /report-tickets/:id/callback` |
| `ListChains` / `GetChain` | `GET /projects/:id/chains`、`GET /chains/:id`（只读 pull） |
| `ListEvidences` / `GetEvidence` / `ListVulnEvidences` / `GetEvidenceTarget` | 证据元数据只读 |

> v19 删除的越子集/死 SDK：`ValidateVuln`、`PushChain`、`UpdateChain`、`UpdateChainStatus`、`ValidateChain`、`PushRetest`（直推）、`ReplyTicket`、`UpdateTicketStatus`、旧 `ListTickets`/`GetTicket`、`AttachEvidence`、`SignedEvidenceURLs`、`UpdateEvidence`（caption）、`BuildRetestProofs`、`BuildChainInput`。详见 §16.7。

HTTP 细节：

- 默认 `x-api-token: <key>`；`Options.AuthHeader="X-ARTEX-Key"` 可切换；`bearer` 走 Authorization。
- 客户端级 timeout（默认 30s）、响应体上限（16 MiB）、**拒绝重定向**（`CheckRedirect`
  返回 `ErrUseLastResponse`，3xx 视为错误，防凭据外泄/跳转攻击）。
- `429/5xx` + 网络错误对幂等调用（GET、validate、push vuln/chain/evidence、bulk-async）
  重试，默认 2 次，`Retry-After` 限制 ≤10s；**retest / callback 不自动重试**。
- 错误解析 `{code,message,missing,details:{missing,ticketId,callbackUrl}}`，`APIError`
  含 status/code/message/missing/ticket/callback/retryAfter/retryable。
  错误消息中的 API key 会被替换为 `***`；请求 URL 绝不包含 key。
- 测试可注入 `HTTPClient`、`Sleep`、`MaxRetries`；`httptest` 覆盖。

SDK 纯函数：

- `EvaluateGate(GateInput) GateResult`
- `MapVerification(VerificationFacts) string`
- `BuildVulnSubmission(FindingView, SubmissionOptions) SubmissionBuild`
  （`Payload`、`GateInput`、`Gate`、`Verification`、`ExternalID`、`Warnings`）
- `BuildProofs(FindingView) []Proof`（截图 → 证据文本 → report → 流量回退；含本地 sha256）
- `BuildExternalID`, `VulnTypeOf`, `HashSubmission`
- `BuildRetestPayload(RetestBuildInput) PushRetestInput`；`EvaluateRetestGate`
- `BuildTicketCallback(payload, evidenceIDs, verificationSummary)`
- `HasStructuredCommandProof(vulnType, typeDetails)`（v19：命令组结构化证明，镜像平台 vuln-proof.ts）

### 复测映射（SDK）

本地 `finding_retests.verdict` → 平台 `result`：
`fixed→fixed`、`reproduced→unfixed`、`inconclusive→unverifiable`。
D100 自动一致：`fixed→vulnStatus=fixed,isFixed=true`；
`partial→partial,false`；`unfixed→unfixed,false`；`unverifiable→null,null`。
`EvaluateRetestGate` 本地镜像：fixed 需 role=fix 证据；unfixed/partial 需
role=existence；fixed/unfixed/partial 需本轮成对 testCases 或 pocCode≥10；
unverifiable 需 summary≥20 字符。`BuildRetestPayload` 在未提供 POC 时用
`evidence` 文本（≥10）作 pocCode；`BuildRetestProofs` 可把 evidence 文本上传为证据。

### 工单回调（SDK）

活跃工单时平台返回 409 `TICKET_CALLBACK_REQUIRED`（我们的服务端映射为 409 并带
`ticket_id`/`callback_url`，不循环 push）。补料应使用
`BuildTicketCallback` + `CallbackTicket`（`POST /report-tickets/:id/callback`，
body `{verificationSummary?,fields?,testCases?,evidenceIds?,retest?}`）。
`fields` 只含可显示字段（不包含 externalId）；testCases/evidenceIds 顶层重复。
**P0 时点服务端尚未提供工单列表/回调的 ARTEX HTTP 端点**；二开第二阶段已提供 `POST /api/exploration/findings/{id}/vulnhub/ticket-callback`（见 §13）。

## 11. 已知限制（诚实声明）

1. **finding case 未作为提交单元**：已合并到 finding_case 的 finding 仍按自身
   externalId 提交，可能在平台产生重复；后续应决定「case 为逻辑漏洞」并在
   `BuildVulnSubmission` 前聚合。当前 `case_id` 会记录在 submission 行。
2. **retest / chain / bulk / ticket 只有 SDK 和纯函数**（P0 时点限制）；二开第二阶段已补
   retest pending / snapshot / history / retest 提交 / ticket callback HTTP 端点（见 §13），
   但「用初测快照自动重放并生成复测」仍未自动化（调用方提供本轮证据与结果）；chain/bulk
   仍为 SDK/纯函数。
3. `GetInitialSnapshot` 不修改本地 `finding_retests.snapshot`；平台快照重放需二期扩展
   `CreateFindingRetest` 接收可选 snapshot。
4. `VulnTypeOf` 是关键词启发式，未命中就省略；不解析 CVSS/CWE/CVE，不解析
   accessProof（仅从 report 的「接入证明」标题段提取，若存在）。
5. location 取首个资产 label，其次 proof/verification 流量 URL；两者都无则门禁缺失。
   ARTEX 的资产 ID 不会映射为平台 `assetIds`（依赖平台按 location 自动关联）。
6. 单侧流量正文超过 8 MiB 时在 payload 中截断并 warning；证据库原文件未改动。
7. 自动触发只有 finding 入库与报告更新两处；`bind_finding_traffic` 后不会立即触发，
   下一次报告更新/手动提交才重评。
8. 并发提交没有每 finding 的显式 DB 锁；`externalId` 平台幂等兜底。极端双击可能
   两次上传（证据按 sha256 去重）与两次幂等 upsert；状态以最后一次为准。
9. 未改 UI；操作通过 API 或后续加 panel。
10. `GET /auth/me` 的 `status` 仅用于探测；`Heartbeat` 实际是项目只读探测（P0 时点
    平台没有独立的 `/artex/heartbeat` 路由）。二开第二阶段已改为真实
    `POST /artex/heartbeat` 并周期心跳，见 §13。

## 12. 本地验证

```bash
cd reference/ARTEX
go build ./...
go test ./client/vulnhub ./config ./report -count=1
go test ./server -run 'TestVulnhub' -count=1        # 纯 fake，无 PG
# 有独立测试 PG 时：
ARTEX_PG_DSN=postgres://... go test ./db -run 'TestVulnhub' -count=1
```

测试覆盖：HTTP 鉴权头、无 verification JSON、429/5xx 重试、4xx 不重试、错误脱敏、
401 吊销判定、拒绝重定向、响应上限、证据上传、bulk/retest/callback SDK；
门禁十要素/四类证明/verification 矩阵/mapping；externalId 稳定/冲突；服务端
gate-block 零远端调用、成功上传+push、幂等零调用、强制重提、401 熔断、
key 轮换清熔断、复测期新发现拦截/已映射放行、项目阶段锁定、活跃工单 409 不循环、
平台 400 转 422、上传 401、项目授权、未配置/未找到、处置状态不可提交。

## 13. 二开第二阶段补充（v0.3.43-vulnhub.2，2026-12-23）

### 13.1 心跳注册（M5）

- `client/vulnhub.Heartbeat(ctx, version, egressIP) (*HeartbeatResult, error)` → `POST /api/v1/artex/heartbeat`，body `{version?,egressIp?}`（空值省略；平台以 req.ip 为先），响应 `{ok, clientId, clientName, serverTime}`；401 不重试，429/5xx 重试。
- `server/vulnhub_heartbeat.go`：`server.New` 调用 `s.startVulnhubHeartbeat()`；配置后立即发送，默认每 60s（`ARTEX_VULNHUB_HEARTBEAT_SECONDS` 正整数覆盖）；失败退避 1×,2×,4×…上限 10min；`ARTEX_VULNHUB_EGRESS_IP` 可选。
- 401 `ARTEX_KEY_REVOKED/EXPIRED`：写 `vulnhub_halt` 并停止循环；403：仅停循环不写 halt；成功：清错误并清理早于本次尝试的旧 halt；轮换 key 后重启（或提交路径 `KeyHash` 变化）自动清 halt。**不支持热重载 key**，换 key 需重启 ARTEX。
- 版本：`server.VulnhubVersion` 优先（构建脚本注入），否则 `server.BuildVersion`/`dev`。进程内状态见 `GET /api/vulnhub/status` 的 `heartbeat` 字段（running/version/egress_ip/last_*/consecutive_failures/halted/client_id/client_name/server_time）。
- 限制：状态不持久化（持久化的是现有 halt）；旧密钥重新签发需重启进程。

### 13.2 项目范围硬守卫（M4）

- `guard/roe.go`：全局 `TargetPolicy`（域名 apex+子域、`*.` 仅子域通配、IP、CIDR）；`Guard.preToolUse` 在 intercept 之前调用 `CheckTool`；越权返回 `ARTEX_PROJECT_DENIED`（含被拦目标，说明为平台范围决定）并记录 block 审计，**不发任何远端请求**。loopback（127/8、::1、localhost、0.0.0.0、::）始终放行。
- 目标提取：`mcp__*`、WebFetch、deepseek_fetch 的 URL/`Host:`/`:authority` 及 keys `url/urls/host/hosts/target/targets/domain/domains/ip/ips/baseUrl/base_url/endpoint/endpoints/actualAddr/batchTarget/dnsServers`；Bash/shell_open/shell_send 的 URL/IP/CIDR/Host 与 curl/wget/nmap/httpx/dig/ping/nc/sqlmap/ffuf/nuclei/openssl s_client 等后的裸域名（含 `sh -c` 嵌套）。无目标可推断或未覆盖的自定义工具 → 放行。
- 范围来源：`client/vulnhub.ListProjectTargets`（`GET /projects/:id/targets?pageSize=200`，取 kind ip/cidr/domain）、`ListAssets`（`GET /projects/:id/assets?pageSize=500`，取 value/hostname/url/externalUrl）；`LoadProjectScope(ctx, projectIDs)` 合并去重任一页失败即整体失败。
- 生命周期：`server.New` 调 `s.startVulnhubScope(s.ctx)`；配置且 `ScopeGuardEnabled()` 为真时先装 **空 fail-closed** 策略，再异步加载；每 5min 刷新（`ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS`）；刷新失败保留旧策略；加载为空 → 安装空策略并告警（所有非本地目标拒绝）。未配置/显式关闭则 clear。
- 配置：`vulnhub.scopeGuard`（`*bool`；nil 时 projectIds 非空即默认 true；显式 false 可关）；环境 `ARTEX_VULNHUB_SCOPE_GUARD=0|1`。状态：`GET /api/vulnhub/status` → `scope_guard_enabled`、`scope_guard{active,allowed_entries,summary}`。
- 限制：仅文本匹配，不做 DNS 解析；IP 字面量解析到允许 CIDR、而主机名解析到该 CIDR 不会放行；单标签裸域名不推断；shell 变量/文件内容（如 `nmap -iL`）不展开；未知自定义工具未覆盖；自动探测目标是静态/周期快照，范围变更最长 5min 生效。

### 13.3 复测与工单回调 HTTP（M9）

| 端点 | 说明 |
|---|---|
| `GET /api/vulnhub/retest/pending?projectId=` | 待复测列表（`ListRetestPending`）；`{ok,project_id,items,total,page,page_size}`；400 `PROJECT_REQUIRED`、403 `ARTEX_PROJECT_DENIED` |
| `GET /api/vulnhub/retest/{vulnId}/snapshot` | 初测冻结快照（`GetInitialSnapshot`）；404 `RETEST_SNAPSHOT_NOT_FOUND` |
| `GET /api/vulnhub/retest/{vulnId}/history` | 历史复测（`ListRetests`） |
| `POST /api/exploration/findings/{id}/vulnhub/retest` | body：`{projectId?, vulnId*, result*, vulnStatus?, isFixed?, summary?, notes?, method?, evidences?:[{evidenceId,role}], evidenceIds?, testCases?, pocCode?, retestDate?, retesterId?}`；须已有映射且 vulnId 一致（409 `RETEST_REQUIRES_SUBMISSION` / `RETEST_VULN_MISMATCH`）；本地 D100 gate 失败 422 `LOCAL_RETEST_GATE_FAILED` 零远端；成功返回 retest 回执并记事件 |
| `POST /api/exploration/findings/{id}/vulnhub/ticket-callback` | body：`{projectId?, ticketId*, verificationSummary?, fields?, testCases?, evidenceIds?, retest?}`；`ticketId` 必填；带 `retest` 时按平台 TICKET_RETEST_ONLY 仅发送调用方字段 + 原样 `retest`（可为部分对象）；否则按 finding 生成初测补料字段 |

- 证据角色：显式优先；来自 evidenceIds 时 fixed→`fix`、unfixed/partial→`existence`、unverifiable→`other`；去重、最多 20；POC 或成对 testCases 作为本轮证明。`BuildTicketCallback` 未传 retest 时仍保持原行为。
- 401 → 持久化 halt + 502（`VULNHUB_HALTED` 后续写 409）；400/403/404/409/429 上游码/`missing[]`/`details`/`ticket_id`/`callback_url` 透传；事件写 `vulnhub_submission_events`（`retest_*`/`ticket_callback_*`，best-effort）。
- 未自动化：不自动重放初测快照、不自动上传证据；调用方提供本轮证据 ID/测试用例/结果。

### 13.4 提示词口径（M7）与受管构建（R0/R6）

- `agent.PromptAddendum`（`server/vulnhub_prompt.go`）在 vulnhub 配置时追加代码内置口径，位于合规/OPSEC 尾部之后，模板编辑不可移除；未配置时为 no-op。上游提示词本已中文，未逐字改写。
- 受管构建：`scripts/build-vulnhub.sh` / `.ps1` 钉 `go.mod` 的 Go 版本（当前 **go1.26.10**；可用 `GOTOOLCHAIN=go1.26.10`）、`-trimpath -tags embedui`、输出 `dist/vulnhub/*.zip` + `SHA256SUMS` + `BUILD-INFO.txt`；ZIP 内 `start-vulnhub.sh/.bat` 强制 `ARTEX_SELFUPDATE_DISABLED=1`。
- 自更新禁用：`ARTEX_SELFUPDATE_DISABLED=1` 时 `/api/update/check` 返回 `disabled:true,has_update:false`（不查 GitHub），apply/rollback/stream/settings 写入 403；`selfupdate` 启动钩子短路。部署/合规详见 `docs/VULNHUB-DEPLOYMENT.md`、`docs/VULNHUB-COMPLIANCE.md`、`NOTICE-VULNHUB.md`、`docs/VULNHUB-REPORT-MAPPING.md`。
- 已知未完成：M6 真实 Yakit 截图（当前 11432 无 screenshot 工具，`-t screenshot` 实例返回 Tools not supported）；M10 版式级对齐；前端 UI 未接新端点；无 ARTEX PG 的 live E2E（仅 fake/httptest）。

## 14. TSF 工作台功能对齐（v0.3.43-vulnhub.3，2026-12-23）

对照 TSF `workbench/*` 检查并补齐；**回调处理（tickets/callback）为重点**。完整缺口表见 `TSF/verify/artex-tsf-parity-gap-20261223.md`。

### 14.1 Tickets 与回调处理

| 端点（JWT 本地） | 说明 |
|---|---|
| `GET /api/vulnhub/tickets?projectId=&status=&targetType=&sourceType=&page=&pageSize=&q=&includeClosed=` | 列表/筛选/分页/统计；项目 allowlist；未传 projectId 时 default→单项目→合并已配置项目；跨项目行丢弃并重算 total |
| `GET /api/vulnhub/tickets/{ticketId}` | 详情 + `missing[]`/`is_retest_ticket`/`local_gate`；ticket.projectId ∉ allowlist → 403 `ARTEX_PROJECT_DENIED` |
| `POST /api/vulnhub/tickets/{ticketId}/reply` | `{body, visibility(public\|internal)}`，未知键/空/超长在远端前 400 `TICKET_REPLY_INVALID`；成功后 `{ok,ticket_id,project_id,reply}` |
| **`POST /api/vulnhub/tickets/{ticketId}/callback`** | 见下；返回 `{ok,ticket_id,project_id,target_type,target_id,auto_built,finding_id,submission_id,coverage,local_gate_checked,receipt,callback}` |
| `POST /api/vulnhub/tickets/{ticketId}/handle` | 别名：强制 auto 模式的 callback（空 body 可） |

**回调处理流程（对齐 TSF `tickets.service.callback` + `workbench-ticket-gates.ts`）：**

1. 先 `ValidateCallbackBody`（顶层键仅 `verificationSummary/fields/testCases/evidenceIds/retest/ticketId` + 包装键 `projectId/auto/fromFinding`；未知键/类型错误/ticketId 不一致 → 400 `TICKET_CALLBACK_INVALID`，零远端）；`projectId` 必须等于工单所属项目。
2. `GET` ticket detail → 项目 allowlist → 非 vuln/chain target 409 `TICKET_TARGET_UNSUPPORTED`；closed → 409 `REPORT_TICKET_INVALID_TRANSITION`。
3. 提取 `missing[]`：`contentSnapshot.auditItem.missing[]` → 回退 `related.auditItem.missing[]` → 顶层 missing；支持结构化 `{key,label,level,required,hint}` 与 legacy string。
4. **初测工单**：`auto`/`fromFinding` 或正文无 fields/testCases/evidenceIds 时，按 `vulnhub_submissions.platform_vuln_id == targetId`（同项目）找 mapping → `BuildVulnSubmission` → `BuildTicketCallback`；evidenceIds 取已保存 submission.payload.evidenceIds；body fields 覆盖、testCases 追加去重、evidenceIds 合并。显式提供内容且未开 auto 时不派生，按原文提交。
5. **复测工单**：绝不注入初测派生字段；`retest` 原样透传（不补 D100 null）。缺 `retest` 且 auto 时用本地最新 `finding_retests` verdict 经 `BuildRetestPayload` 构建（无本地证据 ID 时以 pocCode 承载）。未映射+auto → 409 `TICKET_FINDING_NOT_MAPPED`；无本地复测 → 409 `TICKET_RETEST_NOT_AVAILABLE`。
6. **本地覆盖门禁**（移植 TSF `EvaluateCallbackCoverage`）：`required:false` 跳过，`true/null` 必补；缺项 → 400 `TICKET_CALLBACK_MISSING`，带顶层 `missing[]` 与 `coverage{ok,requiredCount,covered,missing,skipped}`，**不调用 CallbackTicket（零写）**；无 missing[] 时不做本地门禁，交平台判定。
7. 调 `CallbackTicket`（`POST /report-tickets/:id/callback`，ticketId=path）；4xx 平台 code/missing/details 透传；401 → 持久化 halt + 502 halted；成功写 `ticket_callback_submitting/submitted`（及失败/拒绝/401 事件），初测 mapping 有 submission/finding 归属，无 mapping 用 `submission_id NULL/finding_id 0`。
8. 与 TSF 不同：**不自动进入 DSH 会话**（ARTEX 无 DSH 会话体系；以「自动构建 + 本地门禁 + 事件记录 + 回执」对齐可执行部分）；不执行 TSF 的 assignment/mine 过滤。

### 14.2 Chains（7 路由）

`GET /api/vulnhub/chains`；`GET .../{chainId}`；`POST /api/vulnhub/chains`（PushChain，idempotent）；`PATCH .../{chainId}`（仅可更新 name/goal/entryPoint/prerequisites/impact/description/severity/tags/externalId/keyCommand/keyResult/judgmentBasis；status 走专门端点）；`POST .../{chainId}/status`；`POST /api/vulnhub/chains/validate`；`POST /api/exploration/findings/{id}/vulnhub/chain`（要求 finding 已映射，单步 vulnId 强制为 platform vuln；可传 `step` 覆盖）。
含项目 allowlist/归属、TSF 风格创建/更新预检（400 `CHAIN_ELEMENTS_MISSING` + missing/warnings）、状态枚举、externalId 冲突 409、401 halt。**限制**：`ChainStep` 未含 attackTactic/attackTechnique（显式传入 400 拒绝）；列表始终按项目；`step.evidenceIds` 等由平台裁剪/回执；无本地 chain 表。

### 14.3 Evidences（7 路由）

`GET /api/vulnhub/evidences`；`GET .../{id}`；`GET /api/vulnhub/vulns/{vulnId}/evidences`；`POST /api/vulnhub/evidences`（JSON base64 / `findingId`+`proofIndex` / `evidenceRef`（`finding:<id>`、`proof:<n>`、`traffic:<findingId>:<bindingId>:<request|response>`）→ `UploadEvidence`；15MiB decoded 上限）；`POST .../signed-url`（≤200；路径规范化 + evidenceId 归属 + 根相对 URL 改绝对）；`POST .../attach`（vuln/chain，证据/目标归属且同项目）；`PATCH .../{id}`（仅 caption）。
401 halt 同其它写路径；删除/unlink 不做（平台要求人工密码确认，token 不可用；不代传密码）。`GET /evidences` 的 `deduplicated` 未透出（SDK UploadEvidence 返回最小视图，回读失败时回退）；evidence-only token 因缺 vuln:read 会在 attach/signed-url id 校验处 403（默认 ARTEX scope 含 vuln:read）。

### 14.4 Bulk / Pull（5 路由）

`GET /api/vulnhub/vulns`（ListVulns；project allowlist；pageSize≤50）；`GET /api/vulnhub/vulns/{vulnId}`（`GetVulnDetail` 校验 project 归属；缺失归属 403 `VULN_PROJECT_UNVERIFIED`）；`POST /api/vulnhub/vulns/bulk-async`（`findingIds[]` 或显式 `vulns[]`；本地 gate/证据上传/阶段守卫/自动 batchKey；全失败 422 `LOCAL_GATE_FAILED` 零远端；部分失败跳过并报告；≤2000 项）；`GET /api/vulnhub/jobs/{jobId}`；`POST .../retry`。
**限制**：无后台轮询（job 结果回写已在 v19 补齐：`GetJob`/`RetryJob`/dedup-hit 响应携带 results 时幂等回写 `vulnhub_submissions`，见 §16.6）；bulk 全局事件 `submission_id=0/finding_id=0`（原 finding 时间线不一定展示）；无自动分片（>2000 需调用方分批）。v19 起 bulk 携带与单条同口径的 `X-ARTEX-Verification` 头（批次级分类）。

### 14.5 验证 / 边界

- 新路由总数 **24**（tickets 5 + chains 7 + evidences 7 + bulk/pull 5；均有本地 register 函数，`registerVulnhub` 已接线）；`go build ./...`、`go vet ./client/vulnhub ./server` 通过；`go test ./client/vulnhub -count=1` 全绿；`go test ./server -run 'Vulnhub|...' -count=1` 全绿（含 stage1/2 回归）。
- 不照搬 TSF 的 DSH 会话/审批/SSE、Insight/Review/AI reproduce；无 ARTEX PG live E2E/前端；回调门禁依赖 ticket detail 的 missing[] 快照（若平台回调实际使用 auditResult 新 missing，而 detail 未同步，平台仍会再拦一次，安全）。

## 15. 系统设置 → 峰巢对接（v0.3.43-vulnhub.4）

ARTEX 控制台 **系统配置** 左侧目录新增独立子页面 **峰巢对接**（`#vulnhub`；英文 VulnHub integration；位于「安全与接入」后）。此前 VulnHub 连接只能改 server 端 `config.json`，现在可在管理员 UI 内查看与编辑（`web/src/app/(main)/system/settings/_components/vulnhub-card.tsx`）。

### 15.1 页面内容

- **状态卡**：已配置/未配置；online/offline（`/api/vulnhub/status.heartbeat`）；halted 横幅 + 「解除熔断」（`POST /api/vulnhub/halt/clear`）；范围守卫 active / allowed_entries / summary；心跳版本、上次成功/尝试时间、项目数、config path（不展示出口 IP）。
- **测试连接**：调用 `POST /api/vulnhub/test`（默认项目→首个已选项目），展示 actor/project/scope 与耗时；成功会清旧 halt。
- **连接设置**：峰巢地址 `base_url`（设置页显示域名级地址，如 `https://vuln.sunglowsec.com/`；连接层自动补 `/api/v1`）、服务密钥 `api_key`（password 输入，仅回显 `api_key_hint`；**留空=保持原密钥**，不回填、不落日志）、**实例标签（中台 clientKey）只读**（`instance_id` 取峰巢中台生成的 `clientKey`，如 `artex-85972e38`，写入 externalId 实例段；不在设置页手工修改）；`env_overrides` 非空时显示环境变量覆盖警告。
- **项目授权**：`GET /api/vulnhub/projects` 列出当前密钥已授权项目（名称/编号/阶段）；勾选 = `project_ids`，支持全选/清空；列表不可用时保留已存 ID；默认项目下拉只列已选项目（保存校验 default ∈ project_ids）；提示新增授权需到峰巢「认证管理 → API 管理 → ARTEX API」。
- **提交/守卫**：`auto_submit`（自动初测提交）、`block_new_in_retest`（复测期禁新发现）、`bulk_async`（批量异步）、`scope_guard`（范围硬守卫）、`timeout_seconds`（1–300）。
- **保存**：
  - 「保存设置」→ `PUT /api/vulnhub/settings`（`restart:false`）；`restart_required=true` 时显示需重启横幅 + 「重启 ARTEX」按钮；
  - 「保存并重启」→ 同一 PUT 带 `restart:true`，服务端保存后 300ms `requestRestart()`（cmd 退出 75，systemd 拉起）；前端轮询 `/api/health` + settings 直到恢复（≤60s），超时提示。

### 15.2 后端设置 API（JWT 管理员本地保护；不改 DB）

- `GET /api/vulnhub/settings` → `{ok, configured, config_path, base_url, api_key_set, api_key_hint, project_ids, default_project_id, instance_id, auto_submit, block_new_in_retest, bulk_async, scope_guard, timeout_seconds, env_overrides[], auth_header_set, [config_error]}`。**永不返回 apiKey**；environment 名只列不取值；`config_error` 仅 effective 配置坏时出现（仍 200 默认值）。
- `PUT /api/vulnhub/settings` body 字段同上（snake_case，全部可选；`api_key` 空白/省略=保持；新 key 必须 `vh_at_` 16–256；`restart:true` 可选）→ `{ok, saved:true, restart_required, restart_requested, settings}`。
  - 校验：`base_url` 必填合法 http(s)；`project_ids` trim/去重/保留顺序/≤500；`default_project_id` 空或属于 project_ids；`instance_id` ≤200；`timeout_seconds` 1–300；无效 400 `{error, code:"INVALID_SETTINGS", details:{field}}`；IO 500 `CONFIG_IO_ERROR`；配置文件损坏 500 `CONFIG_INVALID` 且不动原文件。
  - 写入：`config.Path()` 原子写（同目录临时文件+fsync+rename，0600）；保留 `database`/`task_user_agents`/未知 top-level 与 vulnhub 内未知键；持久化到文件，不回显 key。
  - `restart_required`：仅 `base_url`、`api_key`、`project_ids`、生效 `scope_guard` 变化为 true（heartbeat/scope 循环启动时读取）；`auto_submit`/`block_new_in_retest`/`bulk_async`/`default_project_id`/`instance_id`/`timeout_seconds`/`auth_header` 每请求读取，立即生效。`restart:true` 仅在保存成功后调度重启；失败不重启。
- `GET /api/vulnhub/projects` → `{ok:true, items:[{id,code,name,status,project_phase,phase}], total}`：通过配置密钥调用平台 `GET /projects?pageSize=100&page=N`（只返回该密钥已授权项目）；未配置 503 `VULNHUB_NOT_CONFIGURED`；上游错误 502 `{error,code,upstream_status}`，不写 halt。
- SDK：`client/vulnhub.ListProjects(ctx) ([]Project, error)`（分页/50 页上限）。

### 15.3 已知边界

- 页面无浏览器 E2E（需登录会话）；由 `npx tsc --noEmit`、`NEXT_EXPORT=1 npx next build`、`i18n.test.cjs` 14/14 与后端接口测试验证。
- `restart_required` 来自 PUT 响应；保存后刷新页面不保留"待重启"提示（下一次 PUT 才重新计算）；`保存并重启` 在 dirty 或 restart_required 时可用。
- 重启会中断正在运行的任务；页面有按钮说明。未知项目阶段/status 原样显示；halt message/summary/config path 原样显示。
- `api_key` 输入永远不会回显已存 key（仅 hint）；无单独"清除密钥"按钮（可通过峰巢吊销 + 换 key/手动编辑 config）。
- Windows 上 Go 的 0600 权限位不可表达（Unix 强制 0600）；环境变量覆盖时保存文件仍可能被 env 覆盖，页面显示 `env_overrides` 警告。

### 15.4 域名地址与中台实例标签（v0.3.43-vulnhub.5）

- **峰巢使用域名对接 `https://vuln.sunglowsec.com/`**：`config.json` 的 `vulnhub.baseUrl` 存域名地址（可带末尾 `/`）；`config.LoadVulnhub`/`vulnhub.New` 仍统一归一化为 `https://vuln.sunglowsec.com/api/v1`。设置页的「峰巢地址」输入框通过 `baseUrlForDisplay` 剥离 effective URL 末尾 `/api/v1` 并保留末尾 `/`，显示 `https://vuln.sunglowsec.com/`；保存时提交域名地址。`restart_required` 对 URL 归一化比较，避免仅路径写法不同导致误报重启。
- **实例标签（中台 clientKey）**：设置页字段改名「实例标签（中台 clientKey）」，**只读**；值来自峰巢中台 API 管理里该 ARTEX 实例的 `clientKey`（`10.14.0.205` = `artex-85972e38`），不是自由输入的 IP/主机名；写入提交 `externalId` 的实例段（`artex:<instanceId>:finding:<id>`）。不再在设置页编辑 `instance_id`；更换实例身份请在峰巢中台处理并同步 `config.json`。
- 部署后 205 配置：`baseUrl=https://vuln.sunglowsec.com/`、`instanceId=artex-85972e38`、`projectIds` 仍为 18 个已授权项目、default `cmxfi4q4100rdmnb8ohl75snk`、scopeGuard=true。
- **范围刷新节流**：`LoadProjectScope` 每次刷新会按 18 个项目拉 targets/assets（约 50 请求）；默认每 5 分钟刷新在 2026-12-24 触发 CDN/WAF（SafeLine 468 人机验证）对 10.14.0.x 出口的限流。部署在 205 增加 systemd drop-in `10-vulnhub-cooldown.conf`：`ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS=3600`、`ARTEX_VULNHUB_HEARTBEAT_SECONDS=120`，降低对中台的周期请求；范围策略仍在启动时立即加载一次。若换 IP/白名单后仍被 468 挑战，请在中台 WAF/雷池放行 ARTEX 出口 IP；客户端对 468 已按错误重试（不误判为密钥吊销）。

### 15.5 WAF 468 根因与范围加载限速（v0.3.43-vulnhub.6）

- **现象**：2026-12-24 10:26 起，从 205 直连 `https://vuln.sunglowsec.com/` 返回 HTTP 468（SafeLine 人机验证「访问过快」）；经本机代理（出口不同）200。10.14.0.200 同时 468，说明是共享出口 `112.64.64.2` 被限流，不是密钥/接口逻辑错误（旧密钥恰在 10:30:33 被吊销是另一独立事件）。
- **证据**：SafeLine-CE/v9-4-3 位于 10.0.1.120（原站 nginx 日志可见其健康检查）；原站 nginx 10:00–10:26 收到 ARTEX 的 282 个 scope 请求（174 targets + 108 assets），呈 **48–49 请求/1–2 秒**的突发（10:10/10:15/10:16/10:21 各一轮），其余每分钟 1 次 heartbeat；10:21:24 后下一个突发（10:26:25）即被 WAF 468 拦下（468 不会到达原站）。WAF 约在 11:31 前自动解除。
- **P0 修复（已实现）**：`LoadProjectScope` 每页请求前按 `ScopeRequestInterval` 休眠；服务端默认 **250ms**（≈4 req/s，18 项目 ~48 请求约 15 秒加载完，仍 fail-closed）；`ARTEX_VULNHUB_SCOPE_REQUEST_INTERVAL_MS` 可调（0 关闭）；`Options.ScopeRequestInterval` 供 SDK 调用方配置。配合 `ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS=3600`、`HEARTBEAT_SECONDS=120`。
- **建议后续**：① 中台 WAF 对共享出口 `112.64.64.2` 的 ARTEX API 路径（heartbeat、`projects/:id/targets|assets`）加白名单或关闭人机验证；② 中台新增聚合 scope 接口（一次返回全部授权项目 targets/assets，或 `updatedSince` 增量），把 ~48 请求降为 1–3 请求；③ 客户端把 scope 刷新改成事件驱动/可手动触发，默认刷新间隔调长并加随机抖动；④ 以 468 为独立错误类型做指数退避与告警，避免误判为密钥吊销（当前已不误判）。

### 15.6 峰巢漏洞页面与提交入口（v0.3.43-vulnhub.7）

> **已按用户口径调整（v0.3.43-vulnhub.8）**：ARTEX 与峰巢的交互仅保留「发现漏洞 → 提交漏洞」，**不提供从峰巢获取漏洞/攻击链路/复测数据的页面或前端 API**。v7 的「峰巢漏洞」远端拉取页已移除；改为本地数据驱动的「峰巢同步」页，见 §15.8。本节仅作 v7 历史记录。

- **「功能 → 峰巢漏洞」页面**（`/function/vulnhub`，侧栏 `nav.vulnhub`）：
  - **峰巢漏洞 Tab**：`GET /api/vulnhub/vulns?projectId=&page=&pageSize=&q=&severity=&status=&flowState=` 只读获取峰巢漏洞（默认取 `default_project_id`，可切换授权项目）；支持搜索、严重性/状态/flowState 筛选、分页（10/20/50）；点击行打开详情（`GET /api/vulnhub/vulns/{id}` + `GET /api/vulnhub/vulns/{id}/evidences`），展示编号/标题/严重性/状态/流程/位置/外部 ID/项目归属/证据。**只读，不写入 ARTEX 本地 findings/tasks**。
  - **提交记录 Tab**：`GET /api/vulnhub/submissions?limit=200` 列出本地提交映射（发现链接、state 徽标、平台编号/vulnId、verification、attempts、last_error、时间）；空态引导去 Findings 页。后端接口对 `findingId`（查询后过滤）与 `projectId`（下推）可选过滤，返回轻量 DTO + `finding_name/severity/task_id` best-effort 补齐；不返回 gate/payload/receipt；总是 `{ok,items:[],total:0}` 结构。
- **Findings 页提交入口**：
  - 行操作列新增峰巢按钮（无提交记录=提交，已有=查看状态）；名称列显示 `state/platform_code` 徽标（刷新后由 `GET /api/vulnhub/submissions` 恢复）。
  - 勾选多条后工具栏出现「提交峰巢」：**逐条提交**（逐条调用 `POST /api/exploration/findings/{id}/vulnhub/submit`，显示进度、成功回执、`missing[]`/错误；每条成功写入本地 submission/事件）或**批量异步提交**（`POST /api/vulnhub/vulns/bulk-async`，返回 job/items；不写本地 submission 映射，弹窗有提示）。默认模式取 `vulnhub.bulk_async`（设置页开关终于有消费方）。
  - 提交 Dialog 展示项目授权选择（`GET /api/vulnhub/projects`）、默认项目、单条/多条信息、成功回执（platformCode/platformVulnId/idempotent/warnings）、错误（`ApiError.data` 保留完整 JSON 以显示 `missing[]`/`warnings[]`/`halted`；401/403/halt 给设置链接）。
  - 状态 Dialog：`GET /api/exploration/findings/{id}/vulnhub` 展示 submission + events；空态可发起提交。
- **API client/types**：`vulnhubVulns / vulnhubVuln / vulnhubVulnEvidences / vulnhubSubmissions / vulnhubFindingState / submitFindingToVulnhub / bulkVulnhubSubmit / vulnhubJob`；`ApiError.data` 错误全量 JSON；新增 `VulnhubSubmission*`、`VulnhubVuln*`、`VulnhubBulk*` 类型。
- **仍未做**：复测/工单/链路/证据的专门 UI（后端 API 已具备）；Agent 专用工具（目前仍仅 prompt 口径 + autoSubmit）；峰巢→本地 import/sync（当前页面明确只读）；批量异步 job 结果回写本地映射/事件（平台限制，见 §14.4）。
- 验证：`go build ./...`、`go test ./server -run 'VulnhubSubmissions|Vulnhub'`、`go test ./client/vulnhub` 全绿；`npx tsc --noEmit` 0；`i18n.test.cjs` 14/14；`NEXT_EXPORT=1 npx next build` 0；`/function/vulnhub` 静态页生成成功。

### 15.8 仅保留「发现漏洞 → 提交漏洞」+ 本地「峰巢同步」页（v0.3.43-vulnhub.8）

- **范围（用户口径）**：ARTEX 与峰巢之间只做「ARTEX 发现漏洞 → 提交到峰巢」；**无**从峰巢获取漏洞列表/详情/证据，**无**获取攻击链路，**无**复测/链路/工单/证据拉取页面。不再做「双向同步/峰巢同步拉取」。
- **移除**：`app/(main)/function/vulnhub` v7 页（远端漏洞列表/详情/证据、提交记录页）、`i18n/vulnhub-page-messages.ts`、侧栏 v7 入口；前端 API `vulnhubVulns / vulnhubVuln / vulnhubVulnEvidences` 与 `VulnhubVuln*` 类型删除。v8 中途尝试的攻击链路/复测/同步拉取 UI 未写入仓库即中止。
- **新增「峰巢同步」页**（路由仍 `/function/vulnhub`，侧栏 功能 → 峰巢同步，`nav.vulnhub`）：
  - 只读本地数据：`GET /api/vulnhub/submissions`（提交映射，含 finding 名称/严重性/平台编号/vulnId/verification/attempts/error）、`GET /api/vulnhub/status`、`api.findingStats()`；详情 Dialog 复用 `VulnhubFindingStateDialog`（`GET /api/exploration/findings/{id}/vulnhub` 的本地 submission + events）。
  - **已提交漏洞 Tab**：只显示取得峰巢平台映射（`platform_vuln_id` 非空）的本地漏洞；显示漏洞名/严重性/平台编号/平台漏洞 ID/验证级别/提交时间，可跳本地发现详情或查看提交状态。
  - **提交记录 Tab**：显示全部本地提交尝试（成功/失败/blocked/conflict/halted 等），含状态徽标、平台编号、尝试次数、最近错误、更新时间、查看状态。
  - 顶部说明「同步方向：ARTEX 发现 → 峰巢」与「本页只读本地提交映射与事件，不调用峰巢拉取接口」；空态引导前往发现页提交；未配置提示 + 设置链接；自动提交状态卡。
  - 页面无任何 `vulnhub/vulns`、`vulnhub/chains`、`vulnhub/retest` 调用；全站前端 `vulnhub` 仅剩设置页、Findings 提交 UI 与 Sync 页本地提交查看。
- **Findings 提交能力（v7 保留）**：行内峰巢按钮（未提交→提交，已有→查看状态）、名称列状态徽标、勾选「提交峰巢」（逐条 / bulk-async，默认由 `bulk_async` 决定）、`VulnhubSubmitDialog` 与 `VulnhubFindingStateDialog` 保留；`api` 保留 `vulnhubSubmissions / vulnhubFindingState / submitFindingToVulnhub / bulkVulnhubSubmit / vulnhubJob`。
- **后端边界**：历史已存在的峰巢只读路由（vulns/chains/retest/tickets/evidences 等，SDK 与 HTTP）**未在 v8 删除**，但控制台/前端 API 已无入口；`GET /api/vulnhub/submissions` 保留（本地读取）。如要求服务端也下线，需另行删除对应路由与 parity 测试/文档。
- **验证**：`npx tsc --noEmit` 0；`i18n.test.cjs` 14/14（Sync 页已纳入 migrated list，已删除页面条目已移除）；`NEXT_EXPORT=1 npx next build` 0。

### 15.9 项目授权/默认提交迁入峰巢同步 + 任务级同步项目（v0.3.43-vulnhub.9）

- **设置页**（`系统设置 → 峰巢对接`）：移除「项目授权」与「默认项目与提交行为」两块；仅保留连接（地址/服务密钥/实例标签）、状态/心跳/范围、测试连接、熔断恢复，以及「已移至峰巢同步」提示 + `/function/vulnhub#projects` 链接。保存只发 `base_url / api_key / instance_id / restart`（省略其余字段，后端保留现值），不会覆盖同步页刚保存的项目/策略。
- **峰巢同步新增 Tab「项目与任务」**（`VulnhubProjectsPanel`，`id="projects"`，`/function/vulnhub#projects` 直达）：
  - **项目授权**：`api.vulnhubProjects()` 列当前密钥已授权项目（含已保存但列表缺失的 fallback 项）；勾选保存到 `project_ids`；默认项目必须 ∈ 已选集合；全选/清空；未选默认时清空。
  - **默认提交行为**：默认项目、`auto_submit`、`block_new_in_retest`、`bulk_async`、`scope_guard`、`timeout_seconds`（1–300）；保存 `PUT /api/vulnhub/settings` 只发这些策略字段 + `restart`；需要重启时出横幅并可「保存并重启」（轮询 `/api/health` + settings，2s/≤60s）。
  - **任务同步项目**：`api.tasks()` 列任务；每行 Select「使用默认项目」或某个已保存授权项目；变更即 `PUT /api/vulnhub/task-projects/{taskId}`（body `{projectId}`，空串清除）；**多个任务可以同时使用同一项目**；未指定任务用默认项目，任务项目优先；失败回滚并 toast。
- **持久化**（无 schema 迁移）：`settings` 表 key `vulnhub_task_projects`，值为 JSON `{"<taskID>":"<projectID>"}`；仅当 projectID 仍在有效 `project_ids` 时才生效/返回；task 删除后残留条目无害（保存同任务/清空可清理）。
- **HTTP API**：
  - `GET /api/vulnhub/task-projects` → `{ok:true, task_projects:{...}, project_ids:[...], default_project_id}`（按授权过滤）。
  - `PUT /api/vulnhub/task-projects/{taskId}` body `{projectId}` → `{ok:true, task_id, project_id, task_projects, project_ids, default_project_id}`；`TASK_NOT_FOUND` 404；`PROJECT_NOT_AUTHORIZED` 400（project 不在 `project_ids`）。
- **任务项目生效点**：
  - 单条 `POST /api/exploration/findings/{id}/vulnhub/submit`：请求未带 `projectId` 时取 finding 所属任务的项目（`vulnhubTaskProjectForFinding`），仍无则默认项目。
  - 自动提交 `kickVulnhubAuto`：任务项目优先于默认项目（不支持按任务项目拉 scope；scope 仍为授权项目合集）。
  - `POST /api/vulnhub/vulns/bulk-async`：未显式 `projectId` 且全部 finding 属于同一任务且有同一任务项目时使用之；混任务/有未映射任务回退默认项目。
  - Findings 页单条/批量提交 Dialog 预选 `initialProjectId`：单条取任务项目；多选仅当全部相同任务项目；否则默认。
- **验证**：`go build ./...`；`go test ./server -run 'VulnhubTaskProjects|Vulnhub' -count=1`；`go test ./server -run 'VulnhubTaskProjects'`（多任务共享同项目过滤）；`npx tsc --noEmit` 0；i18n 14/14；`NEXT_EXPORT=1 npx next build` 0；`screen-pages` PASS。

### 15.10 删除默认项目 → 任务 ↔ 项目绑定（v0.3.43-vulnhub.10）

- **默认项目已删除**：`峰巢同步 → 项目与任务 → 提交行为` 不再有「默认项目」选择；策略表单/校验/脏检查均移除 defaultProjectId；只保留 auto_submit、block_new_in_retest、bulk_async、scope_guard、timeout。策略保存总是附带 `default_project_id: ""` 清除历史值（兼容旧 config 字段），205 config 的 `vulnhub.defaultProjectId` 已清零。**提交链路不再回退默认项目**。
- **任务 ↔ 项目**：
  - 每个任务绑定一个已授权项目（`settings.vulnhub_task_projects` 中 taskID→projectID）；**多个任务可绑定同一个项目**；未绑定任务显示「未绑定项目」并提示无法提交；任务列表给出未绑定数量提醒；已绑定任务可改绑其他授权项目（不提供清空入口，后端 PUT `projectId=""` 仍可清除）。
  - 任务项目列表只来自已保存的授权项目集合；新增任务/改授权后需回来绑定。
- **提交/自动提交/bulk 强制任务绑定**：
  - 单条 `POST /api/exploration/findings/{id}/vulnhub/submit`（真实服务）：以 finding 所属任务的绑定项目为准（请求中的 projectId 不覆盖绑定）；任务未绑定 → `409 {"code":"TASK_PROJECT_NOT_SET"}`。
  - `POST /api/vulnhub/vulns/bulk-async`（真实服务，带 findingIds）：全部 finding 必须属于已绑定任务且绑定同一项目，否则 `409 TASK_PROJECT_NOT_SET`（有未绑定）或 `409 TASK_PROJECT_MISMATCH`（跨项目，需分项目分批）；无 finding 的显式漏洞批量必须带 `projectId`。
  - 自动提交 `kickVulnhubAuto`：仅任务有绑定项目才提交；未绑定则记录日志跳过（不再 default / 单项目回退）。
  - `POST /api/vulnhub/test`：未指定 projectId 时测试第一个授权项目（不再读取默认项目）。
  - 兼容：`resolveProject` 的旧默认/单项目回退仍供 handler-core 测试与历史只读接口使用，但真实服务器上的上述提交入口已由任务绑定短路，不会落到默认项目。
- **Findings 提交 Dialog**：新增 props `taskProjects` + `requireTaskProject`；项目由所选 finding 的任务绑定派生并锁定（Select disabled）；未绑定 → 提示先去绑定；多任务绑定不同项目 → 提示按项目分批；两种状态均禁用提交并给出 `/function/vulnhub#projects` 链接。项目选择不再回退默认项目。
- **验证**：`go build ./...`；`go test ./server -run 'Vulnhub' -count=1` PASS；`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS。

### 15.11 Findings 页漏洞直接传给项目（v0.3.43-vulnhub.11）

- **行内直传**：`FindingsTable` 未提交且任务已绑定项目的 finding 操作列显示 **「传给项目」**（`SendIcon`）；点击调用 `POST /api/exploration/findings/{id}/vulnhub/submit`（**不带 projectId**，由后端按任务绑定路由）；成功 toast 显示平台编号并刷新 submission/status；失败弹出 `VulnhubDirectResultDialog` 显示错误码/message/`missing[]`。
- **项目显示**：已绑定任务的项目名/编号显示在 finding 名称下方（`峰巢项目：…`）；未绑定任务操作列显示 **「去绑定项目」** 链接（`/function/vulnhub#projects`），不触发提交。
- **勾选批量直传**：选中后工具栏新增 **「传给项目」** 按钮（现有「提交峰巢」Dialog 保留）；逐个调用单条提交（无 projectId），因此不同任务可各自提交到自身绑定的项目；已提交的 finding 跳过；结果 Dialog 汇总成功/失败、项目、平台编号、错误、缺失要素；toast 汇总成功/失败数量。
- **实现位置**：`web/src/components/vulnhub-direct-result-dialog.tsx`（新增）；`FindingsTable` 可选 props `onVulnhubDirect / vulnhubDirectBusy / vulnhubProjectLabelFor`；`findings/page.tsx` 加载 `vulnhubProjects`、`vulnhubProjectLabelFor`、`submitFindingDirect`（行内）与 `submitSelectedDirect`（批量）；`vulnhub-action-messages.ts` 新增 `vulnhubAction.row.action/busy/bind/targetTitle/projectLine`、`toolbar.direct*`、`direct.*` 等 zh/en keys；`i18n.test.cjs` 纳入新 Dialog。
- **边界**：直传不绕过 v10 任务绑定约束；未绑定/未授权项目会失败并提示；直传逐条模式可跨项目，不需要 `bulk-async` 的同项目限制；已提交 finding 需在状态 Dialog 中重新提交。
- **验证**：`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS；Go 无改动。

### 15.12 峰巢解除密钥授权：软连接保留、暂停推送 + 仅提交密钥适配（v0.3.43-vulnhub.12）

- **背景**：峰巢已在平台侧解除当前 ARTEX 密钥对部分项目的授权（`GET /projects` 当前只返回实际授权项目），并把 ARTEX 服务密钥限制为**仅可提交发现漏洞**：`GET /projects/{id}/targets` / `/assets` 返回 403 `ARTEX 服务密钥仅可用于提交发现漏洞：不支持从峰巢获取漏洞、获取攻击链路等其它接口`。旧第1次 scope 刷新遇 403 会 fail-closed（allowed=0，影响发现）。
- **软连接不删除**：
  - 本地 `vulnhub.projectIds`（18 个保存值，含当前未授权的「已保存」项）保留；项目授权列表继续显示 fallback 已保存行，不自动清理。
  - 任务↔项目绑定 `settings.vulnhub_task_projects` 保留；未授权项目的绑定不被清空/不视为未绑定。
- **暂停推送（真实提交前校验平台当前授权 `GET /projects`）**：
  - 新增 `server/vulnhub_project_auth.go`：`vulnhubAuthorizedProjects` / `vulnhubProjectPushAuthorization` / `vulnhubProjectAuthFailureBody`。
  - 单条 `POST /exploration/findings/{id}/vulnhub/submit`：绑定项目不在当前授权 → `409 {"code":"PROJECT_AUTHORIZATION_REVOKED"}`；查询授权失败 → `502 {"code":"PROJECT_AUTH_CHECK_FAILED"}`（fail-closed，不推送）；不删绑定。
  - `POST /api/vulnhub/vulns/bulk-async`：同上（对任务绑定项目或显式 projectId）。
  - autoSubmit：绑定项目已解除授权/授权查询失败 → 跳过并记日志（保留绑定）；授权恢复后下次自动恢复。
  - `/api/vulnhub/test`：未指定 projectId 时使用平台当前授权的第一个项目；显式指定未授权项目会按平台 `ARTEX_PROJECT_DENIED` 失败。
- **UI**：
  - Findings 行：已绑定但授权解除 → `峰巢项目：<id>（授权已解除，暂停推送）`（amber）+ 行内 **「授权已解除」** 链接（→ `/function/vulnhub#projects`），不显示「传给项目」、不触发推送；批量直传仍会记录这些 finding 为失败（`PROJECT_AUTHORIZATION_REVOKED`）并提示绑定保留；提交 Dialog 检测当前授权，禁用提交并提示「已解除授权，暂停推送」+ 查看项目授权。
  - 任务面板：绑定项目当前未授权时仍显示已绑定，行内/选项标注 `（授权已解除，暂停推送）`，不当作未绑定；授权恢复后自动可提交。
- **仅提交密钥 → 远程 scope guard 停用**：
  - `runVulnhubScopeLoop` 遇 scope 加载 `403`（`vulnhub.IsStatus(err, 403)`）时 `guard.ClearTargetPolicy()`、停止 loop，日志 `scope API forbidden (submit-only key or revoked project grant); project scope guard disabled, discovery continues without remote scope`；不再 fail-closed 阻止发现（本地任务范围/agent 约束仍生效）。新增 `TestVulnhubScopeForbiddenDisablesRemoteGuard`。
  - host config `vulnhub.scopeGuard=false`；峰巢同步「提交行为」移除范围守卫开关，策略保存固定 `scope_guard:false`。`/api/vulnhub/settings`/status 中 scope_guard 显示 disabled/inactive。
- **当前环境事实**：平台 `GET /projects` 返回 4 个当前授权项目（峰巢渗透测试等）；保存 projectIds 仍 18，任务映射 `{}`（tasks=0）；`scopeGuard=false`、`defaultProjectId=""`。测试连接改用当前授权项目后应 200。
- **验证**：`go build ./...`；`go test ./server -run 'VulnhubScope|Vulnhub' -count=1` PASS；`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS；实机见部署记录 §14。

### 15.13 修复「测试连接」403 ARTEX_PROJECT_DENIED（v0.3.43-vulnhub.13）

- **问题**：设置页「测试连接」报 `HTTP 403 ARTEX_PROJECT_DENIED: ARTEX 服务密钥未授权访问该项目（不在密钥项目授权范围、项目已归档或已失效）`。
- **原因**：默认项目删除后，`vulnhub-card.tsx` 的 `runTest` 仍以 `settings.default_project_id || savedProjectIds[0]` 作为 `projectId` 发送；首个保存项目 `cmxum8g5o002mmnpdsem42opx` 已被峰巢解除密钥授权，`GET /projects/{id}` 返回 `ARTEX_PROJECT_DENIED`。连接/心跳本身正常，不是密钥失效或接口不可用。
- **修复**：`runTest` 改为 `api.testVulnhub()`（不传 projectId）；后端 `/api/vulnhub/test` 在未指定项目时查询当前授权项目列表并选第一个（v12 已实现）。当前授权 `PJ-000022 / cmxfi4q4100rdmnb8ohl75snk` → 测试连接 200，返回 actor 与 project。若显式传未授权项目仍按平台返回 403。
- **验证**：`tsc` 0；i18n 14/14；Next build 0；205 部署 v13；`POST /api/vulnhub/test {}` 200；设置页测试连接不再报 403。

### 15.14 「同步规则」：任务—项目连线 + 每项目提交行为（v0.3.43-vulnhub.14）

- **页面重命名/重构**：峰巢同步「项目与任务」→ **「同步规则」**（`VulnhubProjectsPanel` 重写，`id="projects"`；`vulnhubSync.tabs.projects` = 同步规则）。
- **删除项目授权显示**：
  - 同步规则面板不再显示项目授权勾选/已保存 fallback 列表/保存重启/全局提交行为/范围守卫；不再读写 `settings.project_ids`（仅后端保留软连接）。
  - 设置页：删除「项目授权与提交行为已移至峰巢同步」迁移提示块；连接状态卡移除「授权项目 N 个」「项目范围守卫」两项；副标题/描述改为「峰巢连接与密钥」；只保留连接、密钥、实例、心跳、最近成功/尝试、测试连接、配置路径与保存/重启连接设置。
- **连线**：左列任务、右列峰巢项目（当前授权项目 + 仍有任务连接的已解除授权项目）；SVG Bezier 连线，ResizeObserver/window resize/layout 测量；点击任务再点击项目标题连接/改绑，支持拖拽任务到项目；`PUT /api/vulnhub/task-projects/{taskId}` 立即保存，失败回滚提示；每个任务绑定一个项目、多个任务可连接同一项目。已解除授权项目 amber 标注「授权已解除（暂停推送，绑定保留）」，保留连线与提交规则；未绑定的已保存项目不显示。无任务/无项目各有 empty state；失败有重试。
- **每项目提交行为**：项目卡片内独立设置：
  - 自动提交 `auto_submit`（默认 **开**）；批量提交 `bulk_async`（默认 **开**）；请求超时 `timeout_seconds`（默认 **30s**，1–300）。
  - 删除「复测期间禁止新发现」控件；host config `blockNewInRetest=false`（后端旧配置字段仍在但不再由 UI 开启）。
  - 每项目「保存规则」/自动保存，`PUT /api/vulnhub/project-sync/{projectId}`；默认合并：`rules[projectId] ?? defaults`，`defaults={auto_submit:true,bulk_async:true,timeout_seconds:30}`；已解除授权项目规则只读并暂停推送。
- **新 API/存储**：`server/vulnhub_project_sync.go`；settings key `vulnhub_project_sync`（无 schema 迁移）；`GET /api/vulnhub/project-sync` → `{ok,rules,defaults}`；`PUT /api/vulnhub/project-sync/{projectId}` body `{auto_submit,bulk_async,timeout_seconds}`；timeout 1–300 否则 400 `INVALID_TIMEOUT`；项目须在保存/当前授权列表否则 400 `PROJECT_NOT_AUTHORIZED`。
- **生效**：
  - autoSubmit 按项目 `auto_submit`（默认 on；**忽略 legacy 全局 `auto_submit`**）；`auto_submit=false` 跳过；每项目 timeout 传给 submitter。
  - 单条提交按项目 timeout 构造 submitter（`newVulnhubSubmitterWithTimeout`）；授权检查/任务绑定规则不变。
  - Findings 提交 Dialog 读取 project-sync；默认模式按项目 `bulk_async`（默认批量，可切逐条）；不再由 legacy 全局 `bulk_async` 决定。
  - `/vulnhub/test` 仍用当前授权第一个项目；`/vulnhub/projects` 仅当前授权。
- **host config**：`autoSubmit=true`、`bulkAsync=true`、`blockNewInRetest=false`、`timeoutSeconds=30`、`scopeGuard=false`、`defaultProjectId=""`、`projectIds=18` 保留（软连接不删）。
- **验证**：`go build ./...`；`go test ./server -run 'Vulnhub|ProjectSync' -count=1` PASS；`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS；实机见部署记录 §16。

### 15.15 「同步规则」增加同步动作编辑页面（v0.3.43-vulnhub.15）

- **主页面项目卡片仅显示摘要 + 编辑按钮**：项目卡片不再内联自动提交/批量提交/超时表单；显示已保存规则摘要（自动提交 开/关、批量提交 开/关、超时 N 秒）+ 「编辑」按钮；连线/点击任务→项目连接/拖拽与授权解除状态不变。
- **编辑同步动作页面**：`VulnhubProjectsPanel` 内新增编辑视图（`editRuleProjectId` 状态）：标题「编辑同步动作」、返回「同步规则」按钮、项目名称/编号/阶段/ID、提交行为表单（自动提交/批量提交开关、请求超时 1–300 输入、保存规则）；保存调用 `saveProjectRule`，成功后 toast 并自动返回同步规则页面；验证失败/请求失败保留草稿与错误；已解除授权项目只读并显示暂停推送说明。草稿/错误沿用 `ruleDrafts`/`ruleErrors`；`saveProjectRule` 返回 boolean 以决定是否返回。
- **i18n**：`vulnhub-projects-messages.ts` 新增 `rules.edit / rules.on / rules.off / rules.autoSummary / rules.bulkSummary / rules.timeoutSummary / edit.title / edit.description / edit.back / edit.notFound`（zh/en）。
- **不变**：同步规则页仍不显示项目授权列表；每项目行为默认自动开/批量开/超时30s；删除复测期禁止新发现；设置页仅连接与密钥；后端 project-sync API 不变。
- **验证**：`tsc` 0；i18n 14/14；Next build 0；`screen-pages` PASS；Go 无改动；实机见部署记录 §17。

### 15.16 提交失败自动重试（v0.3.43-vulnhub.16）

- **即时重试**：新增 `server/vulnhub_submit_retry.go`。单条手动提交（`vulnhubSubmitFinding`）与 autoSubmit（`kickVulnhubAuto`）经 `runVulnhubSubmitWithRetry` 执行：瞬时错误自动重试，单次最多 **3 次尝试**（初始 + 2 次重试），退避 **2s / 5s**；每次重试仍复用同一 externalId，平台侧幂等。
- **可重试分类**（`vulnhubSubmitRetryable`）：HTTP 408/429/5xx（`APIError.Retryable`）、网络/超时/EOF/连接重置、WAF 挑战页 HTML 引发的 JSON decode 失败（非 APIError 的上游错误）、code 为 `VULNHUB_UPSTREAM_ERROR`/`RATE_LIMITED`/`REQUEST_TIMEOUT` 等。
  - 不重试：`LOCAL_GATE_FAILED`、平台 400/missing、`ARTEX_PROJECT_DENIED`、`ARTEX_KEY_REVOKED`（halted）、`EXTERNAL_ID_CONFLICT`、`TICKET_CALLBACK_REQUIRED`、`PROJECT_TSF_LOCKED`、`RETEST_NEW_VULN_FORBIDDEN`、`FINDING_NOT_SUBMITTABLE`、`VULNHUB_HALTED`、`STORE_ERROR`/`BUILD_VIEW_FAILED`、context canceled。
  - 每次重试写 `auto_retry_scheduled` 事件（`retry`、`delay_ms`、`error`）；`Attempts` 每次 `Submit` 自增，状态 Dialog 可查看。
- **后台巡扫**：`startVulnhubFailedRetry`（`server.New` 中启动）：每 **60s**（env `ARTEX_VULNHUB_RETRY_INTERVAL_SECONDS`，最小 5s）扫描 `ListVulnhubSubmissions` 最多 200 条中 `state=failed` 的记录：
  - 仅当 `vulnhubFailedSubmissionRetryable`：LastErrorCode 为 `VULNHUB_UPSTREAM_ERROR`/`RATE_LIMITED`/`REQUEST_TIMEOUT`，或 Receipt.error.status 为 408/429/5xx 或对应 code，或 LastError 含 timeout/deadline/connection reset/eof/invalid character '<'/HTTP 5xx/429/too many requests/upstream；blocked/halted/conflict/权限/门禁不重试。
  - 需要任务绑定项目、当前平台仍授权该项目、无 halt；用 `vulnhubProjectSyncRuleFor` 的 timeout 创建 submitter，`runVulnhubSubmitWithRetry` 重试。总尝试上限 **6 次**（即时 3 次 + 后台最多 3 次）；成功后状态 submitted；软连接/绑定不删除；授权解除时跳过，恢复后可继续。
  - `handlePrePushError` 现在也为 APIError 写 Receipt（`{"error":{"status","code","message"}}`），供后台判断。
- **UI**：编辑同步动作页面新增自动重试说明（`vulnhubProjectsPanel.rules.autoRetryHint`）；提交状态 Dialog 继续显示 attempts + events（`auto_retry_scheduled`）。
- **测试**：`server/vulnhub_submit_retry_test.go`：`TestVulnhubSubmitRetryable`（5xx/429/网络/HTML→true；门禁/403/halted/context→false）、`TestVulnhubSubmitRetryLoop`（两次失败后成功=3 calls；非重试=1 call；耗尽=3 calls）、`TestVulnhubFailedSubmissionRetryable`（failed+5xx/429/generic→true；403/门禁/阶段/blocked/halted/submitted→false）。

### 15.17 自动重试补强：WAF HTML 403 + 后台轮次/预算（v0.3.43-vulnhub.17）

- **实测样本（v16 运行期间）**：`submissions total=11 / submitted=5 / blocked=3 / failed=3`；finding 669（`VULNHUB_UPSTREAM_ERROR`，`stream error: stream ID .. INTERNAL_ERROR`）被后台巡扫自动重试 3 次（attempts 1→4，仍失败）；finding 663/666 为 `upload_evidence_failed` **HTTP 403 + `<!DOCTYPE html>` SafeLine 挑战页**，`last_error_code` 为空、`attempts=0`（上传阶段失败发生在 Attempts 自增前）。
- **WAF HTML 403 识别**：`vulnhubErrorLooksLikeHTMLChallenge`（`<!doctype html` / `<html` / `invalid character '<'` / SafeLine / access too fast）→ `vulnhubSubmitRetryableCause` 返回 true；`vulnhubFailedSubmissionRetryable` 不再因 code 为空直接 false，而是先检查 LastError/Receipt 的 HTML 挑战文本，再走 code/receipt/文本判定。真实 `ARTEX_PROJECT_DENIED` 403 仍 false。
- **后台轮次/预算**：新增 `vulnhubFailedRetryRounds sync.Map`（每进程每条 submission 最多 1 轮后台重试；成功删除）；`runVulnhubSubmitWithRetryLimit` 支持按剩余预算控制次数（`Attempts>0` 时最多到总 6 次；`Attempts=0` 时后台最多 3 次）；即时路径仍默认 3 次。防止上传阶段失败（Attempts 不增）无限重试。
- **测试**：新增 WAF HTML 403（错误分类）、空 code/HTML 文本、HTML receipt 可重试、真实 403 不可重试；新增 limit=2 预算测试。`go test ./server -run 'VulnhubSubmitRetry|VulnhubFailedSubmissionRetryable' -count=1` PASS。

### 15.18 自动重试补强 2：WAF HTML 403 不误判 + WAF 多轮后台重试（v0.3.43-vulnhub.18）

- **根因**：`vulnhub.IsProjectDenied(err)` 对任意 403 返回 true，导致 `upload_evidence` 的 SafeLine HTML 403 被 `handlePrePushError` 标为 `ARTEX_PROJECT_DENIED`；`vulnhubSubmitRetryable` 将其视为永久权限错误，不重试（实测 v17 后台只试 1 次、约 1s 即结束）。
- **修复**：`handlePrePushError` / `handlePushError` 在 403 分支判断前用 `vulnhubErrorLooksLikeHTMLChallenge(err)`：挑战页 → `LastErrorCode=VULNHUB_UPSTREAM_ERROR`（Receipt 仍存 status/code/HTML），返回 502，不记为项目拒绝；真实 `ARTEX_PROJECT_DENIED`（JSON/非 HTML）仍 403 永久失败。`vulnhubSubmitRetryable` 也在非重试 code 白名单之前检查 `se.Err` 的 HTML 特征，兼容历史误标数据。
- **后台轮次**：`vulnhubFailedRetryRounds` 普通可重试失败每 submission 每进程 1 轮；WAF/HTML 挑战允许最多 **3 轮**（每 60s 一轮）；仍受剩余总预算（Attempts>0 → 总 6 次；Attempts=0 → 每轮 3 次）和任务绑定/当前授权/halt 约束；成功清理轮次。
- **实测（v17）**：18:36:27/29 后台自动重试 finding 666/663，但由于误标 `ARTEX_PROJECT_DENIED` 仅 1 次且立即结束；finding 669 attempts 已到 7（v16 一轮 3 次 + 之前 4 次），超总预算，不再自动重试（可手动重新提交）。
- **测试**：新增“被误标为 ARTEX_PROJECT_DENIED 的 HTML 403 仍可重试”用例；`go test ./server -run 'VulnhubSubmitRetry|VulnhubFailedSubmissionRetryable' -count=1` PASS；`go build ./...`；`tsc` 0；i18n 14/14；Next build 0。

## 16. ARTEX 自身缺陷修复（v0.3.43-vulnhub.19，2026-12-26）

诱因复盘：12-26 断连事件中，环境代理残留被 SDK 静默继承（§16.1）、WAF 挑战被报为通用 decode 错误（§16.2）、连败退避封顶 10min 且无可见恢复时点（§16.3）三者叠加放大故障与恢复时延。本版逐项修复 ARTEX 自身 10 项缺陷（平台/WAF/运维侧另案）。

### 16.1 出站代理显式化（P1-1，根因级）

- `client/vulnhub` 不再 `http.DefaultTransport.Clone()` 静默继承 `ProxyFromEnvironment`：**默认 `tr.Proxy=nil`=直连**，与 `selfupdate`/`egress_probe` 口径一致。
- 新增 `config.Vulnhub.Proxy`（`vulnhub.proxy`）+ env `ARTEX_VULNHUB_PROXY`（env 优先）；协议 http/https/socks5/socks5h，可带账密；解析复用 `selfupdate.ParseProxy`（`client/vulnhub.ParseProxy` 委托）。
- `Options.Proxy` 注入全部 5 个生产客户端构造点（submitter/heartbeat/scope/evidence/settings 测试连接）。
- `GET /api/vulnhub/status` 与 `GET/PUT /api/vulnhub/settings` 增 `proxy`（**掩码 host:port，账密不回显**）；PUT 空串=清除改直连；proxy 变更 `restart_required=true`（心跳/范围循环启动时缓存）。
- 传输错误包装 `via proxy <掩码串>` 明示来源（不含账密）。
- **迁移说明**：原依赖环境 `HTTP_PROXY/HTTPS_PROXY` 的部署升级 v19 后必须显式配置 `vulnhub.proxy` 或 `ARTEX_VULNHUB_PROXY`，否则改为直连（205 现网本就直连，无需迁移）。

### 16.2 WAF/挑战响应分类器（P1-2）

- `client/vulnhub/challenge.go`：`Content-Type: text/html`（任意状态码，含 200 JS 挑战）、HTTP 468、或 body 含 `acw_sc__v2`/`arg1`/`aliyun_waf_aa`/`SafeLine`/HTML doctype → 本地码 **`VULNHUB_WAF_CHALLENGE`**（保留原 status），message 为 actionable 文案「WAF 人机挑战…需平台侧白名单或规则放行…」。
- 挑战归**传输类**：heartbeat 不 halt/不停循环（即使 401/403 形态）、submit 不记门禁失败（state=failed 而非 blocked）、`IsRevoked`/`IsProjectDenied` 对挑战码返回 false。
- 专用退避：尊重 `Retry-After`，**封顶 2min**（`MaxChallengeBackoff`），区别于通用 10min；客户端 in-request 重试与心跳循环退避同口径。
- status `heartbeat.failure_class=challenge`；UI 连接卡挑战横幅（amber）+ 立即重试。

### 16.3 心跳可观测与快速恢复（P1-3）

- `heartbeat` 状态增 `next_attempt_at`（RFC3339）、`backoff_seconds`、`failure_class`（challenge/auth/transport）。
- UI 连接卡：离线时显示**下次重试倒计时**（每秒刷新）+「立即重试」按钮（`POST /api/vulnhub/heartbeat/retry`：重置退避+即时尝试；循环未运行返回 409 `VULNHUB_HEARTBEAT_NOT_RUNNING`）。
- 「测试连接」成功同样重置退避并触发即时心跳；成功心跳清零连败/退避字段。
- 挑战类退避封顶 2min（§16.2 联动）；通用退避序列不变（interval×2^n 封顶 10min）。
- **连败 ≥5 经 notify 渠道告警**（复用 notify 模块直发路径，每 5 次连败告警一次：5/10/15…；异步、best-effort、不阻塞循环）。
- 401 halt / 403 stop 语义不变（真实鉴权错误仍停；挑战形态不停）。

### 16.4 blockNewInRetest 默认 false（P2-4）

- `config.BlockNewInRetestEnabled()` nil→**false**（平台 D26 已放宽：retest-channel 谓词恒 false，复测期新发现平台可接受）。
- env/已保存值尊重：存量 `saved=true` 不强制迁移（设置提示可关）；`ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST` 覆盖。
- README v14「已删开关=false」口径与代码重新一致；设置页/同步规则帮助文案提示「平台已放宽复测期新发现」。

### 16.5 门禁对齐平台 typeDetails/cvss（P2-5）

- `GateInput`/`PushVulnInput` 增 `TypeDetails map[string]any`、`CvssScore *float64`；`GateForPayload` 透传。
- `evaluateProof` 命令组接受结构化证明（镜像平台 vuln-proof.ts 阈值）：weakpwd 口令列表（password 必填 + username + service/host/port）、host host+output、privilege output+context、network/cloud core+evidence；config 组接受 item+currentValue/expectedValue/location（或 item+≥40 字复现）。兼容扁平与类型命名空间两种输入形状。
- cvss 缺失仅 advisory warning「建议补充 CVSS 分值」（severity=info 除外），不阻断。
- 单条 submit 请求体可带 `cvssScore`/`typeDetails` 透传；bulk 显式 `vulns[]` 原样透传；`FindingView` 预留同名字段。

### 16.6 bulk 验证头 + 结果回写（P2-6）

- `PushVulnBulkAsync` 支持 `WithVerification`：bulk 请求携带与单条同口径的 `X-ARTEX-Verification` 头；批次级分类=全 reproduced→reproduced，否则取最强存在类（evidenced>inferred>unverified；显式 payload 按 evidenced 计）。
- job 结果回写：`GetJob`/`RetryJob`/BulkSubmit（dedup-hit 即时完成）响应携带 `results[]` 时，按 `externalId→platform_vuln_id` **幂等**回写 `vulnhub_submissions`（state=submitted、receipt 含 `bulk_job_id`、事件 `bulk_async_result_mapped`）；仅 finding 模式 externalId（`artex:<inst>:finding:<id>`）可映射，显式非 finding externalId 与错误行跳过。
- 同步页「已提交漏洞」计数天然包含 bulk 条目；UI 对 `receipt.bulk_job_id` 行显示「批量」徽标。

### 16.7 休眠越子集路由与死代码清理（P3-7）

平台 ARTEX 密钥白名单（AuthGuard，pull/upload/callback 三组）之外的写口必 403。本版删除：

| 删除项 | 原路由/方法 | 替代通道 |
|---|---|---|
| retest 直推 | SDK `PushRetest`（POST /vulns/:id/retests） | **ticket callback retest 透传**：`POST /api/exploration/findings/{id}/vulnhub/retest` 本地门禁后解析复测工单（请求 `ticketId` 或按 targetId 自动解析活跃工单），经 `POST /report-tickets/:id/callback` 的 `retest` 成员投递；无活跃工单 409 `RETEST_TICKET_REQUIRED`，工单不匹配 409 `RETEST_TICKET_MISMATCH` |
| 工单回复 | `POST /api/vulnhub/tickets/{id}/reply` + SDK `ReplyTicket` | 平台人工通道（峰巢控制台工单回复） |
| 工单状态 | SDK `UpdateTicketStatus`（PATCH /report-tickets/:id） | 平台人工通道 |
| 链路写 | `POST/PATCH /api/vulnhub/chains*`、`POST .../status`、`POST .../validate`、`POST /api/exploration/findings/{id}/vulnhub/chain` + SDK `PushChain/UpdateChain/UpdateChainStatus/ValidateChain/BuildChainInput` | 平台人工通道（链路创建/编辑/状态） |
| 证据挂载/签名/caption | `POST /api/vulnhub/evidences/attach`、`POST .../signed-url`、`PATCH .../{id}` + SDK `AttachEvidence/SignedEvidenceURLs/UpdateEvidence` | 平台人工通道；提交随附证据仍走 upload 白名单内的 `POST /projects/:id/evidences` |
| 死 SDK | `ValidateVuln`、旧 `ListTickets`/`GetTicket`（api.go 版）、`BuildRetestProofs` | 本地门禁/`ListTicketsFiltered`/`GetTicketDetail` 已覆盖 |

保留：全部只读 pull（vulns/chains/evidences/tickets/retests/snapshot 列表与详情）、证据上传、单条/bulk 提交、job 轮询/重试、callback、心跳。复测闭环（子集内 callback）测试绿；越子集调用 grep 零残留。

### 16.8 错误码映射表（P3-8）

| 本地码（ARTEX） | 平台来源 | HTTP | 含义与处置 |
|---|---|---|---|
| `ARTEX_PROJECT_DENIED` | 平台 403 `ARTEX_PROJECT_DENIED`（显式带未授权项目）；或本地 projectIds 白名单拦截 | 403 | 项目不在密钥授权列表/本地白名单；到峰巢「API 管理 → 项目授权」核对 |
| `PROJECT_AUTHORIZATION_REVOKED` | 提交前授权校验：平台 `/projects` 不再含该项目 | 409 | 平台已解除该项目授权；软连接/绑定保留、暂停推送；到峰巢「API 管理 → 项目授权」恢复或改绑 |
| `PROJECT_AUTH_CHECK_FAILED` | 提交前授权查询失败（网络/5xx 等） | 502 | 授权状态未知，保守暂停；检查连接后重试 |
| `ARTEX_KEY_REVOKED` / 401 halt | 平台 401（密钥吊销/过期） | 502+halted | 轮换密钥后自动清除旧 halt |
| `VULNHUB_WAF_CHALLENGE` | WAF 挑战页（本地分类，保留原 status） | 502（传输类） | 需平台白名单/规则放行；≤2min 退避自动重试，不熔断 |
| `VULNHUB_HALTED` | 本地持久化熔断生效中 | 409 | 轮换密钥或 `POST /api/vulnhub/halt/clear` |
| `TICKET_CALLBACK_REQUIRED` | 平台 409（活跃工单守卫） | 409 | 走 ticket callback 补料（响应带 ticket_id/callback_url） |
| `RETEST_TICKET_REQUIRED` / `RETEST_TICKET_MISMATCH` | 本地（v19 复测工单解析） | 409 | 先在平台创建复测工单或提供正确 ticketId |

UI 对 `ARTEX_PROJECT_DENIED`/`PROJECT_AUTHORIZATION_REVOKED`/`PROJECT_AUTH_CHECK_FAILED` 追加指路文案：到峰巢平台「API 管理」检查项目授权与密钥授权范围（pull/upload/callback）。

### 16.9 UI 硬编码与 i18n 审计（P3-9）

审计结论：基线 web/src 已无 `10.14.0.205` 硬编码占位（v5 已改域名）；`:8787` 仅存在于合法运行时逻辑（proxy.ts/api.ts）与日志页 MOCK 演示数据；vulnhub 各组件文案全量 t() 双语、状态色类均带 dark: 变体。本版新增 UI（代理输入/倒计时/挑战横幅/批量徽标/错误指路）全部走 i18n 与主题类。

### 16.10 /api/health 可观测性（P3-10）

- `GET /api/health` 无需管理员 JWT（可选 Basic Auth 门仍适用）：返回 `{ok, version, vulnhub_heartbeat:{running,halted,consecutive_failures,failure_class?,backoff_seconds?,last_success_at?,next_attempt_at?}}`——**不含密钥/base_url/项目明细/错误正文**。
- `GET /api/version` 保持管理员 JWT 鉴权不变。便于外部探活与档案核对。

## 17. 目标偏移治理（v0.3.43-vulnhub.20，2026-12-26）

> 本轮为 ARTEX **本地治理**，不改 `client/vulnhub` 契约（无新增/变更平台调用）；以下仅说明与峰巢项目授权的关系。完整说明见 `docs/GOAL-ALIGNMENT.md`。

- **两层授权取交集**：`vulnhub.scopeGuard`（项目级，全局）保持原规则；v20 新增**任务级目标边界**（`task_scope.boundary=true`）。两者都存在时，工具调用必须同时通过；`scopeGuard=false` 时任务边界仍独立生效。
- **错误码区分**：项目外 → 既有 `ARTEX_PROJECT_DENIED`；任务边界外 → 新本地错误码 `ARTEX_TASK_BOUNDARY_DENIED`（不提交峰巢）。两者都是平台范围治理决策，不是目标侧防御。
- **egress 第二道闸**：录制代理出站对任务边界外 host 返回 `task #N target boundary: host not in task boundary`；**不覆盖 TUN 透明网关**（边界强制以工具层 + 录制代理为准）。
- **边界来源**：goals 拆解器从目标/描述抽取（`source=goals`）、操作员手工（`manual`）、关联企业（`company`）、主 agent 经人确认（`human`）；`icp/keyword` 不参与硬匹配（只展示），仍由峰巢项目授权约束。worker 自动发现资产只进覆盖度（`boundary=false`），不再扩大授权边界；planner 不再拥有 `add_task_scope` / `add_company_scope`。
- **无边界旧任务**：仅告警不阻断（legacy）。**开关**：`task_boundary_guard=false` / `ARTEX_TASK_BOUNDARY_GUARD=0` 一键回旧行为；`vulnhub.scopeGuard` 语义不变。
- **意图预算/验收治理**：对峰巢提交契约无影响；`intent_budget_exhausted` 是任务级暂停原因，不代表提交或授权状态。
