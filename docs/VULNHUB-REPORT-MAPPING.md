# ARTEX → 峰巢（VulnHub）报告字段与复测口径对齐

> 对应《ARTEX二次开发方案》M10。实现以 `client/vulnhub/mapping.go`、`retest.go`、`gate.go` 为准；本文件说明「ARTEX finding/report」如何映射到峰巢报告布局，供提示词、人工审核与后续版式调整使用。

## 1. 初测字段映射（`BuildVulnSubmission`）

| ARTEX 来源 | 峰巢字段 | 说明 / 门禁要点 |
|---|---|---|
| `Finding.Title`（空则 `VulnClass`） | `title` | 截断 300 字；必须非空 |
| `Finding.Severity` | `severity` | 归一为 `critical/high/medium/low/info` |
| `Finding` 的证明流量 URL（proof→verification→supporting→baseline）或资产 | `location` | 可定位到 URL/资产；无证明流量时回退资产标签 |
| `VulnClass` + 标题 | `vulnType` | `VulnTypeOf` 启发式映射；类型主证明由 gate 检查 |
| `Summary` / 报告「概述」/ 整篇报告 | `description` | 不足 50 字自动补充概述或报告摘要 |
| 报告「影响/危害」 | `impact` | 无则留空（门禁不强制） |
| 报告「复现/验证」→ 报告原文 → 证据文本 → 首条完整测试用例请求 | `reproduction` | 必须有可复现步骤/报文 |
| 报告「根因分析」 | 追加到 `reproduction` 的「根因分析」小节 | 不单独丢弃 |
| 报告「修复建议/安全建议/…」 | `remediation` | 门禁要求非空 |
| `Finding.Evidence`（文本/凭证） | `poc` | 与 `accessProof` 互为补充 |
| 报告「访问证明」 | `accessProof` | 类型主证明（如越权/凭证）走此处 |
| 绑定流量 `Traffic[]`（req/resp/role/note/method/url） | `testCases[]`（order/name/request/response/note） | 请求/响应成对才满足 http 主证明；部分报文可作复现辅助 |
| 证据上传后的 `evidenceIds` | `evidenceIds[]` | 证据先 `UploadEvidence` 再带 id 提交；≥1 |
| `instanceId` + finding id | `externalId` = `artex:{instance}:finding:{id}` | 幂等键；重放同 id |
| `Finding.CreatedAt` | `discoveredAt` | RFC3339 UTC |
| 本地 `VerificationFactsOf` | `X-ARTEX-Verification` 请求头（`reproduced/evidenced/inferred/unverified`） | 只作提交监控元数据；峰巢不回写退役的 `verification` 列 |

门禁见 `gate.go`（当前平台 **10 要素 + 类型主证明**，非旧方案六要素）；本地 `EvaluateGate` 失败 → 422，零远端写。
`poc`、`accessProof` 与 `reproduction` 切忌复制粘贴同一段误填；`report` 标题解析支持中英文常见小节（概述/影响/复现/根因/修复/访问证明）。

## 2. 报告布局对齐建议

1. 初测报告按峰巢报告视图顺序组织：`概述 → 影响 → 复现步骤 → 根因/访问证明 → 修复建议 → 测试用例/证据`；当前映射已从小节抽取并保留原文兜底。
2. 复测报告使用**本轮**证据与测试用例，不覆盖初测快照；初测快照由峰巢 `/initial-snapshot` 冻结。
3. `verification` 不伪填、不补写；只按真实证据由 `MapVerification` 计算并放请求头。
4. 工单活跃时补料走 `POST /report-tickets/{ticketId}/callback`（SDK `CallbackTicket`），不要同 externalId 重推 409。
5. 报告正文与测试用例中的 Authorization/Cookie/密钥须脱敏；`client/vulnhub` 错误脱敏不替代人工检查。

## 3. 复测口径（D100 / 证据角色）

- 平台复测提交 `PushRetest` 需 D100 要素（结果、摘要、方法、本轮测试用例/PoC、证据角色）。本地 `EvaluateRetestGate` 先校验，失败 422 零远端写。
- 证据角色：`proof`（本轮证明）、`verification`（验证/修复复核）、`supporting`（辅助）、`baseline`（基线，可复用初测快照）；角色需与平台 `RetestEvidenceRole` 一致。
- **D26**：复测阶段禁止新发现；ARTEX 默认 `blockNewInRetest=true`，本地 409 `RETEST_NEW_VULN_FORBIDDEN`，不依赖平台已放宽的口径。
- 复测端点要求 finding 已有 `vulnhub_submissions.platform_vuln_id` 且与 body `vulnId` 一致，否则 409（`RETEST_REQUIRES_SUBMISSION` / `RETEST_VULN_MISMATCH`）。
- 复测报告只引用本轮测试用例（`thisRound`/`poc`）；初测快照只作为只读基线。

## 4. 尚未对齐 / 后续

- 峰巢报告导出（PDF/DOCX）版式未在 ARTEX 侧重写；ARTEX 仍以 finding 报告 + 结构化 testCases 提交，峰巢报告中心负责版式。
- 自动报告生成时截图缺失的处理：当前提示词要求在报告填写真实证据；Yakit 截图工具在现网 11432 MCP 不可用（见 `verify/yakit-probe-20261223.log`），需 GUI/mini-yakit 后再启用截图证据。
- M10 的版式级对齐（章节标题、证据图片排版）待与峰巢报告模板责任人确认后实施；字段级对齐已按上表落定。
