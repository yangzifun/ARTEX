// Translation keys for the VulnHub vulnerabilities / submission records page (/function/vulnhub).
// Add [zh-CN, en] pairs here with the `vulnhubPage.` prefix.
export const vulnhubPageMessages: Record<string, readonly [string, string]> = {
  // Header and shared actions
  "vulnhubPage.title": ["峰巢漏洞", "VulnHub vulnerabilities"],
  "vulnhubPage.description": [
    "只读查看峰巢平台上的漏洞与详情，并追踪本机提交记录。",
    "Browse vulnerabilities and details from the VulnHub platform, and track local submission records.",
  ],
  "vulnhubPage.refresh": ["刷新", "Refresh"],
  "vulnhubPage.refreshing": ["刷新中…", "Refreshing…"],
  "vulnhubPage.actions.openSettings": ["前往峰巢对接设置", "Open VulnHub integration settings"],
  "vulnhubPage.actions.retry": ["重试", "Retry"],
  "vulnhubPage.actions.view": ["查看", "View"],
  "vulnhubPage.actions.close": ["关闭", "Close"],
  "vulnhubPage.actions.search": ["搜索", "Search"],
  "vulnhubPage.actions.resetFilters": ["重置筛选", "Reset filters"],
  "vulnhubPage.actions.openFindings": ["前往发现页", "Open findings"],
  "vulnhubPage.common.unknown": ["未知", "Unknown"],
  "vulnhubPage.common.yes": ["是", "Yes"],
  "vulnhubPage.common.no": ["否", "No"],

  // Tabs
  "vulnhubPage.tabs.remote": ["峰巢漏洞", "VulnHub vulnerabilities"],
  "vulnhubPage.tabs.submissions": ["提交记录", "Submission records"],

  // Integration status banners
  "vulnhubPage.status.unconfiguredTitle": ["尚未配置峰巢对接", "VulnHub integration is not configured"],
  "vulnhubPage.status.unconfiguredDescription": [
    "配置峰巢平台地址与 API 密钥后，即可获取远程漏洞与详情。提交记录仍可查看。",
    "Configure the VulnHub base URL and API key to fetch remote vulnerabilities and details. Submission records remain available.",
  ],
  "vulnhubPage.status.loadFailedTitle": ["峰巢对接状态加载失败", "Failed to load VulnHub integration status"],
  "vulnhubPage.status.loadFailedDescription": [
    "{{message}}。仍可查看本地提交记录，或前往系统设置检查配置。",
    "{{message}}. Local submission records are still available, or check the integration settings.",
  ],

  // Remote vulnerability list
  "vulnhubPage.remote.notConfiguredTitle": [
    "配置峰巢对接后即可查看远程漏洞",
    "Configure VulnHub to browse remote vulnerabilities",
  ],
  "vulnhubPage.remote.notConfiguredDescription": [
    "当前尚未配置峰巢平台连接。你仍可切换到「提交记录」查看本地提交历史。",
    "The VulnHub connection is not configured yet. You can still open Submission records to view local submission history.",
  ],
  "vulnhubPage.remote.note": [
    "只读从峰巢获取；不写入 ARTEX 本地发现",
    "Fetched read-only from VulnHub; nothing is written to local ARTEX findings",
  ],
  "vulnhubPage.remote.total": ["共 {{total}} 条", "Total: {{total}}"],
  "vulnhubPage.remote.loading": ["正在加载峰巢漏洞…", "Loading VulnHub vulnerabilities…"],
  "vulnhubPage.remote.loadFailedTitle": ["加载峰巢漏洞失败", "Could not load VulnHub vulnerabilities"],
  "vulnhubPage.remote.loadFailedDescription": [
    "请稍后重试，或检查峰巢对接配置。{{message}}",
    "Try again later or check the VulnHub integration settings. {{message}}",
  ],
  "vulnhubPage.remote.emptyTitle": ["暂无峰巢漏洞", "No vulnerabilities yet"],
  "vulnhubPage.remote.emptyDescription": [
    "当前项目在峰巢平台还没有漏洞记录。",
    "This project has no vulnerabilities on VulnHub yet.",
  ],
  "vulnhubPage.remote.emptyFilteredTitle": ["没有符合条件的漏洞", "No matching vulnerabilities"],
  "vulnhubPage.remote.emptyFilteredDescription": [
    "请调整关键词或筛选条件后重试。",
    "Adjust the search term or filters and try again.",
  ],
  "vulnhubPage.remote.untitled": ["（无标题）", "(Untitled)"],

  // Remote list filters
  "vulnhubPage.filters.project": ["项目", "Project"],
  "vulnhubPage.filters.projectPlaceholder": ["选择项目", "Select a project"],
  "vulnhubPage.filters.projectDefault": ["默认项目（服务端）", "Default project (server)"],
  "vulnhubPage.filters.projectFallback": ["默认项目（{{id}}）", "Default project ({{id}})"],
  "vulnhubPage.filters.projectsLoadFailed": [
    "项目列表加载失败，仅显示默认项目。",
    "Could not load the project list; showing only the default project.",
  ],
  "vulnhubPage.filters.searchPlaceholder": ["搜索编号、标题、外部标识…", "Search code, title, or external ID…"],
  "vulnhubPage.filters.searchAria": ["搜索峰巢漏洞", "Search VulnHub vulnerabilities"],
  "vulnhubPage.filters.severity": ["严重性", "Severity"],
  "vulnhubPage.filters.status": ["状态", "Status"],
  "vulnhubPage.filters.flowState": ["流程", "Flow state"],
  "vulnhubPage.filters.allSeverities": ["全部严重性", "All severities"],
  "vulnhubPage.filters.allStatuses": ["全部状态", "All statuses"],
  "vulnhubPage.filters.allFlowStates": ["全部流程", "All flow states"],

  // Remote table
  "vulnhubPage.table.code": ["编号", "Code"],
  "vulnhubPage.table.title": ["标题", "Title"],
  "vulnhubPage.table.severity": ["严重性", "Severity"],
  "vulnhubPage.table.status": ["状态", "Status"],
  "vulnhubPage.table.flowState": ["流程", "Flow state"],
  "vulnhubPage.table.externalId": ["外部标识", "External ID"],
  "vulnhubPage.table.actions": ["操作", "Actions"],
  "vulnhubPage.table.viewVuln": ["查看漏洞 {{code}}", "View vulnerability {{code}}"],

  // Severity labels
  "vulnhubPage.severity.critical": ["严重", "Critical"],
  "vulnhubPage.severity.high": ["高危", "High"],
  "vulnhubPage.severity.medium": ["中危", "Medium"],
  "vulnhubPage.severity.low": ["低危", "Low"],
  "vulnhubPage.severity.info": ["信息", "Info"],

  // Remote vulnerability status labels
  "vulnhubPage.vulnStatus.open": ["新发现", "New"],
  "vulnhubPage.vulnStatus.confirmed": ["已验证", "Confirmed"],
  "vulnhubPage.vulnStatus.rejected": ["误报", "Rejected"],
  "vulnhubPage.vulnStatus.fixed": ["已修复", "Fixed"],

  // Remote vulnerability flow labels
  "vulnhubPage.flowState.discovered": ["漏洞发现", "Discovered"],
  "vulnhubPage.flowState.auditing": ["审计中", "Auditing"],
  "vulnhubPage.flowState.sent_back": ["已打回", "Sent back"],
  "vulnhubPage.flowState.retest_pending": ["待复测", "Retest pending"],
  "vulnhubPage.flowState.passed": ["审计通过", "Passed"],
  "vulnhubPage.flowState.delivered": ["已交付", "Delivered"],
  "vulnhubPage.flowState.false_positive": ["误报", "False positive"],

  // Vulnerability detail dialog
  "vulnhubPage.detail.title": ["漏洞详情", "Vulnerability details"],
  "vulnhubPage.detail.description": ["峰巢漏洞详情与证据", "VulnHub vulnerability details and evidence"],
  "vulnhubPage.detail.loading": ["正在加载漏洞详情…", "Loading vulnerability details…"],
  "vulnhubPage.detail.loadFailedTitle": ["加载漏洞详情失败", "Could not load vulnerability details"],
  "vulnhubPage.detail.loadFailedDescription": ["请稍后重试。{{message}}", "Try again later. {{message}}"],
  "vulnhubPage.detail.section.overview": ["基本信息", "Overview"],
  "vulnhubPage.detail.section.evidence": ["证据", "Evidence"],
  "vulnhubPage.detail.field.vulnId": ["漏洞 ID", "Vulnerability ID"],
  "vulnhubPage.detail.field.code": ["编号", "Code"],
  "vulnhubPage.detail.field.title": ["标题", "Title"],
  "vulnhubPage.detail.field.severity": ["严重性", "Severity"],
  "vulnhubPage.detail.field.status": ["状态", "Status"],
  "vulnhubPage.detail.field.flowState": ["流程", "Flow state"],
  "vulnhubPage.detail.field.vulnType": ["漏洞类型", "Vulnerability type"],
  "vulnhubPage.detail.field.location": ["位置", "Location"],
  "vulnhubPage.detail.field.externalId": ["外部标识", "External ID"],
  "vulnhubPage.detail.field.projectName": ["项目名称", "Project name"],
  "vulnhubPage.detail.field.projectCode": ["项目编号", "Project code"],
  "vulnhubPage.detail.field.projectId": ["项目 ID", "Project ID"],
  "vulnhubPage.detail.field.projectVerified": ["项目归属校验", "Project ownership check"],
  "vulnhubPage.detail.projectUnverifiedHint": [
    "平台未返回漏洞所属项目，无法校验项目归属。",
    "The platform did not return the owning project, so ownership could not be verified.",
  ],
  "vulnhubPage.detail.field.dedup": ["去重结果", "Deduplication"],
  "vulnhubPage.detail.field.idempotent": ["幂等命中", "Idempotent hit"],
  "vulnhubPage.detail.extraFields": ["其他平台字段（{{count}}）", "Other platform fields ({{count}})"],
  "vulnhubPage.detail.extraFieldsHint": ["原始 JSON，仅供排查使用", "Raw JSON for troubleshooting only"],

  // Evidence list inside the detail dialog
  "vulnhubPage.evidence.total": ["共 {{total}} 个证据", "Total evidence: {{total}}"],
  "vulnhubPage.evidence.loading": ["正在加载证据…", "Loading evidence…"],
  "vulnhubPage.evidence.loadFailedTitle": ["加载证据失败", "Could not load evidence"],
  "vulnhubPage.evidence.loadFailedDescription": ["请稍后重试。{{message}}", "Try again later. {{message}}"],
  "vulnhubPage.evidence.emptyTitle": ["暂无证据", "No evidence"],
  "vulnhubPage.evidence.emptyDescription": [
    "该漏洞在峰巢平台尚未关联证据。",
    "No evidence is linked to this vulnerability on VulnHub.",
  ],
  "vulnhubPage.evidence.unknownFilename": ["未命名证据", "Untitled evidence"],
  "vulnhubPage.evidence.kind.screenshot": ["截图", "Screenshot"],
  "vulnhubPage.evidence.kind.http": ["HTTP 报文", "HTTP exchange"],
  "vulnhubPage.evidence.kind.file": ["文件", "File"],

  // Submission records tab
  "vulnhubPage.submissions.title": ["本地提交记录", "Local submission records"],
  "vulnhubPage.submissions.note": [
    "记录保存在 ARTEX 本地数据库，最多加载最近 200 条。",
    "Records are stored in the local ARTEX database; the latest 200 are loaded.",
  ],
  "vulnhubPage.submissions.total": ["共 {{total}} 条记录", "Total records: {{total}}"],
  "vulnhubPage.submissions.showing": [
    "仅加载最近 {{shown}} 条，共 {{total}} 条",
    "Showing the latest {{shown}} of {{total}} records",
  ],
  "vulnhubPage.submissions.refresh": ["刷新记录", "Refresh records"],
  "vulnhubPage.submissions.loading": ["正在加载提交记录…", "Loading submission records…"],
  "vulnhubPage.submissions.loadFailedTitle": ["加载提交记录失败", "Could not load submission records"],
  "vulnhubPage.submissions.loadFailedDescription": [
    "{{message}}。提交记录接口依赖本地数据库，请稍后重试。",
    "{{message}}. The submission records endpoint depends on the local database; please try again later.",
  ],
  "vulnhubPage.submissions.emptyTitle": ["暂无提交记录", "No submission records yet"],
  "vulnhubPage.submissions.emptyDescription": [
    "当 ARTEX 将发现提交到峰巢平台后，提交状态与结果会记录在这里。",
    "Once ARTEX submits findings to VulnHub, their submission status and results will appear here.",
  ],
  "vulnhubPage.submissions.column.finding": ["发现", "Finding"],
  "vulnhubPage.submissions.column.state": ["提交状态", "State"],
  "vulnhubPage.submissions.column.platform": ["平台编号 / 漏洞 ID", "Platform code / vuln ID"],
  "vulnhubPage.submissions.column.verification": ["验证", "Verification"],
  "vulnhubPage.submissions.column.attempts": ["尝试", "Attempts"],
  "vulnhubPage.submissions.column.lastError": ["最近错误", "Last error"],
  "vulnhubPage.submissions.column.updatedAt": ["更新时间", "Updated"],

  // Submission state labels
  "vulnhubPage.submissionState.pending": ["待提交", "Pending"],
  "vulnhubPage.submissionState.submitting": ["提交中", "Submitting"],
  "vulnhubPage.submissionState.submitted": ["已提交", "Submitted"],
  "vulnhubPage.submissionState.blocked": ["已拦截", "Blocked"],
  "vulnhubPage.submissionState.failed": ["提交失败", "Failed"],
  "vulnhubPage.submissionState.conflict": ["冲突", "Conflict"],
  "vulnhubPage.submissionState.halted": ["已暂停", "Halted"],

  // Verification labels
  "vulnhubPage.verification.reproduced": ["已复现", "Reproduced"],
  "vulnhubPage.verification.evidenced": ["有证据", "Evidenced"],
  "vulnhubPage.verification.inferred": ["推断", "Inferred"],
  "vulnhubPage.verification.unverified": ["未验证", "Unverified"],
};
