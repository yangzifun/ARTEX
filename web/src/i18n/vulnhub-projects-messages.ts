// Translation keys for 峰巢同步 → 同步规则 (task ↔ project connections and per-project submission behavior).
export const vulnhubProjectsMessages: Record<string, readonly [string, string]> = {
  "vulnhubProjectsPanel.title": ["同步规则", "Sync rules"],
  "vulnhubProjectsPanel.description": [
    "用连线把任务连接到项目，并为每个项目单独设置提交行为：自动提交、批量提交与请求超时。",
    "Connect tasks to projects with lines and configure submission behavior per project: auto-submit, bulk submission and request timeout.",
  ],
  "vulnhubProjectsPanel.refresh": ["刷新", "Refresh"],
  "vulnhubProjectsPanel.refreshing": ["刷新中…", "Refreshing…"],
  "vulnhubProjectsPanel.refreshHint": [
    "重新读取任务、授权项目、绑定关系与项目规则；未保存的规则修改会被丢弃。",
    "Reload tasks, authorized projects, bindings and project rules. Unsaved rule edits are discarded.",
  ],
  "vulnhubProjectsPanel.loading": ["正在读取同步规则…", "Loading sync rules…"],
  "vulnhubProjectsPanel.loadFailedTitle": ["读取同步规则失败", "Could not load sync rules"],
  "vulnhubProjectsPanel.loadFailed": [
    "{{message}}。请确认后端服务正常运行后重试。",
    "{{message}}. Make sure the backend is running, then try again.",
  ],
  "vulnhubProjectsPanel.reload": ["重新加载", "Reload"],
  "vulnhubProjectsPanel.retry": ["重试", "Retry"],
  "vulnhubProjectsPanel.updatedAt": ["最近刷新：{{time}}", "Last refreshed: {{time}}"],
  "vulnhubProjectsPanel.error.field": ["字段：{{field}}", "Field: {{field}}"],
  "vulnhubProjectsPanel.error.missing": ["缺少字段：{{fields}}", "Missing fields: {{fields}}"],
  "vulnhubProjectsPanel.error.code": ["错误码：{{code}}", "Error code: {{code}}"],
  "vulnhubProjectsPanel.unconfiguredTitle": ["峰巢连接尚未配置", "VulnHub connection is not configured"],
  "vulnhubProjectsPanel.unconfiguredBody": [
    "请先在系统设置 → 峰巢对接 中保存峰巢地址与服务密钥；未配置时无法加载授权项目，已保存的任务绑定仍会保留。",
    "Save the VulnHub URL and service key under System settings → VulnHub integration first. Authorized projects cannot be loaded until then; saved task bindings are kept.",
  ],
  "vulnhubProjectsPanel.openConnectionSettings": ["前往峰巢对接设置", "Open VulnHub settings"],
  "vulnhubProjectsPanel.status.loadFailedTitle": ["读取峰巢连接状态失败", "Could not load VulnHub connection status"],
  "vulnhubProjectsPanel.status.loadFailed": [
    "{{message}}。任务与项目仍会显示，可重试加载。",
    "{{message}}. Tasks and projects are still shown; try again.",
  ],

  "vulnhubProjectsPanel.selection.none": [
    "点击左侧任务，再点击右侧项目完成连线；也可以拖动任务到项目。",
    "Select a task on the left, then click a project on the right to connect them. You can also drag a task onto a project.",
  ],
  "vulnhubProjectsPanel.selection.selected": [
    "已选任务：{{task}}，点击右侧项目完成连线",
    "Selected task: {{task}}. Click a project on the right to connect it.",
  ],
  "vulnhubProjectsPanel.selection.cancel": ["取消选择", "Clear selection"],
  "vulnhubProjectsPanel.selection.pickTaskFirst": [
    "请先点击左侧任务，再点击右侧项目完成连线",
    "Select a task on the left first, then click a project on the right to connect it.",
  ],
  "vulnhubProjectsPanel.selection.revokedTarget": [
    "该项目授权已解除，无法绑定；请选择其他已授权项目",
    "This project’s authorization was revoked and it cannot be bound. Choose another authorized project.",
  ],
  "vulnhubProjectsPanel.selection.connectLabel": [
    "将任务「{{task}}」连接到项目「{{project}}」",
    "Connect task “{{task}}” to project “{{project}}”",
  ],

  "vulnhubProjectsPanel.tasks.columnTitle": ["任务", "Tasks"],
  "vulnhubProjectsPanel.tasks.loadFailedTitle": ["任务列表加载失败", "Could not load tasks"],
  "vulnhubProjectsPanel.tasks.loadFailed": [
    "{{message}}。其他已加载的数据仍会显示，可重试加载。",
    "{{message}}. Other loaded data is still shown; try again.",
  ],
  "vulnhubProjectsPanel.tasks.mapLoadFailedTitle": ["任务项目绑定加载失败", "Could not load task–project bindings"],
  "vulnhubProjectsPanel.tasks.mapLoadFailed": [
    "{{message}}。任务仍可查看，但当前绑定可能不是最新；可重试加载。",
    "{{message}}. Tasks are still shown, but current bindings may be stale; try again.",
  ],
  "vulnhubProjectsPanel.tasks.empty": ["暂无任务，请先创建任务", "No tasks yet — create a task first"],
  "vulnhubProjectsPanel.tasks.emptyHint": [
    "创建任务后回到本页，点击任务再点击项目即可完成连线。",
    "Once a task exists, return here, click the task, then click the project to connect them.",
  ],
  "vulnhubProjectsPanel.tasks.dragTitle": [
    "点击选择任务，或拖动到右侧项目完成连线",
    "Click to select this task, or drag it onto a project on the right to connect it.",
  ],
  "vulnhubProjectsPanel.tasks.boundTo": ["已连接至 {{project}}", "Connected to {{project}}"],
  "vulnhubProjectsPanel.tasks.boundRevoked": [
    "已连接至 {{project}}（授权已解除，暂停推送）",
    "Connected to {{project}} (authorization revoked; sync paused)",
  ],
  "vulnhubProjectsPanel.tasks.unboundHint": [
    "未绑定项目；点击选择后连接右侧项目",
    "No project bound. Select this task, then connect it to a project on the right.",
  ],
  "vulnhubProjectsPanel.tasks.savingRow": ["正在连接…", "Connecting…"],
  "vulnhubProjectsPanel.tasks.bindSuccess": [
    "任务「{{task}}」已连接到项目「{{project}}」",
    "Task “{{task}}” connected to project “{{project}}”",
  ],
  "vulnhubProjectsPanel.tasks.bindFailed": [
    "连接任务「{{task}}」到项目「{{project}}」失败：{{message}}",
    "Could not connect task “{{task}}” to project “{{project}}”: {{message}}",
  ],

  "vulnhubProjectsPanel.projects.columnTitle": ["项目", "Projects"],
  "vulnhubProjectsPanel.projects.loadFailedTitle": ["项目列表加载失败", "Could not load projects"],
  "vulnhubProjectsPanel.projects.loadFailed": [
    "{{message}}。任务仍可查看，可重试加载。",
    "{{message}}. Tasks are still shown; try again.",
  ],
  "vulnhubProjectsPanel.projects.empty": ["暂无可同步的项目", "No projects available for sync"],
  "vulnhubProjectsPanel.projects.emptyHint": [
    "当前密钥尚未授权任何项目；请到峰巢为密钥授权项目后重新加载。",
    "No projects are authorized for the current key. Grant projects in VulnHub, then reload.",
  ],
  "vulnhubProjectsPanel.projects.nodeAriaLabel": ["项目 {{project}}", "Project {{project}}"],
  "vulnhubProjectsPanel.projects.connectBadge": ["点击连接", "Click to connect"],
  "vulnhubProjectsPanel.projects.connectedBadge": ["当前连接", "Connected"],
  "vulnhubProjectsPanel.projects.dropBadge": ["松开以连接", "Drop to connect"],
  "vulnhubProjectsPanel.projects.revokedBadge": ["授权已解除", "Authorization revoked"],
  "vulnhubProjectsPanel.projects.revokedNote": [
    "授权已解除（暂停推送，绑定保留）",
    "Authorization revoked (sync paused; bindings kept)",
  ],
  "vulnhubProjectsPanel.projects.rulesUnavailable": [
    "项目规则加载失败，暂时无法编辑；请重新加载。",
    "Project rules could not be loaded, so editing is unavailable; reload to try again.",
  ],

  "vulnhubProjectsPanel.phase.notStarted": ["未开始", "Not started"],
  "vulnhubProjectsPanel.phase.firstTest": ["初测", "Initial test"],
  "vulnhubProjectsPanel.phase.retest": ["复测", "Retest"],
  "vulnhubProjectsPanel.phase.delivered": ["已交付", "Delivered"],
  "vulnhubProjectsPanel.phase.inProgress": ["进行中", "In progress"],
  "vulnhubProjectsPanel.phase.active": ["进行中", "Active"],
  "vulnhubProjectsPanel.phase.completed": ["已完成", "Completed"],
  "vulnhubProjectsPanel.phase.paused": ["已暂停", "Paused"],
  "vulnhubProjectsPanel.phase.archived": ["已归档", "Archived"],
  "vulnhubProjectsPanel.phase.testing": ["测试中", "Testing"],
  "vulnhubProjectsPanel.phase.pending": ["待开始", "Pending"],
  "vulnhubProjectsPanel.phase.draft": ["草稿", "Draft"],
  "vulnhubProjectsPanel.phase.closed": ["已关闭", "Closed"],

  "vulnhubProjectsPanel.rules.defaultsHint": [
    "默认自动提交、批量提交、超时 30s；每个项目可单独设置",
    "Defaults: auto-submit on, bulk submission on, 30s timeout; each project can be configured separately",
  ],
  "vulnhubProjectsPanel.rules.loadFailedTitle": ["项目同步规则加载失败", "Could not load project sync rules"],
  "vulnhubProjectsPanel.rules.loadFailed": [
    "{{message}}。任务连接仍可查看，但项目规则暂时无法编辑；可重试加载。",
    "{{message}}. Task connections are still shown, but project rules cannot be edited right now; try again.",
  ],
  "vulnhubProjectsPanel.rules.title": ["本项目提交行为", "Submission behavior for this project"],
  "vulnhubProjectsPanel.rules.autoSubmit.label": ["自动提交", "Auto-submit"],
  "vulnhubProjectsPanel.rules.autoSubmit.help": [
    "自动提交连接任务的新发现到本项目",
    "Automatically submit new findings from connected tasks to this project",
  ],
  "vulnhubProjectsPanel.rules.bulkAsync.label": ["批量提交", "Bulk submission"],
  "vulnhubProjectsPanel.rules.bulkAsync.help": [
    "批量提交时优先使用峰巢异步任务接口",
    "Prefer VulnHub’s asynchronous job endpoint for bulk submissions",
  ],
  "vulnhubProjectsPanel.rules.timeout.label": ["请求超时", "Request timeout"],
  "vulnhubProjectsPanel.rules.timeout.help": ["范围 1–300 秒", "1–300 seconds"],
  "vulnhubProjectsPanel.rules.timeout.unit": ["秒", "seconds"],
  "vulnhubProjectsPanel.rules.save": ["保存规则", "Save rules"],
  "vulnhubProjectsPanel.rules.saving": ["保存中…", "Saving…"],
  "vulnhubProjectsPanel.rules.unsaved": ["有未保存的修改", "Unsaved changes"],
  "vulnhubProjectsPanel.rules.saved": [
    "项目「{{project}}」的提交行为已保存",
    "Submission behavior for “{{project}}” saved",
  ],
  "vulnhubProjectsPanel.rules.saveFailed": [
    "保存项目「{{project}}」的提交行为失败：{{message}}",
    "Could not save submission behavior for “{{project}}”: {{message}}",
  ],
  "vulnhubProjectsPanel.validation.timeout": [
    "请求超时必须是 1–300 之间的整数",
    "Timeout must be a whole number between 1 and 300",
  ],
  "vulnhubProjectsPanel.rules.edit": ["编辑", "Edit"],
  "vulnhubProjectsPanel.rules.on": ["开", "On"],
  "vulnhubProjectsPanel.rules.off": ["关", "Off"],
  "vulnhubProjectsPanel.rules.autoSummary": ["自动提交 {{value}}", "Auto-submit {{value}}"],
  "vulnhubProjectsPanel.rules.bulkSummary": ["批量提交 {{value}}", "Bulk submission {{value}}"],
  "vulnhubProjectsPanel.rules.timeoutSummary": ["超时 {{value}} 秒", "Timeout {{value}}s"],
  "vulnhubProjectsPanel.edit.title": ["编辑同步动作", "Edit sync actions"],
  "vulnhubProjectsPanel.edit.description": [
    "配置项目「{{project}}」的提交行为；保存后立即生效并返回同步规则。",
    "Configure submission behavior for project “{{project}}”. It takes effect on save and returns to Sync rules.",
  ],
  "vulnhubProjectsPanel.edit.back": ["返回同步规则", "Back to Sync rules"],
  "vulnhubProjectsPanel.edit.notFound": ["项目不存在或已不在当前列表中。", "The project no longer exists or is not in the current list."],
  "vulnhubProjectsPanel.rules.autoRetryHint": [
    "提交失败会自动重试：仅瞬时错误（超时、限流、5xx、网络/解析错误）；单次最多 3 次尝试，后台每次最多重试至总计 6 次；验证/门禁/授权类错误不会重试。",
    "Failed submissions are retried automatically for transient errors only (timeout, rate limit, 5xx, network/parse errors): up to 3 attempts per call and up to 6 total attempts with background retries. Validation, gate and authorization errors are not retried.",
  ],
};
