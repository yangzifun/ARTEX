package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// Limits mirror the platform's chain DTOs and TSF's workbench chain service.
const (
	maxVulnhubChainSteps         = 50
	maxVulnhubChainName          = 300
	maxVulnhubChainExternalID    = 200
	maxVulnhubChainListPageSize  = 50
	maxVulnhubChainListQ         = 500
	maxVulnhubChainStatusNote    = 1000
	maxVulnhubChainStepTitle     = 200
	maxVulnhubChainPrivilegeText = 500
)

// vulnhubChainTextLimits are TSF's CHAIN_TEXT_LIMITS (name is also the
// platform DTO's @MaxLength(300)).
var vulnhubChainTextLimits = map[string]int{
	"name": 300, "goal": 2000, "entryPoint": 2000,
	"prerequisites": 20000, "impact": 20000, "description": 20000,
	"keyCommand": 20000, "keyResult": 20000, "judgmentBasis": 20000,
}

// vulnhubChainAPI is the chain subset of *vulnhub.Client. It is kept separate
// from vulnhubAPI / vulnhubRetestAPI so the existing submission and retest
// fakes keep working; *vulnhub.Client satisfies all three.
type vulnhubChainAPI interface {
	ListChains(ctx context.Context, projectID string, f vulnhub.ChainListFilter) (*vulnhub.ChainList, error)
	GetChain(ctx context.Context, chainID string) (*vulnhub.ChainDetail, error)
	PushChain(ctx context.Context, projectID string, in vulnhub.PushChainInput, opts ...vulnhub.CallOption) (*vulnhub.Chain, error)
	UpdateChain(ctx context.Context, chainID string, in vulnhub.UpdateChainInput, opts ...vulnhub.CallOption) (*vulnhub.ChainDetail, error)
	UpdateChainStatus(ctx context.Context, chainID string, in vulnhub.ChainStatusInput, opts ...vulnhub.CallOption) (*vulnhub.ChainDetail, error)
	ValidateChain(ctx context.Context, projectID string, in vulnhub.PushChainInput, opts ...vulnhub.CallOption) (*vulnhub.ChainValidationResult, error)
}

// Compile-time proof that the production SDK client still satisfies the chain
// surface (the handler factory asserts it at runtime too).
var _ vulnhubChainAPI = (*vulnhub.Client)(nil)

// vulnhubChainError is the structured error surfaced by the chain
// orchestration. The handler serializes Status/Code/Message/Missing/...
// the same way the submission/retest handlers do.
type vulnhubChainError struct {
	Status         int
	Code           string
	Message        string
	Missing        []vulnhub.Missing
	Warnings       []string
	Details        any
	UpstreamStatus int
	Halted         bool
	Err            error
}

func (e *vulnhubChainError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *vulnhubChainError) Unwrap() error { return e.Err }

// vulnhubChains implements TSF-parity chain management on top of the VulnHub
// SDK. Like the submitter/retester it is independent of Server so unit tests
// can drive it with a fake API/store and no PostgreSQL.
type vulnhubChains struct {
	cfg     config.Vulnhub
	api     vulnhubChainAPI
	store   vulnhubStore
	build   func(ctx context.Context, findingID int64) (*vulnhub.FindingView, error)
	now     func() time.Time
	keyHash string
	logf    func(format string, args ...any)
}

// newVulnhubChains builds the production chain service from the same
// config/client/store the submission flow uses.
func (s *Server) newVulnhubChains() (*vulnhubChains, error) {
	sub, err := s.newVulnhubSubmitter()
	if err != nil {
		return nil, err
	}
	api, ok := sub.api.(vulnhubChainAPI)
	if !ok {
		return nil, errors.New("vulnhub client does not support chain operations")
	}
	return &vulnhubChains{
		cfg: sub.cfg, api: api, store: sub.store, build: sub.build,
		now: sub.now, keyHash: sub.keyHash, logf: sub.logf,
	}, nil
}

func (c *vulnhubChains) timeNow() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *vulnhubChains) ensureConfigured() error {
	if c == nil || !c.cfg.Configured() || c.api == nil {
		return &vulnhubChainError{
			Status: http.StatusServiceUnavailable, Code: "VULNHUB_NOT_CONFIGURED",
			Message: "VulnHub 未配置：请设置 vulnhub.baseUrl 与 vulnhub.apiKey",
		}
	}
	return nil
}

// resolveProject reuses the submitter's requested → default → single project
// resolution and allowlist check (vulnhub.projectIds).
func (c *vulnhubChains) resolveProject(requested string) (string, error) {
	p, err := (&vulnhubSubmitter{cfg: c.cfg}).resolveProject(requested)
	if err != nil {
		var se *vulnhubSubmitError
		if errors.As(err, &se) {
			return "", &vulnhubChainError{Status: se.Status, Code: se.Code, Message: se.Message, Err: err}
		}
		return "", err
	}
	return p, nil
}

// activeHalt returns the persisted halt unless it belongs to a rotated key
// (the submitter clears a stale halt the same way).
func (c *vulnhubChains) activeHalt(ctx context.Context) (*db.VulnhubHalt, error) {
	if c.store == nil {
		return nil, nil
	}
	halt, err := c.store.GetVulnhubHalt(ctx)
	if err != nil {
		return nil, &vulnhubChainError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交熔断状态失败", Err: err}
	}
	if halt == nil {
		return nil, nil
	}
	if halt.KeyHash != "" && halt.KeyHash != c.keyHash {
		// A rotated API key clears the stale halt automatically.
		_ = c.store.ClearVulnhubHalt(ctx)
		return nil, nil
	}
	return halt, nil
}

// checkWritable blocks chain writes while the 401 halt is active. Reads
// (list/get/validate) are not blocked, matching the retest orchestration.
func (c *vulnhubChains) checkWritable(ctx context.Context) error {
	halt, err := c.activeHalt(ctx)
	if err != nil {
		return err
	}
	if halt == nil {
		return nil
	}
	return &vulnhubChainError{
		Status: http.StatusConflict, Code: "VULNHUB_HALTED", Halted: true,
		Message: "VulnHub 自动提交已熔断：" + halt.Code + "（" + halt.Message + "）；请轮换 API Key 或调用 POST /api/vulnhub/halt/clear 后重试",
	}
}

// projectAllowed reports whether projectID is inside the configured
// vulnhub.projectIds allowlist. It fails closed when no allowlist is configured
// so an id-addressed chain can never bypass project scoping.
func (c *vulnhubChains) projectAllowed(projectID string) bool {
	p := strings.TrimSpace(projectID)
	if p == "" || len(c.cfg.ProjectIDs) == 0 {
		return false
	}
	for _, allowed := range c.cfg.ProjectIDs {
		if strings.TrimSpace(allowed) == p {
			return true
		}
	}
	return false
}

// remoteError converts an upstream error into the endpoint error shape. A 401
// persists the global halt exactly like the submission flow (and returns 502
// with halted=true); 403/404/409/429 and platform 400 codes are preserved.
func (c *vulnhubChains) remoteError(ctx context.Context, err error, op string) *vulnhubChainError {
	var ae *vulnhub.APIError
	if errors.As(err, &ae) {
		re := &vulnhubChainError{
			Message: nonEmpty(ae.Message, http.StatusText(ae.Status)), Code: ae.Code,
			Missing: ae.Missing, UpstreamStatus: ae.Status, Err: err,
		}
		if ae.Details != "" {
			re.Details = ae.Details
		}
		if vulnhub.IsRevoked(err) {
			code := nonEmpty(ae.Code, "ARTEX_KEY_REVOKED")
			re.Status = http.StatusBadGateway
			re.Code = code
			re.Message = "VulnHub 密钥无效或已吊销，自动提交已熔断"
			re.Halted = true
			if c.store != nil {
				if herr := c.store.SetVulnhubHalt(ctx, db.VulnhubHalt{Code: code, Message: ae.Message, At: c.timeNow(), KeyHash: c.keyHash}); herr != nil && c.logf != nil {
					c.logf("[vulnhub] persist halt after chain %s: %v", op, herr)
				}
			}
			return re
		}
		if vulnhub.IsProjectDenied(err) {
			re.Status = http.StatusForbidden
			re.Code = nonEmpty(ae.Code, "ARTEX_PROJECT_DENIED")
			return re
		}
		switch ae.Status {
		case http.StatusBadRequest:
			// Platform validation codes (CHAIN_ELEMENTS_MISSING,
			// CHAIN_INVALID_TRANSITION, TICKET_CALLBACK_REQUIRED, ...) are kept
			// verbatim; missing/details carry the actionable payload.
			re.Status = http.StatusBadRequest
			re.Code = nonEmpty(ae.Code, "VULNHUB_BAD_REQUEST")
		case http.StatusNotFound:
			re.Status = http.StatusNotFound
			re.Code = nonEmpty(ae.Code, "CHAIN_NOT_FOUND")
		case http.StatusConflict:
			re.Status = http.StatusConflict
			re.Code = nonEmpty(ae.Code, "VULNHUB_CONFLICT")
		case http.StatusTooManyRequests:
			re.Status = http.StatusTooManyRequests
			re.Code = nonEmpty(ae.Code, "VULNHUB_RATE_LIMITED")
		default:
			re.Status = http.StatusBadGateway
			re.Code = nonEmpty(ae.Code, "VULNHUB_UPSTREAM_ERROR")
		}
		return re
	}
	return &vulnhubChainError{
		Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
		Message: "VulnHub 请求失败: " + err.Error(), Err: err,
	}
}

// --- validation helpers ---

func vulnhubChainValidationError(message, field string, extra map[string]any) *vulnhubChainError {
	details := map[string]any{}
	if field != "" {
		details["field"] = field
	}
	for k, v := range extra {
		details[k] = v
	}
	return &vulnhubChainError{Status: http.StatusBadRequest, Code: "VALIDATION_ERROR", Message: message, Details: details}
}

func vulnhubChainTextTooLong(field, value string, limit int) *vulnhubChainError {
	if utf8.RuneCountInString(value) <= limit {
		return nil
	}
	return vulnhubChainValidationError(fmt.Sprintf("%s 长度不能超过 %d", field, limit), field, map[string]any{"max": limit})
}

func vulnhubChainStepValidationError(index int, field, message string) *vulnhubChainError {
	path := fmt.Sprintf("steps[%d].%s", index, field)
	return vulnhubChainValidationError("链路步骤校验失败："+path+"："+message, path, map[string]any{"path": path})
}

// validateVulnhubChainCreateInput enforces the DTO-level boundaries (lengths,
// severity enum, step shape) before a remote call. Completeness is checked
// separately by validateVulnhubChainCompleteness.
func validateVulnhubChainCreateInput(in *vulnhub.PushChainInput) *vulnhubChainError {
	if in == nil {
		return vulnhubChainValidationError("request body is required", "", nil)
	}
	for _, f := range []struct {
		name  string
		value string
	}{
		{"name", in.Name}, {"goal", in.Goal}, {"entryPoint", in.EntryPoint},
		{"prerequisites", in.Prerequisites}, {"impact", in.Impact}, {"description", in.Description},
		{"keyCommand", in.KeyCommand}, {"keyResult", in.KeyResult}, {"judgmentBasis", in.JudgmentBasis},
	} {
		if err := vulnhubChainTextTooLong(f.name, f.value, vulnhubChainTextLimits[f.name]); err != nil {
			return err
		}
	}
	if err := vulnhubChainTextTooLong("externalId", in.ExternalID, maxVulnhubChainExternalID); err != nil {
		return err
	}
	if sev := strings.TrimSpace(in.Severity); sev != "" && !vulnhub.ValidSeverity(sev) {
		return vulnhubChainValidationError("severity 非法（允许：critical / high / medium / low / info）", "severity",
			map[string]any{"allowed": []string{"critical", "high", "medium", "low", "info"}})
	}
	for i := range in.Steps {
		step := &in.Steps[i]
		if step.Order < 0 {
			return vulnhubChainStepValidationError(i, "order", "order 必须是非负整数")
		}
		if err := vulnhubChainTextTooLong("title", step.Title, maxVulnhubChainStepTitle); err != nil {
			return vulnhubChainStepValidationError(i, "title", fmt.Sprintf("title 长度不能超过 %d", maxVulnhubChainStepTitle))
		}
		if err := vulnhubChainTextTooLong("privilegeChange", step.PrivilegeChange, maxVulnhubChainPrivilegeText); err != nil {
			return vulnhubChainStepValidationError(i, "privilegeChange", fmt.Sprintf("privilegeChange 长度不能超过 %d", maxVulnhubChainPrivilegeText))
		}
	}
	return nil
}

// validateVulnhubChainUpdateInput enforces DTO boundaries on a PATCH body.
// A present-but-empty severity is ignored like TSF's normalizer (the platform
// DTO would otherwise reject "").
func validateVulnhubChainUpdateInput(in *vulnhub.UpdateChainInput) *vulnhubChainError {
	for _, f := range []struct {
		name  string
		value *string
	}{
		{"name", in.Name}, {"goal", in.Goal}, {"entryPoint", in.EntryPoint},
		{"prerequisites", in.Prerequisites}, {"impact", in.Impact}, {"description", in.Description},
		{"keyCommand", in.KeyCommand}, {"keyResult", in.KeyResult}, {"judgmentBasis", in.JudgmentBasis},
	} {
		if f.value == nil {
			continue
		}
		if err := vulnhubChainTextTooLong(f.name, *f.value, vulnhubChainTextLimits[f.name]); err != nil {
			return err
		}
	}
	if in.ExternalID != nil {
		if err := vulnhubChainTextTooLong("externalId", *in.ExternalID, maxVulnhubChainExternalID); err != nil {
			return err
		}
	}
	if in.Severity != nil {
		sev := strings.TrimSpace(*in.Severity)
		if sev == "" {
			in.Severity = nil
		} else if !vulnhub.ValidSeverity(sev) {
			return vulnhubChainValidationError("severity 非法（允许：critical / high / medium / low / info）", "severity",
				map[string]any{"allowed": []string{"critical", "high", "medium", "low", "info"}})
		}
	}
	return nil
}

// vulnhubChainStepRef is the completeness-gate view of one step.
type vulnhubChainStepRef struct {
	Title  string
	Detail string
	VulnID string
}

type vulnhubChainGateInput struct {
	Name          string
	Goal          string
	EntryPoint    string
	Description   string
	Impact        string
	Prerequisites string
	Steps         []vulnhubChainStepRef
}

// validateVulnhubChainCompleteness ports the platform's
// validateChainCompleteness + TSF buildChainPreflight. The platform remains
// authoritative; this only avoids a remote round trip for obviously incomplete
// payloads and produces the same friendly missing[]/warnings[] guidance.
func validateVulnhubChainCompleteness(in vulnhubChainGateInput) (missing []vulnhub.Missing, warnings []string) {
	missing = []vulnhub.Missing{}
	warnings = []string{}
	text := func(s string) string { return strings.TrimSpace(s) }
	if utf8.RuneCountInString(text(in.Name)) < 4 {
		missing = append(missing, vulnhub.Missing{Key: "name", Label: "链名称", Hint: "如「信息泄露 → 越权 → RCE 拿下生产服务器」（≥4 字符）"})
	}
	if utf8.RuneCountInString(text(in.Goal)) < 6 {
		missing = append(missing, vulnhub.Missing{Key: "goal", Label: "攻击目标/战果", Hint: "如「获取生产服务器 root 权限」「读取全部客户数据」（≥6 字符）"})
	}
	if utf8.RuneCountInString(text(in.EntryPoint)) < 2 {
		missing = append(missing, vulnhub.Missing{Key: "entryPoint", Label: "入口点", Hint: "起始 URL / 资产 / 参数，如 https://host/api/public（≥2 字符）"})
	}
	if utf8.RuneCountInString(text(in.Description)) < 20 {
		missing = append(missing, vulnhub.Missing{Key: "description", Label: "攻击路径说明", Hint: "说明每一步如何衔接、绕过什么防护（≥20 字符）"})
	}
	validSteps := 0
	hasUnlinked := false
	for _, s := range in.Steps {
		if text(s.Title) != "" || text(s.Detail) != "" || text(s.VulnID) != "" {
			validSteps++
		}
		if text(s.VulnID) == "" {
			hasUnlinked = true
		}
	}
	if validSteps < 1 {
		missing = append(missing, vulnhub.Missing{Key: "steps", Label: "攻击链路步骤", Hint: "至少 1 步，且至少 1 步关联具体漏洞（vulnId）"})
	} else if hasUnlinked {
		missing = append(missing, vulnhub.Missing{Key: "steps.vulnId", Label: "步骤关联漏洞", Hint: "攻击链路的每一步都必须关联平台内的具体漏洞（vulnId），否则无法形成完整的漏洞关联链"})
	}
	if len(in.Steps) > maxVulnhubChainSteps {
		missing = append(missing, vulnhub.Missing{Key: "steps.limit", Label: "步骤数量", Hint: fmt.Sprintf("每条链路最多 %d 步", maxVulnhubChainSteps)})
	}
	if text(in.Impact) == "" {
		warnings = append(warnings, "建议补充「影响与战果」说明")
	}
	if text(in.Prerequisites) == "" {
		warnings = append(warnings, "建议补充前置条件（需登录/角色/网络可达）")
	}
	if validSteps < 2 {
		warnings = append(warnings, "单步链信息量有限，建议补全完整攻击路径（≥2 步）")
	}
	if d := text(in.Description); d != "" && utf8.RuneCountInString(d) < 50 {
		warnings = append(warnings, "攻击路径说明偏短（建议 ≥50 字，讲清每步衔接）")
	}
	return missing, warnings
}

func vulnhubChainGateFromPush(in vulnhub.PushChainInput) vulnhubChainGateInput {
	g := vulnhubChainGateInput{
		Name: in.Name, Goal: in.Goal, EntryPoint: in.EntryPoint,
		Description: in.Description, Impact: in.Impact, Prerequisites: in.Prerequisites,
	}
	for _, s := range in.Steps {
		g.Steps = append(g.Steps, vulnhubChainStepRef{Title: s.Title, Detail: s.Detail, VulnID: s.VulnID})
	}
	return g
}

func vulnhubChainGateFromDetail(detail *vulnhub.ChainDetail) vulnhubChainGateInput {
	g := vulnhubChainGateInput{
		Name: detail.Name, Goal: detail.Goal, EntryPoint: detail.EntryPoint,
		Description: detail.Description, Impact: detail.Impact, Prerequisites: detail.Prerequisites,
	}
	for _, s := range detail.Steps {
		g.Steps = append(g.Steps, vulnhubChainStepRef{Title: s.Title, Detail: s.Detail, VulnID: s.VulnID})
	}
	return g
}

func applyVulnhubChainUpdateToGate(g *vulnhubChainGateInput, in vulnhub.UpdateChainInput) {
	if in.Name != nil {
		g.Name = *in.Name
	}
	if in.Goal != nil {
		g.Goal = *in.Goal
	}
	if in.EntryPoint != nil {
		g.EntryPoint = *in.EntryPoint
	}
	if in.Description != nil {
		g.Description = *in.Description
	}
	if in.Impact != nil {
		g.Impact = *in.Impact
	}
	if in.Prerequisites != nil {
		g.Prerequisites = *in.Prerequisites
	}
}

func vulnhubChainElementsMissingError(stage string, missing []vulnhub.Missing, warnings []string) *vulnhubChainError {
	return &vulnhubChainError{
		Status: http.StatusBadRequest, Code: "CHAIN_ELEMENTS_MISSING",
		Message: "攻击链路必填要素不完整，请按 missing 补齐",
		Missing: missing, Warnings: warnings,
		Details: map[string]any{"stage": stage, "missing": missing, "warnings": warnings},
	}
}

// --- read paths ---

// vulnhubChainListRequest is the validated local list query.
type vulnhubChainListRequest struct {
	ProjectID       string
	Page            int
	PageSize        int
	Status          string
	Q               string
	Origin          string
	HypothesisState string
}

// List returns one page of chains of the resolved project. Rows whose owning
// project does not match the resolved project are dropped defensively (the
// platform is expected to scope the project route already).
func (c *vulnhubChains) List(ctx context.Context, req vulnhubChainListRequest) (*vulnhub.ChainList, string, error) {
	if err := c.ensureConfigured(); err != nil {
		return nil, "", err
	}
	projectID, err := c.resolveProject(req.ProjectID)
	if err != nil {
		return nil, "", err
	}
	list, lerr := c.api.ListChains(ctx, projectID, vulnhub.ChainListFilter{
		Page: req.Page, PageSize: req.PageSize, Status: req.Status,
		Q: req.Q, Origin: req.Origin, HypothesisState: req.HypothesisState,
	})
	if lerr != nil {
		return nil, "", c.remoteError(ctx, lerr, "list_chains")
	}
	if list == nil {
		list = &vulnhub.ChainList{}
	}
	items := make([]vulnhub.ChainDetail, 0, len(list.Items))
	dropped := 0
	for _, item := range list.Items {
		owner := strings.TrimSpace(item.ProjectID)
		if owner != "" && owner != projectID {
			dropped++
			continue
		}
		items = append(items, item)
	}
	list.Items = items
	if dropped > 0 {
		// Never surface a platform total that counted foreign rows.
		list.Total = len(items)
	}
	if list.Total < len(list.Items) {
		list.Total = len(list.Items)
	}
	if list.Page <= 0 {
		list.Page = req.Page
	}
	if list.PageSize <= 0 {
		list.PageSize = req.PageSize
	}
	if list.Page <= 0 {
		list.Page = 1
	}
	if list.PageSize <= 0 {
		list.PageSize = 20
	}
	return list, projectID, nil
}

// Get reads one chain detail and verifies that its owning project is inside
// the configured allowlist. An optional requested project must match the
// owning project exactly.
func (c *vulnhubChains) Get(ctx context.Context, chainID, requestedProject string) (*vulnhub.ChainDetail, string, error) {
	if err := c.ensureConfigured(); err != nil {
		return nil, "", err
	}
	chainID = strings.TrimSpace(chainID)
	if chainID == "" {
		return nil, "", &vulnhubChainError{Status: http.StatusBadRequest, Code: "CHAIN_ID_REQUIRED", Message: "chainId is required"}
	}
	want := ""
	if strings.TrimSpace(requestedProject) != "" {
		p, err := c.resolveProject(requestedProject)
		if err != nil {
			return nil, "", err
		}
		want = p
	}
	return c.getOwnedChain(ctx, chainID, want)
}

// getOwnedChain loads the chain and enforces project ownership: the detail's
// projectId must be non-empty, inside vulnhub.projectIds and (when given) equal
// to wantProject. A chain that cannot be attributed is denied (fail-closed).
func (c *vulnhubChains) getOwnedChain(ctx context.Context, chainID, wantProject string) (*vulnhub.ChainDetail, string, error) {
	detail, err := c.api.GetChain(ctx, chainID)
	if err != nil {
		return nil, "", c.remoteError(ctx, err, "get_chain")
	}
	if detail == nil {
		return nil, "", &vulnhubChainError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台返回了空的攻击链路详情"}
	}
	owner := strings.TrimSpace(detail.ProjectID)
	if owner == "" {
		return nil, "", &vulnhubChainError{
			Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED",
			Message: "平台返回的攻击链路缺少 projectId，无法校验项目归属，已拒绝访问",
		}
	}
	if !c.projectAllowed(owner) {
		return nil, "", &vulnhubChainError{
			Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED",
			Message: "链路所属项目不在 vulnhub.projectIds 授权列表中",
		}
	}
	if want := strings.TrimSpace(wantProject); want != "" && want != owner {
		return nil, "", &vulnhubChainError{
			Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED",
			Message: "链路不属于请求的项目",
		}
	}
	return detail, owner, nil
}

// --- write paths ---

// pushChain calls the idempotent platform create/upsert and returns the chain
// view. Existing SDK PushChain decodes only the summary fields, so a
// best-effort GET enriches the response with the full detail (projectId,
// steps, ...) without turning a successful create into a failure.
func (c *vulnhubChains) pushChain(ctx context.Context, projectID string, in vulnhub.PushChainInput) (*vulnhub.ChainDetail, error) {
	res, perr := c.api.PushChain(ctx, projectID, in)
	if perr != nil {
		return nil, c.remoteError(ctx, perr, "push_chain")
	}
	if res == nil || strings.TrimSpace(res.ID) == "" {
		return nil, &vulnhubChainError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台未返回攻击链路 id"}
	}
	if want := strings.TrimSpace(in.ExternalID); want != "" && strings.TrimSpace(res.ExternalID) != want {
		return nil, &vulnhubChainError{
			Status: http.StatusConflict, Code: "EXTERNAL_ID_CONFLICT",
			Message: "平台按名称命中了既有攻击链路（externalId 不一致），未将其视为本次新建成功；请核对后在平台中查看既有记录",
			Details: map[string]any{
				"expectedExternalId": want, "actualExternalId": res.ExternalID,
				"chainId": res.ID, "dedup": res.Dedup,
			},
		}
	}
	detail := &vulnhub.ChainDetail{
		ID: res.ID, Code: res.Code, Name: res.Name, ProjectID: projectID,
		ExternalID: res.ExternalID, Dedup: res.Dedup, Idempotent: res.Idempotent,
	}
	full, gerr := c.api.GetChain(ctx, res.ID)
	if gerr == nil && full != nil {
		if owner := strings.TrimSpace(full.ProjectID); owner == "" || owner == projectID {
			if owner == "" {
				full.ProjectID = projectID
			}
			if full.ID == "" {
				full.ID = res.ID
			}
			if full.Code == "" {
				full.Code = res.Code
			}
			if full.Name == "" {
				full.Name = res.Name
			}
			if full.ExternalID == "" {
				full.ExternalID = res.ExternalID
			}
			full.Dedup = res.Dedup
			full.Idempotent = res.Idempotent
			detail = full
		}
	} else if gerr != nil && c.store != nil && vulnhub.IsRevoked(gerr) {
		// The key was revoked between create and read: persist the halt, but
		// still report the already-committed creation as successful.
		_ = c.store.SetVulnhubHalt(ctx, db.VulnhubHalt{
			Code: nonEmpty(vulnhub.CodeOf(gerr), "ARTEX_KEY_REVOKED"), Message: gerr.Error(),
			At: c.timeNow(), KeyHash: c.keyHash,
		})
	}
	return detail, nil
}

// Create validates and pushes a chain. The payload is checked with the same
// completeness gate as TSF before any remote write; projectId falls back to
// vulnhub.defaultProjectId / the single configured project and must be inside
// the allowlist. PushChain is idempotent on externalId (and on normalized
// name), so an exact retry returns the existing chain (idempotent/dedup).
func (c *vulnhubChains) Create(ctx context.Context, requestedProject string, in vulnhub.PushChainInput) (*vulnhub.ChainDetail, string, error) {
	if err := c.ensureConfigured(); err != nil {
		return nil, "", err
	}
	if err := validateVulnhubChainCreateInput(&in); err != nil {
		return nil, "", err
	}
	projectID, err := c.resolveProject(requestedProject)
	if err != nil {
		return nil, "", err
	}
	if err := c.checkWritable(ctx); err != nil {
		return nil, "", err
	}
	missing, warnings := validateVulnhubChainCompleteness(vulnhubChainGateFromPush(in))
	if len(missing) > 0 {
		return nil, "", vulnhubChainElementsMissingError("create", missing, warnings)
	}
	detail, err := c.pushChain(ctx, projectID, in)
	if err != nil {
		return nil, "", err
	}
	return detail, projectID, nil
}

// Update patches the chain-level fields accepted by the platform's
// UpdateChainDto. It loads the chain first to assert project ownership and to
// run TSF's merged completeness preflight, then PATCHes. steps are rejected by
// the handler; status must use UpdateStatus.
func (c *vulnhubChains) Update(ctx context.Context, chainID string, in vulnhub.UpdateChainInput) (*vulnhub.ChainDetail, string, error) {
	if err := c.ensureConfigured(); err != nil {
		return nil, "", err
	}
	chainID = strings.TrimSpace(chainID)
	if chainID == "" {
		return nil, "", &vulnhubChainError{Status: http.StatusBadRequest, Code: "CHAIN_ID_REQUIRED", Message: "chainId is required"}
	}
	if in.IsEmpty() {
		return nil, "", vulnhubChainValidationError("没有可提交的修改", "", nil)
	}
	if err := validateVulnhubChainUpdateInput(&in); err != nil {
		return nil, "", err
	}
	if in.IsEmpty() {
		return nil, "", vulnhubChainValidationError("没有可提交的修改", "", nil)
	}
	if err := c.checkWritable(ctx); err != nil {
		return nil, "", err
	}
	detail, owner, err := c.getOwnedChain(ctx, chainID, "")
	if err != nil {
		return nil, "", err
	}
	gate := vulnhubChainGateFromDetail(detail)
	applyVulnhubChainUpdateToGate(&gate, in)
	missing, warnings := validateVulnhubChainCompleteness(gate)
	if len(missing) > 0 {
		return nil, "", vulnhubChainElementsMissingError("update", missing, warnings)
	}
	updated, uerr := c.api.UpdateChain(ctx, chainID, in)
	if uerr != nil {
		return nil, "", c.remoteError(ctx, uerr, "update_chain")
	}
	if updated == nil {
		return nil, "", &vulnhubChainError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台返回了空的攻击链路更新响应"}
	}
	if strings.TrimSpace(updated.ProjectID) == "" {
		updated.ProjectID = owner
	}
	return updated, owner, nil
}

// UpdateStatus posts one status transition for an owned chain. Allowed status
// values come from the platform's UpdateChainStatusDto; the platform enforces
// the transition state machine and evidence/vuln preconditions, whose 400
// codes are preserved by remoteError. Same-value transitions come back with
// unchanged=true.
func (c *vulnhubChains) UpdateStatus(ctx context.Context, chainID string, in vulnhub.ChainStatusInput) (*vulnhub.ChainDetail, string, error) {
	if err := c.ensureConfigured(); err != nil {
		return nil, "", err
	}
	chainID = strings.TrimSpace(chainID)
	if chainID == "" {
		return nil, "", &vulnhubChainError{Status: http.StatusBadRequest, Code: "CHAIN_ID_REQUIRED", Message: "chainId is required"}
	}
	status := strings.TrimSpace(in.Status)
	if status == "" || !vulnhub.ValidChainStatus(status) {
		return nil, "", vulnhubChainValidationError(
			fmt.Sprintf("status 非法（允许：%s）", strings.Join(vulnhub.ChainStatuses(), " / ")),
			"status", map[string]any{"allowed": vulnhub.ChainStatuses()},
		)
	}
	note := strings.TrimSpace(in.Note)
	if utf8.RuneCountInString(note) > maxVulnhubChainStatusNote {
		return nil, "", vulnhubChainValidationError(fmt.Sprintf("note 长度不能超过 %d", maxVulnhubChainStatusNote), "note", map[string]any{"max": maxVulnhubChainStatusNote})
	}
	if err := c.checkWritable(ctx); err != nil {
		return nil, "", err
	}
	_, owner, err := c.getOwnedChain(ctx, chainID, "")
	if err != nil {
		return nil, "", err
	}
	updated, uerr := c.api.UpdateChainStatus(ctx, chainID, vulnhub.ChainStatusInput{Status: status, Note: note})
	if uerr != nil {
		return nil, "", c.remoteError(ctx, uerr, "update_chain_status")
	}
	if updated == nil {
		return nil, "", &vulnhubChainError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台返回了空的攻击链路状态响应"}
	}
	if strings.TrimSpace(updated.ProjectID) == "" {
		updated.ProjectID = owner
	}
	return updated, owner, nil
}

// Validate runs the platform's chain completeness dry-run for the resolved
// project (read-only; no record is created).
func (c *vulnhubChains) Validate(ctx context.Context, requestedProject string, in vulnhub.PushChainInput) (*vulnhub.ChainValidationResult, string, error) {
	if err := c.ensureConfigured(); err != nil {
		return nil, "", err
	}
	if err := validateVulnhubChainCreateInput(&in); err != nil {
		return nil, "", err
	}
	projectID, err := c.resolveProject(requestedProject)
	if err != nil {
		return nil, "", err
	}
	res, verr := c.api.ValidateChain(ctx, projectID, in)
	if verr != nil {
		return nil, "", c.remoteError(ctx, verr, "validate_chain")
	}
	if res == nil {
		res = &vulnhub.ChainValidationResult{}
	}
	if res.Missing == nil {
		res.Missing = []vulnhub.Missing{}
	}
	if res.Warnings == nil {
		res.Warnings = []string{}
	}
	return res, projectID, nil
}

// --- finding → chain helper ---

// vulnhubFindingEntryPoint derives an entry point from the finding's anchored
// assets/traffic when the caller did not supply one.
func vulnhubFindingEntryPoint(view *vulnhub.FindingView) string {
	if view == nil {
		return ""
	}
	for _, a := range view.Assets {
		if s := strings.TrimSpace(a.URL); s != "" {
			return s
		}
		if s := strings.TrimSpace(a.Label); s != "" {
			return s
		}
	}
	for _, t := range view.Traffic {
		if s := strings.TrimSpace(t.URL); s != "" {
			return s
		}
	}
	return ""
}

// CreateFromFinding builds a one-step chain referencing the finding's mapped
// platform vulnerability (vulnhub_submissions.platform_vuln_id) and pushes it.
// The body may override any chain create field plus the single step shape;
// omitted chain fields are derived from the finding, and the step's vulnId is
// always the mapped platform id.
func (c *vulnhubChains) CreateFromFinding(ctx context.Context, findingID int64, requestedProject string, in vulnhub.PushChainInput, step *vulnhub.ChainStep) (*vulnhub.ChainDetail, string, error) {
	if findingID <= 0 {
		return nil, "", &vulnhubChainError{Status: http.StatusBadRequest, Code: "BAD_FINDING_ID", Message: "bad finding id"}
	}
	if err := c.ensureConfigured(); err != nil {
		return nil, "", err
	}
	if c.store == nil || c.build == nil {
		return nil, "", &vulnhubChainError{Status: http.StatusServiceUnavailable, Code: "STORE_UNAVAILABLE", Message: "database unavailable"}
	}
	projectID, err := c.resolveProject(requestedProject)
	if err != nil {
		return nil, "", err
	}
	if err := c.checkWritable(ctx); err != nil {
		return nil, "", err
	}
	sub, serr := c.store.GetVulnhubSubmission(ctx, findingID, projectID)
	if serr != nil {
		return nil, "", &vulnhubChainError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交映射失败", Err: serr}
	}
	mappedVulnID := ""
	if sub != nil {
		mappedVulnID = strings.TrimSpace(sub.PlatformVulnID)
	}
	if mappedVulnID == "" {
		return nil, "", &vulnhubChainError{
			Status: http.StatusConflict, Code: "CHAIN_FINDING_NOT_MAPPED",
			Message: "该 finding 在项目 " + projectID + " 尚无已提交的峰巢漏洞映射（platform_vuln_id），不能生成攻击链路步骤；请先通过 vulnhub/submit 完成初测提交",
		}
	}
	view, berr := c.build(ctx, findingID)
	if berr != nil {
		if errors.Is(berr, errVulnhubFindingNotFound) {
			return nil, "", &vulnhubChainError{Status: http.StatusNotFound, Code: "FINDING_NOT_FOUND", Message: "finding not found", Err: berr}
		}
		return nil, "", &vulnhubChainError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "构建 finding 视图失败: " + berr.Error(), Err: berr}
	}
	if view == nil {
		return nil, "", &vulnhubChainError{Status: http.StatusNotFound, Code: "FINDING_NOT_FOUND", Message: "finding not found"}
	}

	title := strings.TrimSpace(view.Title)
	if strings.TrimSpace(in.Name) == "" {
		in.Name = title
	}
	if strings.TrimSpace(in.Goal) == "" {
		if title != "" {
			in.Goal = "复现并验证漏洞：" + title
		} else {
			in.Goal = "复现并验证漏洞"
		}
	}
	if strings.TrimSpace(in.EntryPoint) == "" {
		in.EntryPoint = vulnhubFindingEntryPoint(view)
	}
	if strings.TrimSpace(in.Description) == "" {
		in.Description = strings.TrimSpace(view.Summary)
		if in.Description == "" {
			in.Description = strings.TrimSpace(view.Evidence)
		}
	}

	st := vulnhub.ChainStep{}
	if step != nil {
		st = *step
	}
	st.VulnID = mappedVulnID
	if st.Order <= 0 {
		st.Order = 1
	}
	if strings.TrimSpace(st.Title) == "" {
		st.Title = title
	}
	if strings.TrimSpace(st.Detail) == "" {
		st.Detail = strings.TrimSpace(view.Summary)
	}
	// The finding step is always the single step of the generated chain.
	in.Steps = []vulnhub.ChainStep{st}

	if err := validateVulnhubChainCreateInput(&in); err != nil {
		return nil, "", err
	}
	missing, warnings := validateVulnhubChainCompleteness(vulnhubChainGateFromPush(in))
	if len(missing) > 0 {
		return nil, "", vulnhubChainElementsMissingError("finding_chain", missing, warnings)
	}
	detail, err := c.pushChain(ctx, projectID, in)
	if err != nil {
		return nil, "", err
	}
	return detail, projectID, nil
}
