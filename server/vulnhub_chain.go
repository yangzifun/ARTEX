package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// 攻击链路/证据挂载/签名URL/工单回复等写口不在 ARTEX 密钥白名单内（平台必 403），
// v19 已删除；如需操作请走峰巢平台人工通道（docs/VULNHUB-CLIENT.md）。

// Read-side list limits (TSF parity). The chain write DTO limits were removed
// in v19 together with the out-of-whitelist write routes.
const (
	maxVulnhubChainListPageSize = 50
	maxVulnhubChainListQ        = 500
)

// vulnhubChainAPI is the read-only chain subset of *vulnhub.Client. It is kept
// separate from vulnhubAPI / vulnhubRetestAPI so the existing submission and
// retest fakes keep working; *vulnhub.Client satisfies all three.
type vulnhubChainAPI interface {
	ListChains(ctx context.Context, projectID string, f vulnhub.ChainListFilter) (*vulnhub.ChainList, error)
	GetChain(ctx context.Context, chainID string) (*vulnhub.ChainDetail, error)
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

// checkWritable blocks writes while the 401 halt is active. Reads (list/get)
// are not blocked, matching the retest orchestration. The chain write routes
// were removed in v19; the guard is kept for halt-semantics parity.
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
