package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// maxVulnhubRetestEvidences mirrors the platform's CreateRetestDto limit
// (@ArrayMaxSize(20) on evidences[]). The local builder converts evidenceIds
// into role-bearing evidences, so the combined unique count is capped too.
const maxVulnhubRetestEvidences = 20

// vulnhubRetestAPI is the retest/ticket/read subset of *vulnhub.Client used by
// the M9 retest orchestration. It is kept separate from vulnhubAPI so the
// existing submission fakes keep working unchanged; *vulnhub.Client satisfies
// both interfaces.
type vulnhubRetestAPI interface {
	ListRetestPending(ctx context.Context, projectID string) (*vulnhub.VulnList, error)
	GetInitialSnapshot(ctx context.Context, vulnID string) (json.RawMessage, error)
	ListRetests(ctx context.Context, vulnID string) ([]vulnhub.Retest, error)
	CallbackTicket(ctx context.Context, ticketID string, in vulnhub.TicketCallbackInput) (json.RawMessage, error)
	// Ticket reads used to resolve the retest ticket for the callback
	// passthrough (v19, P3-7: POST /vulns/:id/retests is outside the ARTEX
	// key whitelist; the callback retest member is the only in-subset path).
	ListTicketsFiltered(ctx context.Context, f vulnhub.TicketListFilter) (*vulnhub.TicketList, error)
	GetTicketDetail(ctx context.Context, ticketID string) (*vulnhub.TicketDetail, error)
}

// Compile-time proof that the production SDK client still satisfies the whole
// retest/ticket surface (the handler's factory asserts it at runtime too).
var _ vulnhubRetestAPI = (*vulnhub.Client)(nil)

// vulnhubRetestError is the structured error surfaced by the retest/ticket
// orchestration. The handler serializes Status/Code/Message/Missing/... the
// same way the submission flow surfaces vulnhubSubmitError.
type vulnhubRetestError struct {
	Status         int
	Code           string
	Message        string
	Missing        []vulnhub.Missing
	Warnings       []string
	TicketID       string
	CallbackURL    string
	Details        string
	UpstreamStatus int
	Halted         bool
	// Coverage is the local ticket-callback coverage gate verdict (set only
	// when the gate ran, before any platform write). Handlers serialize it as
	// a top-level "coverage" object alongside "missing".
	Coverage *vulnhub.TicketCallbackCoverage
	Err      error
}

func (e *vulnhubRetestError) Error() string {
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

func (e *vulnhubRetestError) Unwrap() error { return e.Err }

// vulnhubRetestRequest is the POST /api/exploration/findings/{id}/vulnhub/retest
// body. vulnStatus/isFixed are raw so an omitted field can be distinguished
// from an explicit null (D100: unverifiable requires null; other results reject
// a conflicting explicit null).
type vulnhubRetestRequest struct {
	ProjectID   string                   `json:"projectId"`
	VulnID      string                   `json:"vulnId"`
	// TicketID optionally names the retest ticket to carry this round. When
	// empty the retester resolves the active ticket targeting the vuln.
	TicketID    string                   `json:"ticketId"`
	Result      string                   `json:"result"`
	VulnStatus  json.RawMessage          `json:"vulnStatus,omitempty"`
	IsFixed     json.RawMessage          `json:"isFixed,omitempty"`
	Summary     string                   `json:"summary"`
	Notes       string                   `json:"notes"`
	Method      string                   `json:"method"`
	Evidences   []vulnhub.RetestEvidence `json:"evidences"`
	EvidenceIDs []string                 `json:"evidenceIds"`
	TestCases   []vulnhub.VulnTestCase   `json:"testCases"`
	POC         string                   `json:"pocCode"`
	RetestDate  string                   `json:"retestDate"`
	RetesterID  string                   `json:"retesterId"`
}

// vulnhubRetestOutcome is the successful result of one retest round.
type vulnhubRetestOutcome struct {
	FindingID  int64
	ProjectID  string
	VulnID     string
	Result     string
	Retest     *vulnhub.PushRetestResult
	VulnStatus *string
	IsFixed    *bool
	Gate       vulnhub.GateResult
	Warnings   []string
	// Payload is the exact body sent to PushRetest (useful for audits/tests).
	Payload vulnhub.PushRetestInput
	// TicketID / Callback record the in-subset delivery path (v19, P3-7).
	TicketID string
	Callback json.RawMessage
}

// vulnhubTicketCallbackRequest is the POST
// /api/exploration/findings/{id}/vulnhub/ticket-callback body. Retest stays
// raw JSON because the platform's callback `retest` is a partial object (it
// may edit the latest round without `result`).
type vulnhubTicketCallbackRequest struct {
	ProjectID           string                 `json:"projectId"`
	TicketID            string                 `json:"ticketId"`
	VerificationSummary string                 `json:"verificationSummary"`
	Fields              map[string]any         `json:"fields"`
	TestCases           []vulnhub.VulnTestCase `json:"testCases"`
	EvidenceIDs         []string               `json:"evidenceIds"`
	Retest              json.RawMessage        `json:"retest"`
}

// vulnhubTicketCallbackOutcome is the successful result of a ticket callback.
type vulnhubTicketCallbackOutcome struct {
	FindingID int64
	ProjectID string
	TicketID  string
	Callback  json.RawMessage
	Input     vulnhub.TicketCallbackInput
}

// vulnhubRetester implements the M9 retest orchestration on top of the VulnHub
// SDK. Like vulnhubSubmitter it is independent of Server so unit tests can
// drive it with a fake API/store and no PostgreSQL.
type vulnhubRetester struct {
	cfg     config.Vulnhub
	api     vulnhubRetestAPI
	store   vulnhubStore
	build   func(ctx context.Context, findingID int64) (*vulnhub.FindingView, error)
	now     func() time.Time
	keyHash string
	logf    func(format string, args ...any)
}

// newVulnhubRetester builds the production retester from the same
// config/client/store the submission flow uses.
func (s *Server) newVulnhubRetester() (*vulnhubRetester, error) {
	sub, err := s.newVulnhubSubmitter()
	if err != nil {
		return nil, err
	}
	api, ok := sub.api.(vulnhubRetestAPI)
	if !ok {
		return nil, errors.New("vulnhub client does not support retest/ticket operations")
	}
	return &vulnhubRetester{
		cfg: sub.cfg, api: api, store: sub.store, build: sub.build,
		now: sub.now, keyHash: sub.keyHash, logf: sub.logf,
	}, nil
}

func (rt *vulnhubRetester) timeNow() time.Time {
	if rt != nil && rt.now != nil {
		return rt.now()
	}
	return time.Now()
}

func (rt *vulnhubRetester) ensureConfigured() error {
	if rt == nil || !rt.cfg.Configured() || rt.api == nil {
		return &vulnhubRetestError{
			Status: http.StatusServiceUnavailable, Code: "VULNHUB_NOT_CONFIGURED",
			Message: "VulnHub 未配置：请设置 vulnhub.baseUrl 与 vulnhub.apiKey",
		}
	}
	return nil
}

// resolveProject reuses the submitter's requested → default → single project
// resolution and allowlist check (vulnhub.projectIds).
func (rt *vulnhubRetester) resolveProject(requested string) (string, error) {
	p, err := (&vulnhubSubmitter{cfg: rt.cfg}).resolveProject(requested)
	if err != nil {
		var se *vulnhubSubmitError
		if errors.As(err, &se) {
			return "", &vulnhubRetestError{Status: se.Status, Code: se.Code, Message: se.Message, Err: err}
		}
		return "", err
	}
	return p, nil
}

// activeHalt returns the persisted halt unless it belongs to a rotated key
// (the submitter clears a stale halt the same way). A read of the halt is the
// only store access on the write path before any remote call.
func (rt *vulnhubRetester) activeHalt(ctx context.Context) (*db.VulnhubHalt, error) {
	if rt.store == nil {
		return nil, nil
	}
	halt, err := rt.store.GetVulnhubHalt(ctx)
	if err != nil {
		return nil, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交熔断状态失败", Err: err}
	}
	if halt == nil {
		return nil, nil
	}
	if halt.KeyHash != "" && halt.KeyHash != rt.keyHash {
		// A rotated API key clears the stale halt automatically. Clearing is
		// best-effort: the write can still proceed and re-halt on a fresh 401.
		_ = rt.store.ClearVulnhubHalt(ctx)
		return nil, nil
	}
	return halt, nil
}

// checkWritable blocks retest/callback writes while the 401 halt is active.
func (rt *vulnhubRetester) checkWritable(ctx context.Context) error {
	halt, err := rt.activeHalt(ctx)
	if err != nil {
		return err
	}
	if halt == nil {
		return nil
	}
	return &vulnhubRetestError{
		Status: http.StatusConflict, Code: "VULNHUB_HALTED", Halted: true,
		Message: "VulnHub 自动提交已熔断：" + halt.Code + "（" + halt.Message + "）；请轮换 API Key 或调用 POST /api/vulnhub/halt/clear 后重试",
	}
}

// appendEvent records one audit row on the finding's submission timeline. It is
// deliberately best-effort: an audit write failure never changes the outcome of
// an already executed remote write.
func (rt *vulnhubRetester) appendEvent(ctx context.Context, submissionID, findingID int64, kind string, detail any) {
	if rt == nil || rt.store == nil {
		return
	}
	if err := rt.store.AppendVulnhubEvent(ctx, submissionID, findingID, kind, detail); err != nil && rt.logf != nil {
		rt.logf("[vulnhub] append event %s for finding #%d: %v", kind, findingID, err)
	}
}

// remoteError converts an upstream error into the endpoint error shape. A 401
// persists the global halt exactly like the submission flow (and returns 502
// with halted=true); 403/404/409/429 and 400 platform codes are preserved.
// Audit events for writes are recorded by the caller.
func (rt *vulnhubRetester) remoteError(ctx context.Context, err error, op string) *vulnhubRetestError {
	var ae *vulnhub.APIError
	if errors.As(err, &ae) {
		re := &vulnhubRetestError{
			Message: nonEmpty(ae.Message, http.StatusText(ae.Status)), Code: ae.Code,
			Missing: ae.Missing, Details: ae.Details, TicketID: ae.TicketID,
			CallbackURL: ae.CallbackURL, UpstreamStatus: ae.Status, Err: err,
		}
		if vulnhub.IsRevoked(err) {
			code := nonEmpty(ae.Code, "ARTEX_KEY_REVOKED")
			re.Status = http.StatusBadGateway
			re.Code = code
			re.Message = "VulnHub 密钥无效或已吊销，自动提交已熔断"
			re.Halted = true
			if rt.store != nil {
				if herr := rt.store.SetVulnhubHalt(ctx, db.VulnhubHalt{Code: code, Message: ae.Message, At: rt.timeNow(), KeyHash: rt.keyHash}); herr != nil && rt.logf != nil {
					rt.logf("[vulnhub] persist halt after %s: %v", op, herr)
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
			// Platform validation codes (RETEST_STATUS_MISMATCH,
			// RETEST_EVIDENCE_REQUIRED, TICKET_CALLBACK_MISSING, ...) are kept
			// verbatim; details/missing carry the actionable payload.
			re.Status = http.StatusBadRequest
			re.Code = nonEmpty(ae.Code, "VULNHUB_BAD_REQUEST")
		case http.StatusNotFound:
			re.Status = http.StatusNotFound
			re.Code = nonEmpty(ae.Code, "VULN_NOT_FOUND")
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
	return &vulnhubRetestError{
		Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
		Message: "VulnHub 请求失败: " + err.Error(), Err: err,
	}
}

func (rt *vulnhubRetester) recordRetestFailure(ctx context.Context, subID, findingID int64, vulnID string, re *vulnhubRetestError) {
	kind := "retest_failed"
	switch {
	case re.Halted:
		kind = "retest_halted"
	case re.UpstreamStatus == http.StatusBadRequest:
		kind = "retest_rejected"
	}
	detail := map[string]any{
		"vuln_id": vulnID, "code": re.Code, "message": re.Message,
		"upstream_status": re.UpstreamStatus,
	}
	if len(re.Missing) > 0 {
		detail["missing"] = re.Missing
	}
	if re.Details != "" {
		detail["details"] = re.Details
	}
	if re.TicketID != "" {
		detail["ticket_id"] = re.TicketID
	}
	rt.appendEvent(ctx, subID, findingID, kind, detail)
}

func (rt *vulnhubRetester) recordTicketCallbackFailure(ctx context.Context, subID, findingID int64, ticketID string, re *vulnhubRetestError) {
	kind := "ticket_callback_failed"
	switch {
	case re.Halted:
		kind = "ticket_callback_halted"
	case re.UpstreamStatus == http.StatusBadRequest:
		kind = "ticket_callback_rejected"
	}
	detail := map[string]any{
		"ticket_id": ticketID, "code": re.Code, "message": re.Message,
		"upstream_status": re.UpstreamStatus,
	}
	if len(re.Missing) > 0 {
		detail["missing"] = re.Missing
	}
	if re.Details != "" {
		detail["details"] = re.Details
	}
	rt.appendEvent(ctx, subID, findingID, kind, detail)
}

// Pending lists the project's retest queue (flowState=retest_pending). The
// requested project falls back to vulnhub.defaultProjectId / a single
// configured project and must be inside vulnhub.projectIds.
func (rt *vulnhubRetester) Pending(ctx context.Context, requestedProject string) (*vulnhub.VulnList, string, error) {
	if err := rt.ensureConfigured(); err != nil {
		return nil, "", err
	}
	projectID, err := rt.resolveProject(requestedProject)
	if err != nil {
		return nil, "", err
	}
	list, lerr := rt.api.ListRetestPending(ctx, projectID)
	if lerr != nil {
		return nil, "", rt.remoteError(ctx, lerr, "list_retest_pending")
	}
	if list == nil {
		list = &vulnhub.VulnList{}
	}
	if list.Items == nil {
		list.Items = []vulnhub.Vuln{}
	}
	return list, projectID, nil
}

// Snapshot fetches the frozen initial-test snapshot of one vulnerability. A
// platform 404 (the SDK's ErrNotFound) is surfaced as 404
// RETEST_SNAPSHOT_NOT_FOUND so callers can fall back to the live vuln detail.
func (rt *vulnhubRetester) Snapshot(ctx context.Context, vulnID string) (json.RawMessage, error) {
	if err := rt.ensureConfigured(); err != nil {
		return nil, err
	}
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "VULN_ID_REQUIRED", Message: "vulnId is required"}
	}
	raw, err := rt.api.GetInitialSnapshot(ctx, vulnID)
	if err != nil {
		if errors.Is(err, vulnhub.ErrNotFound) || vulnhub.IsNotFound(err) {
			return nil, &vulnhubRetestError{
				Status: http.StatusNotFound, Code: "RETEST_SNAPSHOT_NOT_FOUND",
				Message: "该漏洞暂无初测快照（平台返回 404）；可回退使用漏洞详情/待复测列表内容进行复测", Err: err,
			}
		}
		return nil, rt.remoteError(ctx, err, "get_initial_snapshot")
	}
	if !json.Valid(raw) {
		return nil, &vulnhubRetestError{
			Status: http.StatusBadGateway, Code: "VULNHUB_BAD_SNAPSHOT",
			Message: "平台返回的初测快照不是有效 JSON",
		}
	}
	return raw, nil
}

// History lists prior retest rounds of one vulnerability.
func (rt *vulnhubRetester) History(ctx context.Context, vulnID string) ([]vulnhub.Retest, error) {
	if err := rt.ensureConfigured(); err != nil {
		return nil, err
	}
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "VULN_ID_REQUIRED", Message: "vulnId is required"}
	}
	items, err := rt.api.ListRetests(ctx, vulnID)
	if err != nil {
		return nil, rt.remoteError(ctx, err, "list_retests")
	}
	if items == nil {
		items = []vulnhub.Retest{}
	}
	return items, nil
}

// Retest runs the local-first M9 retest flow for one already-mapped finding:
//
//	config → project allowlist → halt check → mapped submission proof
//	→ payload/D100/evidence/proof local gate (zero remote writes)
//	→ ticket callback retest passthrough (exactly once; SDK never
//	  blind-retries) → receipt + events.
//
// v19 (P3-7): POST /vulns/:id/retests is NOT in the ARTEX service-key
// whitelist (the platform always answers 403), so the round is delivered via
// POST /report-tickets/:id/callback with the gated retest object as its
// `retest` member. The ticket comes from req.TicketID or is resolved from the
// active tickets targeting the mapped vuln.
//
// A finding without a vulnhub_submissions row carrying a platform vuln id in
// the resolved project is rejected with 409 RETEST_REQUIRES_SUBMISSION; the
// requested vulnId must equal that mapping (409 RETEST_VULN_MISMATCH).
func (rt *vulnhubRetester) Retest(ctx context.Context, findingID int64, req *vulnhubRetestRequest) (*vulnhubRetestOutcome, error) {
	if findingID <= 0 {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_FINDING_ID", Message: "bad finding id"}
	}
	if req == nil {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "request body is required"}
	}
	if err := rt.ensureConfigured(); err != nil {
		return nil, err
	}
	if rt.store == nil {
		return nil, &vulnhubRetestError{Status: http.StatusServiceUnavailable, Code: "STORE_UNAVAILABLE", Message: "database unavailable"}
	}
	vulnID := strings.TrimSpace(req.VulnID)
	if vulnID == "" {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "VULN_ID_REQUIRED", Message: "vulnId is required"}
	}
	projectID, err := rt.resolveProject(req.ProjectID)
	if err != nil {
		return nil, err
	}
	if err := rt.checkWritable(ctx); err != nil {
		return nil, err
	}

	sub, serr := rt.store.GetVulnhubSubmission(ctx, findingID, projectID)
	if serr != nil {
		return nil, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交映射失败", Err: serr}
	}
	var subID int64
	mappedVulnID := ""
	if sub != nil {
		subID = sub.ID
		mappedVulnID = strings.TrimSpace(sub.PlatformVulnID)
	}
	if sub == nil || mappedVulnID == "" {
		rt.appendEvent(ctx, subID, findingID, "retest_requires_submission", map[string]any{
			"project_id": projectID, "vuln_id": vulnID,
		})
		return nil, &vulnhubRetestError{
			Status: http.StatusConflict, Code: "RETEST_REQUIRES_SUBMISSION",
			Message: "该 finding 在项目 " + projectID + " 尚无已提交的峰巢漏洞映射（platform_vuln_id），不能复测；请先通过 vulnhub/submit 完成初测提交",
		}
	}
	if mappedVulnID != vulnID {
		rt.appendEvent(ctx, subID, findingID, "retest_vuln_mismatch", map[string]any{
			"project_id": projectID, "vuln_id": vulnID, "mapped_vuln_id": mappedVulnID,
		})
		return nil, &vulnhubRetestError{
			Status: http.StatusConflict, Code: "RETEST_VULN_MISMATCH",
			Message: "vulnId 与 finding 的已提交漏洞映射不一致（映射为 " + mappedVulnID + "）；复测只能针对该 finding 已提交的漏洞",
		}
	}

	result := strings.ToLower(strings.TrimSpace(req.Result))
	switch result {
	case "fixed", "unfixed", "partial", "unverifiable":
	case "":
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "RESULT_REQUIRED", Message: "result is required (fixed / unfixed / partial / unverifiable)"}
	default:
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "RETEST_RESULT_INVALID", Message: "result 必须为 fixed / unfixed / partial / unverifiable"}
	}

	summary := strings.TrimSpace(req.Summary)
	notes := strings.TrimSpace(req.Notes)
	if summary == "" {
		// The platform treats summary/notes as synonyms; mirror that so a
		// notes-only request can satisfy the unverifiable ≥20 rune rule.
		summary = notes
	}
	p := vulnhub.BuildRetestPayload(vulnhub.RetestBuildInput{
		Result: result, Summary: summary, Method: req.Method,
		TestCases: req.TestCases, POC: req.POC, EvidenceIDs: req.EvidenceIDs,
	})
	p.Notes = notes
	p.RetestDate = strings.TrimSpace(req.RetestDate)
	p.RetesterID = strings.TrimSpace(req.RetesterID)

	if err := mergeRetestEvidences(&p, req.Evidences); err != nil {
		rt.appendEvent(ctx, subID, findingID, "retest_gate_failed", map[string]any{
			"vuln_id": vulnID, "result": p.Result, "error": err.Error(),
		})
		return nil, err
	}
	if err := applyRetestStatusOverrides(&p, req.VulnStatus, req.IsFixed); err != nil {
		rt.appendEvent(ctx, subID, findingID, "retest_status_mismatch", map[string]any{
			"vuln_id": vulnID, "result": p.Result, "error": err.Error(),
		})
		return nil, err
	}
	// Local D100 + evidence-role + this-round-proof gate. A failure performs
	// zero remote calls (no PushRetest, no evidence upload).
	gate := vulnhub.EvaluateRetestGate(p)
	if !gate.OK {
		rt.appendEvent(ctx, subID, findingID, "retest_gate_failed", map[string]any{
			"vuln_id": vulnID, "result": p.Result, "missing": gate.Missing, "warnings": gate.Warnings,
			"evidence_count": len(p.Evidences), "test_case_count": len(p.TestCases),
			"has_poc": strings.TrimSpace(p.POC) != "", "retester_id": p.RetesterID, "retest_date": p.RetestDate,
		})
		return nil, &vulnhubRetestError{
			Status: http.StatusUnprocessableEntity, Code: "LOCAL_RETEST_GATE_FAILED",
			Message: "本地复测门禁未通过", Missing: gate.Missing, Warnings: gate.Warnings,
		}
	}

	ticketID, terr := rt.resolveRetestTicket(ctx, projectID, vulnID, strings.TrimSpace(req.TicketID))
	if terr != nil {
		rt.recordRetestFailure(ctx, subID, findingID, vulnID, terr)
		return nil, terr
	}
	retestRaw, merr := json.Marshal(p)
	if merr != nil {
		return nil, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "构建复测回调失败: " + merr.Error(), Err: merr}
	}
	rt.appendEvent(ctx, subID, findingID, "retest_submitting", map[string]any{
		"vuln_id": vulnID, "result": p.Result, "vuln_status": p.VulnStatus, "is_fixed": p.IsFixed,
		"method": p.Method, "evidences": p.Evidences, "test_case_count": len(p.TestCases),
		"has_poc": strings.TrimSpace(p.POC) != "", "retester_id": p.RetesterID, "retest_date": p.RetestDate,
		"ticket_id": ticketID, "via": "ticket_callback",
	})

	raw, cerr := rt.api.CallbackTicket(ctx, ticketID, vulnhub.TicketCallbackInput{Retest: retestRaw})
	if cerr != nil {
		re := rt.remoteError(ctx, cerr, "callback_retest")
		rt.recordRetestFailure(ctx, subID, findingID, vulnID, re)
		return nil, re
	}
	res := parseRetestCallbackReceipt(raw)
	vulnStatus := res.VulnStatus
	if vulnStatus == nil {
		vulnStatus = p.VulnStatus
	}
	isFixed := res.IsFixed
	if isFixed == nil {
		isFixed = p.IsFixed
	}
	out := &vulnhubRetestOutcome{
		FindingID: findingID, ProjectID: projectID, VulnID: vulnID,
		Result: p.Result, Retest: res, VulnStatus: vulnStatus, IsFixed: isFixed,
		Gate: gate, Warnings: gate.Warnings, Payload: p,
		TicketID: ticketID, Callback: raw,
	}
	rt.appendEvent(ctx, subID, findingID, "retest_submitted", map[string]any{
		"vuln_id": vulnID, "retest_id": res.RetestID, "round": res.Round,
		"result": p.Result, "vuln_status": vulnStatus, "is_fixed": isFixed,
		"method": p.Method, "evidence_count": len(p.Evidences), "evidence_ids": retestEvidenceIDs(p.Evidences),
		"test_case_count": len(p.TestCases), "has_poc": strings.TrimSpace(p.POC) != "",
		"retester_id": p.RetesterID, "retest_date": p.RetestDate,
		"ticket_id": ticketID, "via": "ticket_callback",
	})
	return out, nil
}

// resolveRetestTicket picks the ticket that carries the retest callback.
// An explicit ticketId must belong to the resolved project and target the
// mapped vuln; otherwise the active (open/answered) vuln tickets are listed
// and a marked retest ticket is preferred (the platform stays authoritative
// for retest-ness). No active ticket → 409 RETEST_TICKET_REQUIRED with an
// actionable message (create the retest ticket on the platform first).
func (rt *vulnhubRetester) resolveRetestTicket(ctx context.Context, projectID, vulnID, explicit string) (string, *vulnhubRetestError) {
	if explicit != "" {
		detail, err := rt.api.GetTicketDetail(ctx, explicit)
		if err != nil {
			return "", rt.remoteError(ctx, err, "get_retest_ticket")
		}
		if detail == nil {
			return "", &vulnhubRetestError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台返回了空的工单详情"}
		}
		if strings.TrimSpace(detail.ProjectID) != projectID ||
			!strings.EqualFold(strings.TrimSpace(detail.TargetType), "vuln") ||
			strings.TrimSpace(detail.TargetID) != vulnID {
			return "", &vulnhubRetestError{
				Status: http.StatusConflict, Code: "RETEST_TICKET_MISMATCH",
				Message: "ticketId 对应的工单不属于该项目或未 targeting 该漏洞（需 targetType=vuln 且 targetId=" + vulnID + "）",
			}
		}
		return explicit, nil
	}
	list, err := rt.api.ListTicketsFiltered(ctx, vulnhub.TicketListFilter{
		ProjectID: projectID, TargetType: "vuln", Status: "open,answered", Page: 1, PageSize: 100,
	})
	if err != nil {
		return "", rt.remoteError(ctx, err, "list_retest_tickets")
	}
	var candidates []vulnhub.Ticket
	if list != nil {
		for _, t := range list.Items {
			if strings.EqualFold(strings.TrimSpace(t.TargetType), "vuln") && strings.TrimSpace(t.TargetID) == vulnID {
				candidates = append(candidates, t)
			}
		}
	}
	if len(candidates) == 0 {
		return "", &vulnhubRetestError{
			Status: http.StatusConflict, Code: "RETEST_TICKET_REQUIRED",
			Message: "复测须经复测工单回调透传（平台白名单不含 POST /vulns/:id/retests）；未找到该漏洞的活跃工单，请先在峰巢平台创建复测工单，或在请求中提供 ticketId",
		}
	}
	limit := len(candidates)
	if limit > 5 {
		limit = 5
	}
	for i := 0; i < limit; i++ {
		detail, derr := rt.api.GetTicketDetail(ctx, candidates[i].ID)
		if derr == nil && detail != nil && detail.IsRetest() {
			return candidates[i].ID, nil
		}
	}
	return candidates[0].ID, nil
}

// parseRetestCallbackReceipt extracts the retest receipt fields from the
// callback response (top-level or nested under "retest"); missing fields stay
// zero/nil and the caller falls back to the submitted payload's D100 values.
func parseRetestCallbackReceipt(raw json.RawMessage) *vulnhub.PushRetestResult {
	out := &vulnhub.PushRetestResult{}
	if len(raw) == 0 || !json.Valid(raw) {
		return out
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return out
	}
	src := m
	if nested, ok := m["retest"]; ok {
		var nm map[string]json.RawMessage
		if json.Unmarshal(nested, &nm) == nil {
			src = nm
		}
	}
	if v, ok := src["retestId"]; ok {
		_ = json.Unmarshal(v, &out.RetestID)
	}
	if v, ok := src["round"]; ok {
		_ = json.Unmarshal(v, &out.Round)
	}
	if v, ok := src["vulnStatus"]; ok {
		var s *string
		if json.Unmarshal(v, &s) == nil {
			out.VulnStatus = s
		}
	}
	if v, ok := src["isFixed"]; ok {
		var b *bool
		if json.Unmarshal(v, &b) == nil {
			out.IsFixed = b
		}
	}
	return out
}

// TicketCallback sends one ticket callback. The finding's current mapped
// payload is the baseline for `fields`; body fields override it and body
// testCases are appended (deduped) to the finding-derived cases. The platform
// stays authoritative for ticket visibility, the callback coverage gate and
// D100; 400 TICKET_CALLBACK_MISSING + missing[]/details are passed through.
//
// ticketId is required (take it from the submit/retest 409
// TICKET_CALLBACK_REQUIRED response); no guessing from earlier responses.
func (rt *vulnhubRetester) TicketCallback(ctx context.Context, findingID int64, req *vulnhubTicketCallbackRequest) (*vulnhubTicketCallbackOutcome, error) {
	if findingID <= 0 {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_FINDING_ID", Message: "bad finding id"}
	}
	if req == nil {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "request body is required"}
	}
	if err := rt.ensureConfigured(); err != nil {
		return nil, err
	}
	if rt.store == nil {
		return nil, &vulnhubRetestError{Status: http.StatusServiceUnavailable, Code: "STORE_UNAVAILABLE", Message: "database unavailable"}
	}
	ticketID := strings.TrimSpace(req.TicketID)
	if ticketID == "" {
		return nil, &vulnhubRetestError{
			Status: http.StatusBadRequest, Code: "TICKET_ID_REQUIRED",
			Message: "ticketId is required（取上次 submit/retest 409 TICKET_CALLBACK_REQUIRED 响应中的 ticket_id）",
		}
	}
	projectID, err := rt.resolveProject(req.ProjectID)
	if err != nil {
		return nil, err
	}
	if err := rt.checkWritable(ctx); err != nil {
		return nil, err
	}
	retestRaw, rerr := normalizeTicketCallbackRetest(req.Retest)
	if rerr != nil {
		return nil, rerr
	}

	// Every finding-scoped callback resolves the finding first (404 for an
	// unknown id). A callback carrying `retest` is for a retest ticket: the
	// platform only accepts the retest object there (mixed initial-ticket
	// fields/testCases/evidenceIds → 400 TICKET_RETEST_ONLY), so finding-derived
	// content must never be injected into that body. Start from an empty payload
	// and only pass through top-level members the caller explicitly supplied.
	// Initial ticket callbacks keep using the finding as the fields baseline.
	if rt.build == nil {
		return nil, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "缺少 finding 视图构建器"}
	}
	view, berr := rt.build(ctx, findingID)
	if berr != nil {
		if errors.Is(berr, errVulnhubFindingNotFound) {
			return nil, &vulnhubRetestError{Status: http.StatusNotFound, Code: "FINDING_NOT_FOUND", Message: "finding not found", Err: berr}
		}
		return nil, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "构建 finding 视图失败: " + berr.Error(), Err: berr}
	}
	retestMode := len(retestRaw) > 0
	var cb vulnhub.TicketCallbackInput
	if retestMode {
		cb = vulnhub.BuildTicketCallback(vulnhub.PushVulnInput{}, req.EvidenceIDs, req.VerificationSummary)
	} else {
		build := vulnhub.BuildVulnSubmission(*view, vulnhub.SubmissionOptions{InstanceID: rt.cfg.InstanceID})
		cb = vulnhub.BuildTicketCallback(build.Payload, req.EvidenceIDs, req.VerificationSummary)
	}
	if len(req.Fields) > 0 {
		if cb.Fields == nil {
			cb.Fields = map[string]any{}
		}
		for k, v := range req.Fields {
			cb.Fields[k] = v
		}
	}
	if len(req.TestCases) > 0 {
		if retestMode {
			cb.TestCases = append([]vulnhub.VulnTestCase(nil), req.TestCases...)
		} else {
			cb.TestCases = appendUniqueVulnTestCases(cb.TestCases, req.TestCases)
		}
	}
	if retestMode {
		cb.Retest = retestRaw
	}

	// Best-effort: attach callback events to the finding's existing submission
	// row when there is one (a ticket callback never requires a mapping).
	var subID int64
	if sub, serr := rt.store.GetVulnhubSubmission(ctx, findingID, projectID); serr == nil && sub != nil {
		subID = sub.ID
	}

	rt.appendEvent(ctx, subID, findingID, "ticket_callback_submitting", map[string]any{
		"ticket_id": ticketID, "project_id": projectID,
		"field_count": len(cb.Fields), "test_case_count": len(cb.TestCases), "evidence_count": len(cb.EvidenceIDs),
		"has_retest": len(cb.Retest) > 0, "has_verification_summary": strings.TrimSpace(cb.VerificationSummary) != "",
	})

	raw, cerr := rt.api.CallbackTicket(ctx, ticketID, cb)
	if cerr != nil {
		re := rt.remoteError(ctx, cerr, "callback_ticket")
		rt.recordTicketCallbackFailure(ctx, subID, findingID, ticketID, re)
		return nil, re
	}
	out := &vulnhubTicketCallbackOutcome{FindingID: findingID, ProjectID: projectID, TicketID: ticketID, Callback: raw, Input: cb}
	detail := map[string]any{
		"ticket_id": ticketID, "project_id": projectID,
		"field_count": len(cb.Fields), "test_case_count": len(cb.TestCases), "evidence_count": len(cb.EvidenceIDs),
		"has_retest": len(cb.Retest) > 0,
	}
	for k, v := range summarizeTicketCallbackResponse(raw) {
		detail[k] = v
	}
	rt.appendEvent(ctx, subID, findingID, "ticket_callback_submitted", detail)
	return out, nil
}

// mergeRetestEvidences applies explicit role-bearing evidences first, then
// appends evidenceIds (already mapped by BuildRetestPayload with the
// result-derived role). Explicit roles win and the combined unique count is
// capped at the platform's 20.
func mergeRetestEvidences(p *vulnhub.PushRetestInput, explicit []vulnhub.RetestEvidence) error {
	derived := p.Evidences
	seen := make(map[string]bool, len(derived)+len(explicit))
	out := make([]vulnhub.RetestEvidence, 0, len(derived)+len(explicit))
	for _, e := range explicit {
		id := strings.TrimSpace(e.EvidenceID)
		if id == "" {
			return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "RETEST_EVIDENCE_INVALID", Message: "evidences[] 每项都必须包含非空 evidenceId"}
		}
		role := strings.ToLower(strings.TrimSpace(e.Role))
		if role == "" {
			role = vulnhub.RetestEvidenceRole(p.Result)
			if role == "" {
				role = "other"
			}
		}
		switch role {
		case "existence", "fix", "other":
		default:
			return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "RETEST_EVIDENCE_ROLE_INVALID", Message: "evidences[].role 必须为 existence / fix / other"}
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, vulnhub.RetestEvidence{EvidenceID: id, Role: role})
	}
	for _, e := range derived {
		id := strings.TrimSpace(e.EvidenceID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		role := strings.ToLower(strings.TrimSpace(e.Role))
		if role == "" {
			role = "other"
		}
		out = append(out, vulnhub.RetestEvidence{EvidenceID: id, Role: role})
	}
	if len(out) > maxVulnhubRetestEvidences {
		return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "RETEST_EVIDENCES_TOO_MANY", Message: "复测证据最多 20 条"}
	}
	p.Evidences = out
	return nil
}

// applyRetestStatusOverrides enforces D100 when the caller explicitly supplies
// vulnStatus/isFixed: omitted fields keep the result-derived defaults from
// BuildRetestPayload, explicit values must be consistent with result
// (unfixed also allows closed/accepted; unverifiable requires null). A
// conflict is a local 400 RETEST_STATUS_MISMATCH and performs no remote call.
func applyRetestStatusOverrides(p *vulnhub.PushRetestInput, rawStatus, rawFixed json.RawMessage) error {
	statusPresent, statusVal, err := decodeOptionalJSONString(rawStatus)
	if err != nil {
		return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "RETEST_STATUS_MISMATCH", Message: "vulnStatus 必须是字符串或 null"}
	}
	fixedPresent, fixedVal, err := decodeOptionalJSONBool(rawFixed)
	if err != nil {
		return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "RETEST_STATUS_MISMATCH", Message: "isFixed 必须是布尔值或 null"}
	}
	conflict := func(hint string) error {
		return &vulnhubRetestError{
			Status: http.StatusBadRequest, Code: "RETEST_STATUS_MISMATCH", Message: hint,
			Missing: []vulnhub.Missing{{Key: "statusConsistency", Label: "复测后漏洞状态", Hint: hint}},
		}
	}
	switch strings.ToLower(strings.TrimSpace(p.Result)) {
	case "fixed":
		if statusPresent && (statusVal == nil || *statusVal != "fixed") {
			return conflict("D100 不一致：result=fixed 时必须 vulnStatus=fixed 且 isFixed=true")
		}
		if fixedPresent && (fixedVal == nil || !*fixedVal) {
			return conflict("D100 不一致：result=fixed 时必须 vulnStatus=fixed 且 isFixed=true")
		}
	case "partial":
		if statusPresent && (statusVal == nil || *statusVal != "partial") {
			return conflict("D100 不一致：result=partial 时必须 vulnStatus=partial 且 isFixed=false")
		}
		if fixedPresent && (fixedVal == nil || *fixedVal) {
			return conflict("D100 不一致：result=partial 时必须 vulnStatus=partial 且 isFixed=false")
		}
	case "unfixed":
		if statusPresent {
			if statusVal == nil {
				return conflict("D100 不一致：result=unfixed 时 vulnStatus 必须为 unfixed / closed / accepted 且 isFixed=false")
			}
			switch *statusVal {
			case "unfixed", "closed", "accepted":
			default:
				return conflict("D100 不一致：result=unfixed 时 vulnStatus 必须为 unfixed / closed / accepted 且 isFixed=false")
			}
		}
		if fixedPresent && (fixedVal == nil || *fixedVal) {
			return conflict("D100 不一致：result=unfixed 时 vulnStatus 必须为 unfixed / closed / accepted 且 isFixed=false")
		}
	case "unverifiable":
		if statusPresent && statusVal != nil {
			return conflict("D100 不一致：result=unverifiable 时 vulnStatus 必须为 null 或省略")
		}
		if fixedPresent && fixedVal != nil {
			return conflict("D100 不一致：result=unverifiable 时 isFixed 必须为 null 或省略")
		}
	default:
		// An invalid/empty result is reported by the caller before this point
		// (and again by EvaluateRetestGate); explicit statuses are ignored.
		return nil
	}
	if statusPresent {
		p.VulnStatus = statusVal
	}
	if fixedPresent {
		p.IsFixed = fixedVal
	}
	return nil
}

func decodeOptionalJSONString(raw json.RawMessage) (bool, *string, error) {
	t := strings.TrimSpace(string(raw))
	if t == "" {
		return false, nil, nil
	}
	if t == "null" {
		return true, nil, nil
	}
	var s string
	if err := json.Unmarshal([]byte(t), &s); err != nil {
		return false, nil, err
	}
	s = strings.ToLower(strings.TrimSpace(s))
	return true, &s, nil
}

func decodeOptionalJSONBool(raw json.RawMessage) (bool, *bool, error) {
	t := strings.TrimSpace(string(raw))
	if t == "" {
		return false, nil, nil
	}
	if t == "null" {
		return true, nil, nil
	}
	var b bool
	if err := json.Unmarshal([]byte(t), &b); err != nil {
		return false, nil, err
	}
	return true, &b, nil
}

func retestEvidenceIDs(list []vulnhub.RetestEvidence) []string {
	out := make([]string, 0, len(list))
	for _, e := range list {
		if id := strings.TrimSpace(e.EvidenceID); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// normalizeTicketCallbackRetest validates that a callback retest member is a
// JSON object (or null/absent) and returns it verbatim. It is not re-encoded
// through PushRetestInput on purpose: partial edits must not gain explicit
// null vulnStatus/isFixed fields.
func normalizeTicketCallbackRetest(raw json.RawMessage) (json.RawMessage, error) {
	t := strings.TrimSpace(string(raw))
	if t == "" || t == "null" {
		return nil, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(t), &obj); err != nil {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "INVALID_RETEST", Message: "retest 必须是 JSON 对象"}
	}
	return json.RawMessage(t), nil
}

// appendUniqueVulnTestCases appends body-supplied test cases after the
// finding-derived ones, skipping exact duplicates.
func appendUniqueVulnTestCases(base, extra []vulnhub.VulnTestCase) []vulnhub.VulnTestCase {
	out := make([]vulnhub.VulnTestCase, 0, len(base)+len(extra))
	out = append(out, base...)
	for _, tc := range extra {
		dup := false
		for _, have := range out {
			if have == tc {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, tc)
		}
	}
	return out
}

// summarizeTicketCallbackResponse picks the small scalar receipt fields worth
// recording in the audit event; the callback body itself is returned verbatim
// to the caller.
func summarizeTicketCallbackResponse(raw json.RawMessage) map[string]any {
	out := map[string]any{}
	if len(raw) == 0 || !json.Valid(raw) {
		return out
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return out
	}
	for _, k := range []string{"ok", "callbackTicketId", "auditItemId", "cycle", "cycleOpened", "auditStatus", "contentChanged", "targetType", "targetId"} {
		if v, ok := m[k]; ok && v != nil {
			out[k] = v
		}
	}
	return out
}
