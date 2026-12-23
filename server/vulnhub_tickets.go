package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/db"
)

// vulnhubTicketAPI is the report-ticket surface of *vulnhub.Client used by the
// ticket center endpoints. It is kept separate from vulnhubRetestAPI so the
// existing retest fakes stay untouched; the production client satisfies both.
// CallbackTicket itself is reused from vulnhubRetestAPI (same client).
type vulnhubTicketAPI interface {
	ListTicketsFiltered(ctx context.Context, f vulnhub.TicketListFilter) (*vulnhub.TicketList, error)
	GetTicketDetail(ctx context.Context, ticketID string) (*vulnhub.TicketDetail, error)
	ReplyTicket(ctx context.Context, ticketID, body, visibility string) (*vulnhub.TicketReplyResult, error)
}

var _ vulnhubTicketAPI = (*vulnhub.Client)(nil)

// vulnhubTicketStore is the DB subset used by the ticket service. The extra
// methods are already implemented by *db.DB; vulnhubStore is left untouched so
// the submission/retest fakes keep compiling.
type vulnhubTicketStore interface {
	vulnhubStore
	ListVulnhubSubmissions(ctx context.Context, projectID string, limit int) ([]*db.VulnhubSubmission, error)
}

// vulnhubFindingRetestStore is optionally implemented by the store (db.DB) to
// auto-build a retest-ticket callback from the latest local finding_retests
// verdict when the caller did not supply body.retest.
type vulnhubFindingRetestStore interface {
	ListFindingRetests(findingID int64) ([]*db.FindingRetest, error)
}

// vulnhubTicketService implements the tickets/callback parity surface. The
// embedded retester supplies config, HTTP API + store, the finding-view builder
// and all shared guards/error/event helpers (resolveProject/checkWritable/
// remoteError/appendEvent/recordTicketCallbackFailure).
type vulnhubTicketService struct {
	*vulnhubRetester
	ticketAPI   vulnhubTicketAPI
	ticketStore vulnhubTicketStore
	retestStore vulnhubFindingRetestStore
}

// vulnhubTicketsFactory builds the ticket service for one request. Tests use
// it to inject a fake-backed service; production always passes
// s.newVulnhubTickets.
type vulnhubTicketsFactory func() (*vulnhubTicketService, error)

// newVulnhubTickets builds the production ticket service from the same config,
// client and store the submission/retest flows use.
func (s *Server) newVulnhubTickets() (*vulnhubTicketService, error) {
	rt, err := s.newVulnhubRetester()
	if err != nil {
		return nil, err
	}
	api, ok := rt.api.(vulnhubTicketAPI)
	if !ok {
		return nil, errors.New("vulnhub client does not support ticket operations")
	}
	store, ok := rt.store.(vulnhubTicketStore)
	if !ok {
		return nil, errors.New("vulnhub store does not support ticket operations")
	}
	ts := &vulnhubTicketService{vulnhubRetester: rt, ticketAPI: api, ticketStore: store}
	if rs, ok := rt.store.(vulnhubFindingRetestStore); ok {
		ts.retestStore = rs
	}
	return ts, nil
}

// --- project allowlist helpers ---

func (ts *vulnhubTicketService) allowlist() []string {
	out := make([]string, 0, len(ts.cfg.ProjectIDs))
	for _, p := range ts.cfg.ProjectIDs {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// projectAllowed enforces the vulnhub.projectIds allowlist for by-id routes.
// An empty ticket projectId is never allowed (fail closed).
func (ts *vulnhubTicketService) projectAllowed(projectID string) bool {
	p := strings.TrimSpace(projectID)
	if p == "" {
		return false
	}
	allow := ts.allowlist()
	if len(allow) == 0 {
		return true
	}
	for _, a := range allow {
		if a == p {
			return true
		}
	}
	return false
}

// resolveListProjects picks the project scope for GET /api/vulnhub/tickets:
// an explicit projectId (must be allowlisted), else defaultProjectId, else the
// single configured project, else every configured project (merged), else an
// unfiltered platform query when no allowlist is configured at all.
func (ts *vulnhubTicketService) resolveListProjects(requested string) ([]string, error) {
	p := strings.TrimSpace(requested)
	allow := ts.allowlist()
	denied := func() error {
		return &vulnhubRetestError{
			Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED",
			Message: "项目不在 vulnhub.projectIds 授权列表中",
		}
	}
	if p != "" {
		if len(allow) > 0 && !containsProjectID(allow, p) {
			return nil, denied()
		}
		return []string{p}, nil
	}
	if d := strings.TrimSpace(ts.cfg.DefaultProjectID); d != "" {
		if len(allow) > 0 && !containsProjectID(allow, d) {
			return nil, denied()
		}
		return []string{d}, nil
	}
	if len(allow) == 1 {
		return []string{allow[0]}, nil
	}
	if len(allow) > 1 {
		return allow, nil
	}
	return []string{""}, nil
}

func containsProjectID(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

// ticketRowAllowed is the list-side defence in depth: a row is kept only when
// its own projectId belongs to the requested/allowed scope (empty projectId is
// dropped so general/null-project tickets cannot leak into a project list).
func (ts *vulnhubTicketService) ticketRowAllowed(itemProjectID, scope string, allow []string) bool {
	itemProjectID = strings.TrimSpace(itemProjectID)
	if itemProjectID == "" {
		return false
	}
	if scope != "" {
		return itemProjectID == scope
	}
	if len(allow) == 0 {
		return true
	}
	return containsProjectID(allow, itemProjectID)
}

// --- list ---

// vulnhubTicketListQuery is the parsed query for GET /api/vulnhub/tickets.
type vulnhubTicketListQuery struct {
	ProjectID     string
	Status        string
	TargetType    string
	SourceType    string
	Q             string
	Page          int
	PageSize      int
	IncludeClosed bool
}

func ticketStatusRank(status string) int {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "open":
		return 0
	case "answered":
		return 1
	case "closed":
		return 2
	default:
		return 3
	}
}

func ticketStatsOf(items []vulnhub.Ticket) vulnhub.TicketStats {
	st := vulnhub.TicketStats{Total: len(items)}
	for _, item := range items {
		switch strings.ToLower(strings.TrimSpace(item.Status)) {
		case "open":
			st.Open++
		case "answered":
			st.Answered++
		case "closed":
			st.Closed++
		}
	}
	return st
}

func sortTicketsForList(items []vulnhub.Ticket) {
	sort.SliceStable(items, func(i, j int) bool {
		ri, rj := ticketStatusRank(items[i].Status), ticketStatusRank(items[j].Status)
		if ri != rj {
			return ri < rj
		}
		if items[i].UpdatedAt != items[j].UpdatedAt {
			return items[i].UpdatedAt > items[j].UpdatedAt
		}
		return items[i].ID < items[j].ID
	})
}

// List lists report tickets for one project, or merges every configured
// project when no projectId/defaultProjectId narrows the scope. Rows from
// outside the allowed project scope are always dropped (defence in depth).
func (ts *vulnhubTicketService) List(ctx context.Context, q vulnhubTicketListQuery) (*vulnhub.TicketList, []string, error) {
	if err := ts.ensureConfigured(); err != nil {
		return nil, nil, err
	}
	projects, err := ts.resolveListProjects(q.ProjectID)
	if err != nil {
		return nil, nil, err
	}
	if len(projects) <= 1 {
		projectID := ""
		if len(projects) == 1 {
			projectID = projects[0]
		}
		list, lerr := ts.listProject(ctx, projectID, q)
		if lerr != nil {
			return nil, nil, lerr
		}
		return list, projects, nil
	}
	list, lerr := ts.listAcrossProjects(ctx, projects, q)
	if lerr != nil {
		return nil, nil, lerr
	}
	return list, projects, nil
}

func (ts *vulnhubTicketService) listProject(ctx context.Context, projectID string, q vulnhubTicketListQuery) (*vulnhub.TicketList, error) {
	res, err := ts.ticketAPI.ListTicketsFiltered(ctx, vulnhub.TicketListFilter{
		ProjectID: projectID, Status: q.Status, TargetType: q.TargetType, SourceType: q.SourceType,
		Q: q.Q, Page: q.Page, PageSize: q.PageSize, IncludeClosed: q.IncludeClosed,
	})
	if err != nil {
		return nil, ts.remoteError(ctx, err, "list_tickets")
	}
	if res == nil {
		res = &vulnhub.TicketList{}
	}
	allow := ts.allowlist()
	items := make([]vulnhub.Ticket, 0, len(res.Items))
	dropped := 0
	for _, item := range res.Items {
		if !ts.ticketRowAllowed(item.ProjectID, projectID, allow) {
			dropped++
			continue
		}
		items = append(items, item)
	}
	res.Items = items
	total := res.Total
	if total < len(items) {
		total = len(items)
	}
	if dropped > 0 {
		// The platform returned rows outside the project scope: do not expose
		// its total/stats (they would count foreign rows).
		total = len(items)
	}
	res.Total = total
	if res.Page <= 0 {
		res.Page = q.Page
	}
	if res.PageSize <= 0 {
		res.PageSize = q.PageSize
	}
	if dropped > 0 || res.Stats == nil {
		st := ticketStatsOf(items)
		st.Total = total
		res.Stats = &st
	}
	return res, nil
}

// listAcrossProjects merges tickets from every configured project (no
// projectId/defaultProjectId): it scans each project's pages (cap
// 20×100 per project), merges, sorts (open→answered→closed, updated desc) and
// paginates locally so pagination/totals never include foreign projects.
func (ts *vulnhubTicketService) listAcrossProjects(ctx context.Context, projects []string, q vulnhubTicketListQuery) (*vulnhub.TicketList, error) {
	const scanPageSize = 100
	const maxScanPages = 20
	allow := ts.allowlist()
	all := make([]vulnhub.Ticket, 0)
	for _, project := range projects {
		for page := 1; page <= maxScanPages; page++ {
			res, err := ts.ticketAPI.ListTicketsFiltered(ctx, vulnhub.TicketListFilter{
				ProjectID: project, Status: q.Status, TargetType: q.TargetType, SourceType: q.SourceType,
				Q: q.Q, Page: page, PageSize: scanPageSize, IncludeClosed: q.IncludeClosed,
			})
			if err != nil {
				return nil, ts.remoteError(ctx, err, "list_tickets")
			}
			if res == nil || len(res.Items) == 0 {
				break
			}
			for _, item := range res.Items {
				if ts.ticketRowAllowed(item.ProjectID, project, allow) {
					all = append(all, item)
				}
			}
			if len(res.Items) < scanPageSize {
				break
			}
		}
	}
	sortTicketsForList(all)
	total := len(all)
	start := (q.Page - 1) * q.PageSize
	if start > total {
		start = total
	}
	end := start + q.PageSize
	if end > total {
		end = total
	}
	pageItems := make([]vulnhub.Ticket, end-start)
	copy(pageItems, all[start:end])
	st := ticketStatsOf(all)
	return &vulnhub.TicketList{Items: pageItems, Total: total, Page: q.Page, PageSize: q.PageSize, Stats: &st}, nil
}

// --- detail ---

// assertTicketProject is the by-id allowlist gate (403 when the ticket's
// project is not a configured/allowed project).
func (ts *vulnhubTicketService) assertTicketProject(projectID string) error {
	if ts.projectAllowed(projectID) {
		return nil
	}
	return &vulnhubRetestError{
		Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED",
		Message: "工单所属项目不在 vulnhub.projectIds 授权列表中，拒绝访问",
	}
}

// Detail fetches one report ticket and enforces the project allowlist before
// returning it. Unknown tickets keep the platform's 404 code.
func (ts *vulnhubTicketService) Detail(ctx context.Context, ticketID string) (*vulnhub.TicketDetail, error) {
	if err := ts.ensureConfigured(); err != nil {
		return nil, err
	}
	id := strings.TrimSpace(ticketID)
	if id == "" {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "TICKET_ID_REQUIRED", Message: "ticketId is required"}
	}
	detail, err := ts.ticketAPI.GetTicketDetail(ctx, id)
	if err != nil {
		return nil, ts.remoteError(ctx, err, "get_ticket")
	}
	if detail == nil {
		return nil, &vulnhubRetestError{Status: http.StatusBadGateway, Code: "PLATFORM_INVALID_RESPONSE", Message: "峰巢返回了无法识别的工单详情"}
	}
	if err := ts.assertTicketProject(detail.ProjectID); err != nil {
		return nil, err
	}
	return detail, nil
}

// --- reply ---

// Reply posts one author reply after validating the body and loading the
// ticket (which enforces the project allowlist before any write).
func (ts *vulnhubTicketService) Reply(ctx context.Context, ticketID, body, visibility string) (*vulnhub.TicketReplyResult, *vulnhub.TicketDetail, error) {
	if err := ts.ensureConfigured(); err != nil {
		return nil, nil, err
	}
	id := strings.TrimSpace(ticketID)
	if id == "" {
		return nil, nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "TICKET_ID_REQUIRED", Message: "ticketId is required"}
	}
	if verr := validateVulnhubTicketReply(body, visibility); verr != nil {
		return nil, nil, verr
	}
	detail, err := ts.Detail(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	if herr := ts.checkWritable(ctx); herr != nil {
		return nil, nil, herr
	}
	out, err := ts.ticketAPI.ReplyTicket(ctx, id, body, strings.ToLower(strings.TrimSpace(visibility)))
	if err != nil {
		return nil, nil, ts.remoteError(ctx, err, "reply_ticket")
	}
	if out == nil {
		out = &vulnhub.TicketReplyResult{TicketID: id, Visibility: strings.ToLower(strings.TrimSpace(visibility)), Status: detail.Status}
	}
	return out, detail, nil
}

// validateVulnhubTicketReply mirrors TSF's reply validation: non-empty body
// (≤8000 chars) and visibility public|internal.
func validateVulnhubTicketReply(body, visibility string) *vulnhubRetestError {
	invalid := func(msg, field string) *vulnhubRetestError {
		details, _ := json.Marshal(map[string]any{"field": field})
		return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "TICKET_REPLY_INVALID", Message: msg, Details: string(details)}
	}
	if strings.TrimSpace(body) == "" {
		return invalid("回复内容不能为空", "body")
	}
	if utf8.RuneCountInString(body) > vulnhub.TicketReplyMax {
		return invalid(fmt.Sprintf("回复内容长度不能超过 %d", vulnhub.TicketReplyMax), "body")
	}
	vis := strings.ToLower(strings.TrimSpace(visibility))
	if vis != "public" && vis != "internal" {
		return invalid("visibility 仅支持 public / internal", "visibility")
	}
	return nil
}

// --- callback ---

// vulnhubTicketCallbackResult is the successful outcome of one ticket callback.
type vulnhubTicketCallbackResult struct {
	TicketID     string
	ProjectID    string
	TargetType   string
	TargetID     string
	FindingID    int64
	SubmissionID int64
	AutoBuilt    bool
	Coverage     *vulnhub.TicketCallbackCoverage
	Receipt      json.RawMessage
	Input        vulnhub.TicketCallbackInput
}

// invalidVulnhubTicketCallbackBody turns a ValidateCallbackBody verdict into a
// structured 400 (details carry the per-key errors / rejected / allowed lists).
func invalidVulnhubTicketCallbackBody(val vulnhub.CallbackBodyValidation) *vulnhubRetestError {
	msg := "回调参数无效"
	if len(val.Errors) > 0 {
		msg = val.Errors[0]
	}
	details, _ := json.Marshal(map[string]any{
		"errors": val.Errors, "rejectedFields": val.RejectedFields, "allowedFields": val.AllowedFields,
	})
	return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "TICKET_CALLBACK_INVALID", Message: msg, Details: string(details)}
}

// Callback is THE ticket-scoped callback handler:
//
//	load detail → project allowlist → closed/target checks → validate keys →
//	(auto-build from the mapped local finding / local retest) → local missing[]
//	coverage gate (zero platform writes) → CallbackTicket → audit events.
//
// Initial tickets: fields/testCases/evidenceIds come from BuildVulnSubmission
// for the local submission mapped by platform_vuln_id=targetId in the same
// project, with caller-supplied values overriding/appending. Retest tickets:
// ONLY caller-supplied members + the raw retest object (never derived initial
// fields, which the platform rejects with TICKET_RETEST_ONLY); when body.retest
// is absent, a local completed finding_retests verdict can build it.
func (ts *vulnhubTicketService) Callback(ctx context.Context, ticketID string, rawBody []byte, forceAuto bool) (*vulnhubTicketCallbackResult, error) {
	id := strings.TrimSpace(ticketID)
	if id == "" {
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "TICKET_ID_REQUIRED", Message: "ticketId is required"}
	}
	if err := ts.ensureConfigured(); err != nil {
		return nil, err
	}
	body := bytes.TrimSpace(rawBody)
	if len(body) == 0 {
		body = []byte("{}")
	}
	// Preflight: reject malformed JSON / unknown top-level keys / bad shapes
	// before the first remote read. targetType is unknown here, so both field
	// whitelists are accepted; the per-target check runs right after detail.
	pre := vulnhub.ValidateCallbackBody(body, "", id, vulnhub.CallbackValidateOptions{AllowWrapper: true})
	if !pre.OK {
		return nil, invalidVulnhubTicketCallbackBody(pre)
	}

	detail, err := ts.Detail(ctx, id)
	if err != nil {
		return nil, err
	}
	targetType := strings.ToLower(strings.TrimSpace(detail.TargetType))
	if targetType != "vuln" && targetType != "chain" {
		return nil, &vulnhubRetestError{
			Status: http.StatusConflict, Code: "TICKET_TARGET_UNSUPPORTED",
			Message: "该工单未关联可补料的漏洞/攻击链路目标（如整份报告问题），无法通过回调补料",
		}
	}
	if strings.EqualFold(strings.TrimSpace(detail.Status), "closed") {
		return nil, &vulnhubRetestError{
			Status: http.StatusConflict, Code: "REPORT_TICKET_INVALID_TRANSITION",
			Message: "工单已关闭，仅 open/answered 工单可补料回调；请先重开（closed→open）",
		}
	}
	val := vulnhub.ValidateCallbackBody(body, targetType, id, vulnhub.CallbackValidateOptions{AllowWrapper: true})
	if !val.OK {
		return nil, invalidVulnhubTicketCallbackBody(val)
	}
	detailProject := strings.TrimSpace(detail.ProjectID)
	if val.ProjectID != "" && val.ProjectID != detailProject {
		return nil, &vulnhubRetestError{
			Status: http.StatusBadRequest, Code: "TICKET_PROJECT_MISMATCH",
			Message: fmt.Sprintf("projectId 与工单所属项目不一致：工单 %s", detailProject),
		}
	}
	if forceAuto {
		val.Auto = true
	}
	autoRequested := val.Auto || val.FromFinding
	if autoRequested && targetType != "vuln" {
		return nil, &vulnhubRetestError{
			Status: http.StatusBadRequest, Code: "TICKET_AUTO_UNSUPPORTED",
			Message: "仅漏洞目标工单支持从本地 finding 自动构建补料；chain 工单请在 body 中显式提供 fields/testCases/evidenceIds",
		}
	}
	if herr := ts.checkWritable(ctx); herr != nil {
		return nil, herr
	}

	// Resolve the local submission mapped to the ticket's target vuln (same
	// project). It is required for auto-build and gives callback events their
	// submission/finding attribution when present.
	var sub *db.VulnhubSubmission
	var subErr error
	if targetType == "vuln" {
		if targetID := strings.TrimSpace(detail.TargetID); targetID != "" {
			sub, subErr = ts.findSubmission(ctx, detailProject, targetID)
		}
	}
	storeFailed := func() error {
		return &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取本地 VulnHub 映射失败", Err: subErr}
	}

	isRetest := detail.IsRetest()
	cb := val.Value
	autoBuilt := false
	explicitContent := len(val.Value.Fields) > 0 || len(val.Value.TestCases) > 0 || len(val.Value.EvidenceIDs) > 0

	if isRetest {
		// Retest ticket: send only caller-supplied members + the raw retest
		// object. Never inject finding-derived initial fields/testCases.
		if len(cb.Retest) == 0 && (autoRequested || !explicitContent) {
			if subErr != nil {
				return nil, storeFailed()
			}
			if sub == nil {
				if autoRequested {
					return nil, &vulnhubRetestError{
						Status: http.StatusConflict, Code: "TICKET_FINDING_NOT_MAPPED",
						Message: "未找到该工单目标漏洞对应的本地提交记录（vulnhub_submissions.platform_vuln_id=targetId），无法自动构建复测回调；请显式提供 body.retest",
					}
				}
			} else {
				rawRetest, ok, rerr := ts.buildLocalRetest(sub)
				if rerr != nil {
					return nil, rerr
				}
				if ok {
					cb.Retest = rawRetest
					autoBuilt = true
				} else if autoRequested {
					return nil, &vulnhubRetestError{
						Status: http.StatusConflict, Code: "TICKET_RETEST_NOT_AVAILABLE",
						Message: "本地 finding 暂无已完成的复测结论，无法自动构建复测回调；请显式提供 body.retest",
					}
				}
			}
		}
	} else if autoRequested || !explicitContent {
		// Initial ticket: auto-build from the mapped local finding when
		// available; explicit body values override/append.
		if subErr != nil {
			return nil, storeFailed()
		}
		if sub == nil {
			if autoRequested {
				return nil, &vulnhubRetestError{
					Status: http.StatusConflict, Code: "TICKET_FINDING_NOT_MAPPED",
					Message: "未找到该工单目标漏洞对应的本地提交记录（vulnhub_submissions.platform_vuln_id=targetId），无法自动补料；请显式提供 fields/testCases/evidenceIds",
				}
			}
		} else {
			built, berr := ts.buildInitialCallback(ctx, sub, &val)
			if berr != nil {
				return nil, berr
			}
			cb = built
			autoBuilt = true
		}
	}

	var subID, findingID int64
	if sub != nil {
		subID, findingID = sub.ID, sub.FindingID
	}

	// Local callback coverage gate: runs on the effective body (including any
	// auto-built fields) against the snapshot missing[] items. A failure is a
	// local 400 TICKET_CALLBACK_MISSING with zero platform writes.
	missing, hasMissing := detail.ExtractMissing()
	var coverage *vulnhub.TicketCallbackCoverage
	if hasMissing {
		cov := vulnhub.EvaluateCallbackCoverage(missing, cb, targetType)
		coverage = &cov
		if !cov.OK {
			ts.appendEvent(ctx, subID, findingID, "ticket_callback_rejected", map[string]any{
				"ticket_id": id, "project_id": detailProject, "target_type": targetType,
				"target_id": strings.TrimSpace(detail.TargetID),
				"code":      "TICKET_CALLBACK_MISSING", "message": "本地回调覆盖门未通过：必补项未覆盖，尚未调用平台",
				"local_gate": true, "missing": cov.Missing, "required_count": cov.RequiredCount,
				"covered_count": len(cov.Covered), "skipped_count": len(cov.Skipped),
				"coverage": cov,
			})
			details, _ := json.Marshal(map[string]any{
				"missing": cov.Missing, "coverage": cov, "requiredCount": cov.RequiredCount,
				"ticketId": id, "ticketNo": detail.No,
				"hint": "请对照 contentSnapshot.auditItem.missing[] 的 required 项逐项补齐（fields / testCases / evidenceIds / retest / verificationSummary）后重新回调",
			})
			return nil, &vulnhubRetestError{
				Status: http.StatusBadRequest, Code: "TICKET_CALLBACK_MISSING",
				Message: fmt.Sprintf("补料回调未覆盖工单缺项（缺 %d 项），尚未写入；请按 missing 逐项补齐", len(cov.Missing)),
				Missing: cov.Missing, Details: string(details), Coverage: &cov,
			}
		}
	}

	cb.TicketID = id
	ts.appendEvent(ctx, subID, findingID, "ticket_callback_submitting", map[string]any{
		"ticket_id": id, "project_id": detailProject, "finding_id": findingID,
		"target_type": targetType, "target_id": strings.TrimSpace(detail.TargetID),
		"field_count": len(cb.Fields), "test_case_count": len(cb.TestCases), "evidence_count": len(cb.EvidenceIDs),
		"has_retest": len(cb.Retest) > 0, "has_verification_summary": strings.TrimSpace(cb.VerificationSummary) != "",
		"auto_built": autoBuilt, "local_gate_checked": coverage != nil,
	})
	raw, cerr := ts.api.CallbackTicket(ctx, id, cb)
	if cerr != nil {
		re := ts.remoteError(ctx, cerr, "callback_ticket")
		ts.recordTicketCallbackFailure(ctx, subID, findingID, id, re)
		return nil, re
	}
	res := &vulnhubTicketCallbackResult{
		TicketID: id, ProjectID: detailProject, TargetType: targetType,
		TargetID: strings.TrimSpace(detail.TargetID), FindingID: findingID, SubmissionID: subID,
		AutoBuilt: autoBuilt, Coverage: coverage, Receipt: raw, Input: cb,
	}
	evDetail := map[string]any{
		"ticket_id": id, "project_id": detailProject, "finding_id": findingID,
		"field_count": len(cb.Fields), "test_case_count": len(cb.TestCases), "evidence_count": len(cb.EvidenceIDs),
		"has_retest": len(cb.Retest) > 0, "auto_built": autoBuilt, "local_gate_checked": coverage != nil,
	}
	if coverage != nil {
		evDetail["required_count"] = coverage.RequiredCount
		evDetail["covered_count"] = len(coverage.Covered)
	}
	for k, v := range summarizeTicketCallbackResponse(raw) {
		evDetail[k] = v
	}
	ts.appendEvent(ctx, subID, findingID, "ticket_callback_submitted", evDetail)
	return res, nil
}

// findSubmission locates the local mapping for the ticket's platform vuln id
// inside the same project (vulnhub_submissions.platform_vuln_id=targetId).
// ListVulnhubSubmissions is newest-first and capped at 500 rows.
func (ts *vulnhubTicketService) findSubmission(ctx context.Context, projectID, platformVulnID string) (*db.VulnhubSubmission, error) {
	if ts.ticketStore == nil || projectID == "" || platformVulnID == "" {
		return nil, nil
	}
	list, err := ts.ticketStore.ListVulnhubSubmissions(ctx, projectID, 500)
	if err != nil {
		return nil, err
	}
	for _, sub := range list {
		if sub == nil {
			continue
		}
		if strings.TrimSpace(sub.ProjectID) == projectID && strings.TrimSpace(sub.PlatformVulnID) == platformVulnID {
			return sub, nil
		}
	}
	return nil, nil
}

// vulnhubSubmissionEvidenceIDs reads the evidenceIds saved in the submission
// payload at submit time so an auto-built initial callback can re-attach the
// finding's already-uploaded evidence.
func vulnhubSubmissionEvidenceIDs(sub *db.VulnhubSubmission) []string {
	if sub == nil || len(sub.Payload) == 0 {
		return nil
	}
	var payload struct {
		EvidenceIDs []string `json:"evidenceIds"`
	}
	if json.Unmarshal(sub.Payload, &payload) != nil {
		return nil
	}
	return payload.EvidenceIDs
}

// appendUniqueVulnhubStrings appends extra after base, dropping blanks and
// exact duplicates while preserving order.
func appendUniqueVulnhubStrings(base, extra []string) []string {
	out := make([]string, 0, len(base)+len(extra))
	seen := make(map[string]bool, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, id := range list {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// buildInitialCallback builds the finding-derived initial-ticket callback:
// BuildVulnSubmission fields/testCases + saved evidenceIds, with caller
// overrides/appends applied on top.
func (ts *vulnhubTicketService) buildInitialCallback(ctx context.Context, sub *db.VulnhubSubmission, val *vulnhub.CallbackBodyValidation) (vulnhub.TicketCallbackInput, error) {
	empty := vulnhub.TicketCallbackInput{}
	if ts.build == nil {
		return empty, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "缺少 finding 视图构建器"}
	}
	view, err := ts.build(ctx, sub.FindingID)
	if err != nil {
		if errors.Is(err, errVulnhubFindingNotFound) {
			return empty, &vulnhubRetestError{
				Status: http.StatusConflict, Code: "TICKET_FINDING_UNAVAILABLE",
				Message: "工单映射的本地 finding 已不存在，无法自动补料；请显式提供 fields/testCases/evidenceIds", Err: err,
			}
		}
		return empty, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "构建 finding 视图失败: " + err.Error(), Err: err}
	}
	if view == nil {
		return empty, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "构建 finding 视图失败: 空视图"}
	}
	build := vulnhub.BuildVulnSubmission(*view, vulnhub.SubmissionOptions{InstanceID: ts.cfg.InstanceID})
	cb := vulnhub.BuildTicketCallback(build.Payload, vulnhubSubmissionEvidenceIDs(sub), val.Value.VerificationSummary)
	for k, v := range val.Value.Fields {
		if cb.Fields == nil {
			cb.Fields = map[string]any{}
		}
		cb.Fields[k] = v
	}
	if len(val.Value.TestCases) > 0 {
		cb.TestCases = appendUniqueVulnTestCases(cb.TestCases, val.Value.TestCases)
	}
	if len(val.Value.EvidenceIDs) > 0 {
		cb.EvidenceIDs = appendUniqueVulnhubStrings(cb.EvidenceIDs, val.Value.EvidenceIDs)
	}
	if len(val.Value.Retest) > 0 {
		cb.Retest = val.Value.Retest
	}
	return cb, nil
}

// buildLocalRetest turns the latest completed local finding_retests verdict
// into a raw callback retest object (BuildRetestPayload; D100 defaults). It is
// used only for retest tickets when body.retest is absent.
func (ts *vulnhubTicketService) buildLocalRetest(sub *db.VulnhubSubmission) (json.RawMessage, bool, error) {
	if sub == nil || ts.retestStore == nil {
		return nil, false, nil
	}
	list, err := ts.retestStore.ListFindingRetests(sub.FindingID)
	if err != nil {
		return nil, false, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取本地复测记录失败", Err: err}
	}
	for _, r := range list {
		if r == nil || strings.TrimSpace(r.Verdict) == "" {
			continue
		}
		p := vulnhub.BuildRetestPayload(vulnhub.RetestBuildInput{
			LocalVerdict: r.Verdict, Summary: r.Summary, Evidence: r.Evidence,
		})
		raw, merr := json.Marshal(p)
		if merr != nil {
			return nil, false, &vulnhubRetestError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "构建复测回调失败: " + merr.Error(), Err: merr}
		}
		return json.RawMessage(raw), true, nil
	}
	return nil, false, nil
}
