package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// vulnhubBulkMaxBodyBytes mirrors VulnHub's INGEST_BODY_LIMIT ("20mb") for the
// bulk-async route. Evidence base64 does not travel in this body; evidence IDs
// are referenced instead.
const vulnhubBulkMaxBodyBytes = 20 << 20

// Read-side filter enums mirrored from the TSF workbench (workbench.constants:
// SEVERITIES / VULN_STATUSES / VULN_FLOW_STATES). Comma-separated lists are
// accepted for each filter and passed through to ListVulns unchanged.
var (
	vulnhubBulkSeverities = []string{"critical", "high", "medium", "low", "info"}
	vulnhubBulkStatuses   = []string{"open", "confirmed", "rejected", "fixed"}
	vulnhubBulkFlowStates = []string{
		"discovered", "auditing", "sent_back", "retest_pending",
		"passed", "delivered", "false_positive",
	}
)

// registerVulnhubBulk wires the TSF-parity bulk/job/pull routes. All routes sit
// under /api/* and therefore inherit the existing JWT admin session middleware
// (same as registerVulnhub).
//
// Wiring: server/vulnhub_api.go's registerVulnhub calls this hook alongside the
// peer parity-cluster hooks. It is kept as its own function so it can also be
// installed on a bare mux in tests.
func (s *Server) registerVulnhubBulk(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vulnhub/vulns", s.vulnhubBulkList)
	mux.HandleFunc("GET /api/vulnhub/vulns/{vulnId}", s.vulnhubBulkGetVuln)
	mux.HandleFunc("POST /api/vulnhub/vulns/bulk-async", s.vulnhubBulkSubmit)
	mux.HandleFunc("GET /api/vulnhub/jobs/{jobId}", s.vulnhubBulkGetJob)
	mux.HandleFunc("POST /api/vulnhub/jobs/{jobId}/retry", s.vulnhubBulkRetryJob)
}

// --- route handlers (thin: production factory is s.newVulnhubBulkService) ---

func (s *Server) vulnhubBulkList(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubBulkList(w, r, s.newVulnhubBulkService)
}

func (s *Server) vulnhubBulkGetVuln(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubBulkGetVuln(w, r, s.newVulnhubBulkService)
}

func (s *Server) vulnhubBulkSubmit(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubBulkSubmit(w, r, s.newVulnhubBulkService)
}

func (s *Server) vulnhubBulkGetJob(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubBulkGetJob(w, r, s.newVulnhubBulkService)
}

func (s *Server) vulnhubBulkRetryJob(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubBulkRetryJob(w, r, s.newVulnhubBulkService)
}

// --- handler cores (take an injected factory so tests need no PostgreSQL/config) ---

func (s *Server) handleVulnhubBulkList(w http.ResponseWriter, r *http.Request, newSvc vulnhubBulkFactory) {
	svc, ok := vulnhubBulkServiceOrUnavailable(w, newSvc)
	if !ok {
		return
	}
	q, perr := parseVulnhubBulkListQuery(r.URL.Query())
	if perr != nil {
		writeVulnhubBulkError(w, perr)
		return
	}
	list, projectID, err := svc.List(r.Context(), q)
	if err != nil {
		writeVulnhubBulkError(w, err)
		return
	}
	// Echo the validated/effective request paging (TSF parity): pageSize is the
	// clamped value the caller actually asked for, not whatever the platform
	// happens to echo back.
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"project_id": projectID,
		"projectId":  projectID,
		"items":      list.Items,
		"total":      list.Total,
		"page":       q.Page,
		"pageSize":   q.PageSize,
		"page_size":  q.PageSize,
	})
}

func (s *Server) handleVulnhubBulkGetVuln(w http.ResponseWriter, r *http.Request, newSvc vulnhubBulkFactory) {
	svc, ok := vulnhubBulkServiceOrUnavailable(w, newSvc)
	if !ok {
		return
	}
	vulnID := strings.TrimSpace(r.PathValue("vulnId"))
	if vulnID == "" {
		writeVulnhubBulkError(w, vulnhubBulkBadRequest("VULN_ID_REQUIRED", "vulnId is required"))
		return
	}
	detail, projectID, verified, err := svc.Get(r.Context(), vulnID, r.URL.Query().Get("projectId"))
	if err != nil {
		writeVulnhubBulkError(w, err)
		return
	}
	id := strings.TrimSpace(detail.ID)
	if id == "" {
		id = vulnID
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"vuln":             detail,
		"vuln_id":          id,
		"vulnId":           id,
		"project_id":       projectID,
		"project_verified": verified,
	})
}

func (s *Server) handleVulnhubBulkSubmit(w http.ResponseWriter, r *http.Request, newSvc vulnhubBulkFactory) {
	var req vulnhubBulkSubmitRequest
	if derr := decodeVulnhubBulkBody(w, r, &req); derr != nil {
		writeVulnhubBulkError(w, derr)
		return
	}
	// Task ↔ project binding is authoritative on a real server: every selected
	// finding must belong to a task with a bound project, and all selected
	// findings in one bulk request must share that project. Mixed/unbound
	// selections are rejected so the caller can split them per project.
	if s.m != nil && s.m.pg != nil {
		if len(req.FindingIDs) > 0 {
			projectID, code, message := s.vulnhubTaskProjectResolutionForFindings(r.Context(), req.FindingIDs)
			if code != "" {
				writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": message, "code": code})
				return
			}
			req.ProjectID = projectID
		} else if strings.TrimSpace(req.ProjectID) == "" {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "projectId is required for explicit vulnerability submissions without findings", "code": "TASK_PROJECT_NOT_SET"})
			return
		}
	} else if strings.TrimSpace(req.ProjectID) == "" {
		// Handler-core tests (no Manager) keep the previous shared-mapping hint.
		if taskProject := s.vulnhubSharedTaskProjectForFindings(r.Context(), req.FindingIDs); taskProject != "" {
			req.ProjectID = taskProject
		}
	}
	if s.m != nil && s.m.pg != nil && strings.TrimSpace(req.ProjectID) != "" {
		allowed, authErr := s.vulnhubProjectPushAuthorization(r.Context(), req.ProjectID)
		if authErr != nil || !allowed {
			status, body := vulnhubProjectAuthFailureBody(req.ProjectID, authErr)
			writeJSON(w, status, body)
			return
		}
	}
	svc, ok := vulnhubBulkServiceOrUnavailable(w, newSvc)
	if !ok {
		return
	}
	out, err := svc.BulkSubmit(r.Context(), &req)
	if err != nil {
		writeVulnhubBulkError(w, err)
		return
	}
	job := out.Job
	body := map[string]any{
		"ok":             true,
		"project_id":     out.ProjectID,
		"projectId":      out.ProjectID,
		"mode":           out.Mode,
		"batch_key":      out.BatchKey,
		"batchKey":       out.BatchKey,
		"batch_key_auto": out.BatchKeyAuto,
		"job":            job,
		"job_id":         job.JobID,
		"jobId":          job.JobID,
		"status":         job.Status,
		"dedup_hit":      job.DedupHit,
		"total":          out.Total,
		"sent":           out.Sent,
		"skipped":        out.Skipped,
		"items":          out.Items,
	}
	if len(out.Warnings) > 0 {
		body["warnings"] = out.Warnings
	}
	writeJSON(w, http.StatusAccepted, body)
}

func (s *Server) handleVulnhubBulkGetJob(w http.ResponseWriter, r *http.Request, newSvc vulnhubBulkFactory) {
	svc, ok := vulnhubBulkServiceOrUnavailable(w, newSvc)
	if !ok {
		return
	}
	job, projectID, err := svc.GetJob(r.Context(), r.URL.Query().Get("projectId"), r.PathValue("jobId"))
	if err != nil {
		writeVulnhubBulkError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"job":        job,
		"job_id":     job.JobID,
		"jobId":      job.JobID,
		"project_id": projectID,
		"projectId":  projectID,
		"status":     job.Status,
	})
}

func (s *Server) handleVulnhubBulkRetryJob(w http.ResponseWriter, r *http.Request, newSvc vulnhubBulkFactory) {
	svc, ok := vulnhubBulkServiceOrUnavailable(w, newSvc)
	if !ok {
		return
	}
	job, projectID, err := svc.RetryJob(r.Context(), r.URL.Query().Get("projectId"), r.PathValue("jobId"))
	if err != nil {
		writeVulnhubBulkError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"retried":    true,
		"job":        job,
		"job_id":     job.JobID,
		"jobId":      job.JobID,
		"project_id": projectID,
		"projectId":  projectID,
		"status":     job.Status,
	})
}

// --- shared helpers ---

func vulnhubBulkServiceOrUnavailable(w http.ResponseWriter, newSvc vulnhubBulkFactory) (*vulnhubBulkService, bool) {
	if newSvc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "VulnHub 未配置", "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	svc, err := newSvc()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	if svc == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "VulnHub 未配置", "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	return svc, true
}

// decodeVulnhubBulkBody decodes exactly one JSON object with a hard byte cap.
func decodeVulnhubBulkBody(w http.ResponseWriter, r *http.Request, dst any) *vulnhubBulkError {
	if r.Body == nil {
		return vulnhubBulkBadRequest("BAD_JSON", "request body is required")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, vulnhubBulkMaxBodyBytes))
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &vulnhubBulkError{
				Status: http.StatusRequestEntityTooLarge, Code: "BODY_TOO_LARGE",
				Message: fmt.Sprintf("request body exceeds %d bytes", vulnhubBulkMaxBodyBytes),
			}
		}
		if errors.Is(err, io.EOF) {
			return vulnhubBulkBadRequest("BAD_JSON", "request body is required")
		}
		return vulnhubBulkBadRequest("BAD_JSON", "bad json: "+err.Error())
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return vulnhubBulkBadRequest("BAD_JSON", "bad json: unexpected trailing data")
	}
	return nil
}

// parseVulnhubBulkListQuery validates the TSF workbench list semantics:
// page defaults to 1, pageSize defaults to 20 and is clamped to 50, filters are
// comma-separated enums, and q is capped at 500 characters.
func parseVulnhubBulkListQuery(raw url.Values) (vulnhubBulkListQuery, *vulnhubBulkError) {
	out := vulnhubBulkListQuery{
		ProjectID: strings.TrimSpace(raw.Get("projectId")),
		Page:      vulnhubBulkDefaultPage,
		PageSize:  vulnhubBulkDefaultPageSize,
	}
	if s := strings.TrimSpace(raw.Get("page")); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			return out, vulnhubBulkBadRequest("BAD_QUERY", "page 必须是正整数")
		}
		out.Page = n
	}
	pageSizeRaw := strings.TrimSpace(raw.Get("pageSize"))
	if pageSizeRaw == "" {
		pageSizeRaw = strings.TrimSpace(raw.Get("page_size"))
	}
	if pageSizeRaw != "" {
		n, err := strconv.Atoi(pageSizeRaw)
		if err != nil || n < 1 {
			return out, vulnhubBulkBadRequest("BAD_QUERY", "pageSize 必须是正整数")
		}
		if n > vulnhubBulkMaxPageSize {
			n = vulnhubBulkMaxPageSize
		}
		out.PageSize = n
	}
	var perr *vulnhubBulkError
	if out.FlowState, perr = parseVulnhubBulkEnumList("flowState", raw.Get("flowState"), vulnhubBulkFlowStates); perr != nil {
		return out, perr
	}
	if out.Severity, perr = parseVulnhubBulkEnumList("severity", raw.Get("severity"), vulnhubBulkSeverities); perr != nil {
		return out, perr
	}
	if out.Status, perr = parseVulnhubBulkEnumList("status", raw.Get("status"), vulnhubBulkStatuses); perr != nil {
		return out, perr
	}
	q := strings.TrimSpace(raw.Get("q"))
	if utf8.RuneCountInString(q) > vulnhubBulkMaxQLen {
		return out, vulnhubBulkBadRequest("BAD_QUERY", fmt.Sprintf("q 过长（≤%d 字符）", vulnhubBulkMaxQLen))
	}
	out.Q = q
	return out, nil
}

func parseVulnhubBulkEnumList(field, raw string, allowed []string) (string, *vulnhubBulkError) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	set := make(map[string]bool, len(allowed))
	for _, a := range allowed {
		set[a] = true
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		v := strings.ToLower(strings.TrimSpace(part))
		if v == "" {
			continue
		}
		if !set[v] {
			return "", vulnhubBulkBadRequest("BAD_QUERY", fmt.Sprintf("%s 非法（允许：%s）", field, strings.Join(allowed, " / ")))
		}
		out = append(out, v)
	}
	return strings.Join(out, ","), nil
}

// writeVulnhubBulkError serializes a bulk/pull error. 401s carry halted=true;
// rate limits carry Retry-After; all-local-gate-failed (422) responses carry
// the per-item breakdown (items/total/sent/skipped).
func writeVulnhubBulkError(w http.ResponseWriter, err error) {
	var be *vulnhubBulkError
	if errors.As(err, &be) {
		status := be.Status
		if status == 0 {
			status = http.StatusBadGateway
		}
		msg := nonEmpty(be.Message, nonEmpty(be.Code, "vulnhub bulk request failed"))
		body := map[string]any{
			"error": msg,
			"code":  nonEmpty(be.Code, "VULNHUB_UPSTREAM_ERROR"),
		}
		if len(be.Missing) > 0 {
			body["missing"] = be.Missing
		}
		if len(be.Warnings) > 0 {
			body["warnings"] = be.Warnings
		}
		if be.TicketID != "" {
			body["ticket_id"] = be.TicketID
		}
		if be.CallbackURL != "" {
			body["callback_url"] = be.CallbackURL
		}
		if be.UpstreamStatus > 0 {
			body["upstream_status"] = be.UpstreamStatus
		}
		if be.Details != "" {
			if json.Valid([]byte(be.Details)) {
				body["details"] = json.RawMessage(be.Details)
			} else {
				body["details"] = be.Details
			}
		}
		if be.Halted {
			body["halted"] = true
		}
		if be.ProjectID != "" {
			body["project_id"] = be.ProjectID
			body["projectId"] = be.ProjectID
		}
		if be.BatchKey != "" {
			body["batch_key"] = be.BatchKey
			body["batchKey"] = be.BatchKey
		}
		if be.Mode != "" {
			body["mode"] = be.Mode
		}
		if len(be.Items) > 0 {
			body["ok"] = false
			body["items"] = be.Items
			body["total"] = be.Total
			body["sent"] = be.Sent
			body["skipped"] = be.Skipped
		}
		if be.RetryAfter > 0 {
			secs := int((be.RetryAfter + time.Second - 1) / time.Second)
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		writeJSON(w, status, body)
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "code": "VULNHUB_UPSTREAM_ERROR"})
}
