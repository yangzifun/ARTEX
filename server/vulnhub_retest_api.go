package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// maxVulnhubRetestBody caps one retest/ticket-callback request body. These
// bodies can carry this-round testCases (paired HTTP packets) and pocCode, so
// the cap is larger than the tiny submit body while still bounding a request.
const maxVulnhubRetestBody = 8 << 20

// vulnhubRetesterFactory builds the retester for one request. It is the seam
// handler tests use to inject a fake-backed retester; production always passes
// s.newVulnhubRetester.
type vulnhubRetesterFactory func() (*vulnhubRetester, error)

// --- route handlers (registered in registerVulnhub) ---

func (s *Server) vulnhubRetestPending(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubRetestPending(w, r, s.newVulnhubRetester)
}

func (s *Server) vulnhubRetestSnapshot(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubRetestSnapshot(w, r, s.newVulnhubRetester)
}

func (s *Server) vulnhubRetestHistory(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubRetestHistory(w, r, s.newVulnhubRetester)
}

func (s *Server) vulnhubRetestFinding(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubRetestFinding(w, r, s.newVulnhubRetester)
}

func (s *Server) vulnhubTicketCallback(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubTicketCallback(w, r, s.newVulnhubRetester)
}

// --- handler cores (take an injected retester so they are testable without PostgreSQL/config) ---

func (s *Server) handleVulnhubRetestPending(w http.ResponseWriter, r *http.Request, newRT vulnhubRetesterFactory) {
	rt, ok := vulnhubRetesterOrUnavailable(w, newRT)
	if !ok {
		return
	}
	list, projectID, err := rt.Pending(r.Context(), r.URL.Query().Get("projectId"))
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "project_id": projectID,
		"items": list.Items, "total": list.Total, "page": list.Page, "page_size": list.PageSize,
	})
}

func (s *Server) handleVulnhubRetestSnapshot(w http.ResponseWriter, r *http.Request, newRT vulnhubRetesterFactory) {
	vulnID := strings.TrimSpace(r.PathValue("vulnId"))
	if vulnID == "" {
		writeVulnhubRetestError(w, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "VULN_ID_REQUIRED", Message: "vulnId is required"})
		return
	}
	rt, ok := vulnhubRetesterOrUnavailable(w, newRT)
	if !ok {
		return
	}
	raw, err := rt.Snapshot(r.Context(), vulnID)
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "vuln_id": vulnID, "snapshot": raw})
}

func (s *Server) handleVulnhubRetestHistory(w http.ResponseWriter, r *http.Request, newRT vulnhubRetesterFactory) {
	vulnID := strings.TrimSpace(r.PathValue("vulnId"))
	if vulnID == "" {
		writeVulnhubRetestError(w, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "VULN_ID_REQUIRED", Message: "vulnId is required"})
		return
	}
	rt, ok := vulnhubRetesterOrUnavailable(w, newRT)
	if !ok {
		return
	}
	items, err := rt.History(r.Context(), vulnID)
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "vuln_id": vulnID, "items": items, "total": len(items)})
}

func (s *Server) handleVulnhubRetestFinding(w http.ResponseWriter, r *http.Request, newRT vulnhubRetesterFactory) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	var req vulnhubRetestRequest
	if err := decodeVulnhubRetestBody(w, r, &req, maxVulnhubRetestBody); err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	rt, ok := vulnhubRetesterOrUnavailable(w, newRT)
	if !ok {
		return
	}
	out, err := rt.Retest(r.Context(), id, &req)
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	body := map[string]any{
		"ok": true, "finding_id": out.FindingID, "project_id": out.ProjectID,
		"vuln_id": out.VulnID, "result": out.Result, "retest": out.Retest,
		"vuln_status": out.VulnStatus, "is_fixed": out.IsFixed, "gate": out.Gate,
		"ticket_id": out.TicketID, "via": "ticket_callback",
	}
	if out.Retest != nil {
		body["retest_id"] = out.Retest.RetestID
		body["round"] = out.Retest.Round
	}
	if len(out.Warnings) > 0 {
		body["warnings"] = out.Warnings
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleVulnhubTicketCallback(w http.ResponseWriter, r *http.Request, newRT vulnhubRetesterFactory) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	var req vulnhubTicketCallbackRequest
	if err := decodeVulnhubRetestBody(w, r, &req, maxVulnhubRetestBody); err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	rt, ok := vulnhubRetesterOrUnavailable(w, newRT)
	if !ok {
		return
	}
	out, err := rt.TicketCallback(r.Context(), id, &req)
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	var callback any = map[string]any{}
	if len(out.Callback) > 0 {
		if json.Valid(out.Callback) {
			callback = json.RawMessage(out.Callback)
		} else {
			callback = string(out.Callback)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "finding_id": out.FindingID, "project_id": out.ProjectID,
		"ticket_id": out.TicketID, "callback": callback,
	})
}

// --- shared helpers ---

func vulnhubRetesterOrUnavailable(w http.ResponseWriter, newRT vulnhubRetesterFactory) (*vulnhubRetester, bool) {
	rt, err := newRT()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	if rt == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "VulnHub 未配置", "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	return rt, true
}

// decodeVulnhubRetestBody decodes exactly one JSON object with a hard byte cap.
func decodeVulnhubRetestBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	if r.Body == nil {
		return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "request body is required"}
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	if err := dec.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return &vulnhubRetestError{
				Status: http.StatusRequestEntityTooLarge, Code: "BODY_TOO_LARGE",
				Message: fmt.Sprintf("request body exceeds %d bytes", maxBytes),
			}
		}
		if errors.Is(err, io.EOF) {
			return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "request body is required"}
		}
		return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "bad json: " + err.Error()}
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "bad json: unexpected trailing data"}
	}
	return nil
}

// writeVulnhubRetestError serializes a retest/ticket-orchestration error. The
// body mirrors the submission handler (error/code/missing/warnings + platform
// ticket hints) and additionally keeps upstream_status/details so callers can
// act on platform codes such as RETEST_STATUS_MISMATCH or
// TICKET_CALLBACK_MISSING.
func writeVulnhubRetestError(w http.ResponseWriter, err error) {
	var re *vulnhubRetestError
	if errors.As(err, &re) {
		status := re.Status
		if status == 0 {
			status = http.StatusBadGateway
		}
		msg := nonEmpty(re.Message, nonEmpty(re.Code, "vulnhub request failed"))
		body := map[string]any{"error": msg, "code": nonEmpty(re.Code, "VULNHUB_UPSTREAM_ERROR")}
		if len(re.Missing) > 0 {
			body["missing"] = re.Missing
		}
		if len(re.Warnings) > 0 {
			body["warnings"] = re.Warnings
		}
		if re.TicketID != "" {
			body["ticket_id"] = re.TicketID
		}
		if re.CallbackURL != "" {
			body["callback_url"] = re.CallbackURL
		}
		if re.UpstreamStatus > 0 {
			body["upstream_status"] = re.UpstreamStatus
		}
		if re.Details != "" {
			if json.Valid([]byte(re.Details)) {
				body["details"] = json.RawMessage(re.Details)
			} else {
				body["details"] = re.Details
			}
		}
		if re.Coverage != nil {
			body["coverage"] = re.Coverage
		}
		if re.Halted {
			body["halted"] = true
		}
		writeJSON(w, status, body)
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "code": "VULNHUB_UPSTREAM_ERROR"})
}
