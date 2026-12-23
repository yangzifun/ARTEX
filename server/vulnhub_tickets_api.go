package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/client/vulnhub"
)

// registerVulnhubTickets wires the authenticated report-ticket parity routes
// under /api/* (they inherit the same JWT admin middleware as every other
// /api route). Wire it from registerVulnhub:
//
//	func (s *Server) registerVulnhub(mux *http.ServeMux) { ...; s.registerVulnhubTickets(mux) }
func (s *Server) registerVulnhubTickets(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vulnhub/tickets", s.vulnhubTicketsList)
	mux.HandleFunc("GET /api/vulnhub/tickets/{ticketId}", s.vulnhubTicketDetail)
	mux.HandleFunc("POST /api/vulnhub/tickets/{ticketId}/reply", s.vulnhubTicketReply)
	mux.HandleFunc("POST /api/vulnhub/tickets/{ticketId}/callback", s.vulnhubTicketCallbackPost)
	mux.HandleFunc("POST /api/vulnhub/tickets/{ticketId}/handle", s.vulnhubTicketHandlePost)
}

// --- route handlers (production factory; testable cores take a factory) ---

func (s *Server) vulnhubTicketsList(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubTicketsList(w, r, s.newVulnhubTickets)
}

func (s *Server) vulnhubTicketDetail(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubTicketDetail(w, r, s.newVulnhubTickets)
}

func (s *Server) vulnhubTicketReply(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubTicketReply(w, r, s.newVulnhubTickets)
}

func (s *Server) vulnhubTicketCallbackPost(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubTicketCallbackPost(w, r, s.newVulnhubTickets, false)
}

// vulnhubTicketHandlePost is the alias for "callback in auto mode": the same
// handler with auto=true forced, so a bare POST /handle builds the callback
// from the mapped local finding (or local retest) without extra body fields.
func (s *Server) vulnhubTicketHandlePost(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubTicketCallbackPost(w, r, s.newVulnhubTickets, true)
}

// --- handler cores ---

func vulnhubTicketsOrUnavailable(w http.ResponseWriter, newTS vulnhubTicketsFactory) (*vulnhubTicketService, bool) {
	ts, err := newTS()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	if ts == nil || ts.vulnhubRetester == nil || ts.ticketAPI == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "VulnHub 未配置", "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	return ts, true
}

func vulnhubTicketIDRequired() *vulnhubRetestError {
	return &vulnhubRetestError{Status: http.StatusBadRequest, Code: "TICKET_ID_REQUIRED", Message: "ticketId is required"}
}

func (s *Server) handleVulnhubTicketsList(w http.ResponseWriter, r *http.Request, newTS vulnhubTicketsFactory) {
	q, qerr := parseVulnhubTicketListQuery(r)
	if qerr != nil {
		writeVulnhubRetestError(w, qerr)
		return
	}
	ts, ok := vulnhubTicketsOrUnavailable(w, newTS)
	if !ok {
		return
	}
	list, projects, err := ts.List(r.Context(), q)
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	body := map[string]any{
		"ok": true, "items": list.Items, "total": list.Total,
		"page": list.Page, "pageSize": list.PageSize, "page_size": list.PageSize,
		"stats": list.Stats, "project_ids": projects,
	}
	if len(projects) == 1 && projects[0] != "" {
		body["project_id"] = projects[0]
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleVulnhubTicketDetail(w http.ResponseWriter, r *http.Request, newTS vulnhubTicketsFactory) {
	id := strings.TrimSpace(r.PathValue("ticketId"))
	if id == "" {
		writeVulnhubRetestError(w, vulnhubTicketIDRequired())
		return
	}
	ts, ok := vulnhubTicketsOrUnavailable(w, newTS)
	if !ok {
		return
	}
	detail, err := ts.Detail(r.Context(), id)
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	missing, hasMissing := detail.ExtractMissing()
	body := map[string]any{
		"ok": true, "ticket": detail, "ticket_id": detail.ID,
		"project_id": detail.ProjectID, "is_retest_ticket": detail.IsRetest(),
		"local_gate": hasMissing,
	}
	if hasMissing {
		body["missing"] = missing
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleVulnhubTicketReply(w http.ResponseWriter, r *http.Request, newTS vulnhubTicketsFactory) {
	id := strings.TrimSpace(r.PathValue("ticketId"))
	if id == "" {
		writeVulnhubRetestError(w, vulnhubTicketIDRequired())
		return
	}
	raw, rerr := readVulnhubTicketBody(w, r, maxVulnhubRetestBody)
	if rerr != nil {
		writeVulnhubRetestError(w, rerr)
		return
	}
	body, visibility, verr := parseVulnhubTicketReply(raw)
	if verr != nil {
		writeVulnhubRetestError(w, verr)
		return
	}
	ts, ok := vulnhubTicketsOrUnavailable(w, newTS)
	if !ok {
		return
	}
	out, detail, err := ts.Reply(r.Context(), id, body, visibility)
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "ticket_id": id, "project_id": detail.ProjectID, "reply": out,
	})
}

func (s *Server) handleVulnhubTicketCallbackPost(w http.ResponseWriter, r *http.Request, newTS vulnhubTicketsFactory, forceAuto bool) {
	id := strings.TrimSpace(r.PathValue("ticketId"))
	if id == "" {
		writeVulnhubRetestError(w, vulnhubTicketIDRequired())
		return
	}
	raw, rerr := readVulnhubTicketBody(w, r, maxVulnhubRetestBody)
	if rerr != nil {
		writeVulnhubRetestError(w, rerr)
		return
	}
	ts, ok := vulnhubTicketsOrUnavailable(w, newTS)
	if !ok {
		return
	}
	out, err := ts.Callback(r.Context(), id, raw, forceAuto)
	if err != nil {
		writeVulnhubRetestError(w, err)
		return
	}
	body := map[string]any{
		"ok": true, "ticket_id": out.TicketID, "project_id": out.ProjectID,
		"target_type": out.TargetType, "target_id": out.TargetID,
		"auto_built": out.AutoBuilt, "coverage": out.Coverage,
		"local_gate_checked": out.Coverage != nil,
	}
	if out.FindingID > 0 {
		body["finding_id"] = out.FindingID
	} else {
		body["finding_id"] = nil
	}
	if out.SubmissionID > 0 {
		body["submission_id"] = out.SubmissionID
	} else {
		body["submission_id"] = nil
	}
	if len(out.Receipt) > 0 {
		if json.Valid(out.Receipt) {
			body["receipt"] = json.RawMessage(out.Receipt)
			// "callback" mirrors the pre-existing finding-scoped endpoint's key.
			body["callback"] = json.RawMessage(out.Receipt)
		} else {
			body["receipt"] = string(out.Receipt)
			body["callback"] = string(out.Receipt)
		}
	} else {
		body["receipt"] = map[string]any{}
		body["callback"] = map[string]any{}
	}
	writeJSON(w, http.StatusOK, body)
}

// --- request parsing helpers ---

// readVulnhubTicketBody reads one bounded body for the ticket endpoints. An
// absent/empty body is returned as nil (callback treats it as {}; reply rejects
// it).
func readVulnhubTicketBody(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, *vulnhubRetestError) {
	if r.Body == nil {
		return nil, nil
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return nil, &vulnhubRetestError{
				Status: http.StatusRequestEntityTooLarge, Code: "BODY_TOO_LARGE",
				Message: fmt.Sprintf("request body exceeds %d bytes", maxBytes),
			}
		}
		return nil, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "BAD_JSON", Message: "读取请求体失败: " + err.Error()}
	}
	return bytes.TrimSpace(raw), nil
}

// parseVulnhubTicketListQuery parses GET /api/vulnhub/tickets?projectId=&status=
// &targetType=&sourceType=&page=&pageSize=&q=&includeClosed=. Defaults mirror
// TSF: page=1, pageSize=20, pageSize clamped to 100, status omitted → platform
// default (open,answered).
func parseVulnhubTicketListQuery(r *http.Request) (vulnhubTicketListQuery, *vulnhubRetestError) {
	q := r.URL.Query()
	out := vulnhubTicketListQuery{
		ProjectID:  strings.TrimSpace(q.Get("projectId")),
		TargetType: strings.TrimSpace(q.Get("targetType")),
		SourceType: strings.TrimSpace(q.Get("sourceType")),
		Q:          strings.TrimSpace(q.Get("q")),
		Page:       1,
		PageSize:   20,
	}
	bad := func(msg string) (vulnhubTicketListQuery, *vulnhubRetestError) {
		return out, &vulnhubRetestError{Status: http.StatusBadRequest, Code: "INVALID_FILTER", Message: msg}
	}
	if rawStatus := strings.TrimSpace(q.Get("status")); rawStatus != "" {
		clean := make([]string, 0, 3)
		for _, token := range strings.Split(rawStatus, ",") {
			token = strings.ToLower(strings.TrimSpace(token))
			if token == "" {
				continue
			}
			switch token {
			case "open", "answered", "closed":
				clean = append(clean, token)
			default:
				return bad("status 仅支持 open / answered / closed（可逗号多值）")
			}
		}
		out.Status = strings.Join(clean, ",")
	}
	if rawPage := strings.TrimSpace(q.Get("page")); rawPage != "" {
		n, err := strconv.Atoi(rawPage)
		if err != nil || n < 1 {
			return bad("page 必须是正整数")
		}
		out.Page = n
	}
	if rawSize := strings.TrimSpace(q.Get("pageSize")); rawSize != "" {
		n, err := strconv.Atoi(rawSize)
		if err != nil || n < 1 {
			return bad("pageSize 必须是正整数")
		}
		if n > 100 {
			n = 100
		}
		out.PageSize = n
	}
	if raw := strings.TrimSpace(q.Get("includeClosed")); raw != "" {
		switch strings.ToLower(raw) {
		case "1", "true":
			out.IncludeClosed = true
		case "0", "false":
			out.IncludeClosed = false
		default:
			return bad("includeClosed 必须是 true 或 false")
		}
	}
	if utf8.RuneCountInString(out.Q) > 500 {
		return bad("q 长度不能超过 500")
	}
	if utf8.RuneCountInString(out.TargetType) > 64 || utf8.RuneCountInString(out.SourceType) > 64 {
		return bad("targetType / sourceType 过长")
	}
	return out, nil
}

// parseVulnhubTicketReply validates the reply body exactly like TSF:
// {body, visibility} only, body non-empty (≤8000 chars), visibility exact
// public|internal. It runs before any remote call so invalid replies are zero
// remote (not even a detail read).
func parseVulnhubTicketReply(raw []byte) (string, string, *vulnhubRetestError) {
	bad := func(msg, field string) (string, string, *vulnhubRetestError) {
		details, _ := json.Marshal(map[string]any{"field": field})
		return "", "", &vulnhubRetestError{Status: http.StatusBadRequest, Code: "TICKET_REPLY_INVALID", Message: msg, Details: string(details)}
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return bad("请求体必须是 JSON 对象", "")
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &top); err != nil || top == nil {
		return bad("请求体必须是 JSON 对象", "")
	}
	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k != "body" && k != "visibility" {
			return bad(fmt.Sprintf("不支持字段：%s（允许：body、visibility）", k), k)
		}
	}
	var body, visibility string
	rawBody, hasBody := top["body"]
	if !hasBody || bytes.Equal(bytes.TrimSpace(rawBody), []byte("null")) {
		return bad("回复内容不能为空", "body")
	}
	if err := json.Unmarshal(rawBody, &body); err != nil {
		return bad("body 必须是字符串", "body")
	}
	rawVis, hasVis := top["visibility"]
	if !hasVis || bytes.Equal(bytes.TrimSpace(rawVis), []byte("null")) {
		return bad("visibility 仅支持 public / internal", "visibility")
	}
	if err := json.Unmarshal(rawVis, &visibility); err != nil {
		return bad("visibility 仅支持 public / internal", "visibility")
	}
	if strings.TrimSpace(body) == "" {
		return bad("回复内容不能为空", "body")
	}
	if utf8.RuneCountInString(body) > vulnhub.TicketReplyMax {
		return bad(fmt.Sprintf("回复内容长度不能超过 %d", vulnhub.TicketReplyMax), "body")
	}
	if visibility != "public" && visibility != "internal" {
		return bad("visibility 仅支持 public / internal", "visibility")
	}
	return body, visibility, nil
}
