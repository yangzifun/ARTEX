package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/client/vulnhub"
)

// vulnhubChainsFactory builds the chain service for one request. It is the
// seam handler tests use to inject a fake-backed service; production always
// passes s.newVulnhubChains.
type vulnhubChainsFactory func() (*vulnhubChains, error)

// --- route registration ---

// registerVulnhubChains wires the authenticated read-only chain routes. All
// routes sit under /api/* and therefore inherit the existing JWT admin session
// middleware like every other /api/vulnhub/* route. Chain write routes were
// removed in v19 (outside the ARTEX key whitelist).
//
// Wiring: call s.registerVulnhubChains(mux) alongside s.registerVulnhub(mux) in
// server/server.go (the root integrates all parity hooks).
func (s *Server) registerVulnhubChains(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vulnhub/chains", s.vulnhubChainList)
	mux.HandleFunc("GET /api/vulnhub/chains/{chainId}", s.vulnhubChainGet)
}

// --- handlers (thin; inject the chain factory) ---

func (s *Server) vulnhubChainList(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubChainList(w, r, s.newVulnhubChains)
}

func (s *Server) vulnhubChainGet(w http.ResponseWriter, r *http.Request) {
	s.handleVulnhubChainGet(w, r, s.newVulnhubChains)
}

// --- handler cores (take an injected factory so they are testable without PostgreSQL/config) ---

func (s *Server) handleVulnhubChainList(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	req, qerr := parseVulnhubChainListQuery(r)
	if qerr != nil {
		writeVulnhubChainError(w, qerr)
		return
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	list, projectID, err := c.List(r.Context(), req)
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "project_id": projectID,
		"items": list.Items, "total": list.Total, "page": list.Page, "page_size": list.PageSize,
	})
}

func (s *Server) handleVulnhubChainGet(w http.ResponseWriter, r *http.Request, newC vulnhubChainsFactory) {
	chainID := strings.TrimSpace(r.PathValue("chainId"))
	if chainID == "" {
		writeVulnhubChainError(w, &vulnhubChainError{Status: http.StatusBadRequest, Code: "CHAIN_ID_REQUIRED", Message: "chainId is required"})
		return
	}
	c, ok := vulnhubChainsOrUnavailable(w, newC)
	if !ok {
		return
	}
	detail, owner, err := c.Get(r.Context(), chainID, strings.TrimSpace(r.URL.Query().Get("projectId")))
	if err != nil {
		writeVulnhubChainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "project_id": owner, "chain": detail})
}

// --- request parsing / validation ---

func vulnhubChainsOrUnavailable(w http.ResponseWriter, newC vulnhubChainsFactory) (*vulnhubChains, bool) {
	c, err := newC()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	if c == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "VulnHub 未配置", "code": "VULNHUB_NOT_CONFIGURED"})
		return nil, false
	}
	return c, true
}

func parseVulnhubChainListQuery(r *http.Request) (vulnhubChainListRequest, *vulnhubChainError) {
	q := r.URL.Query()
	req := vulnhubChainListRequest{ProjectID: strings.TrimSpace(q.Get("projectId")), Page: 1, PageSize: 20}
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return req, vulnhubChainValidationError("分页参数 page 必须是正整数", "page", nil)
		}
		req.Page = n
	}
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return req, vulnhubChainValidationError("分页参数 pageSize 必须是正整数", "pageSize", nil)
		}
		if n > maxVulnhubChainListPageSize {
			n = maxVulnhubChainListPageSize
		}
		req.PageSize = n
	}
	if raw := strings.TrimSpace(q.Get("status")); raw != "" {
		seen := map[string]bool{}
		parts := make([]string, 0, 4)
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if !vulnhub.ValidChainStatus(item) {
				return req, vulnhubChainValidationError(
					"筛选参数 status 非法："+item, "status",
					map[string]any{"allowed": vulnhub.ChainStatuses()},
				)
			}
			if !seen[item] {
				seen[item] = true
				parts = append(parts, item)
			}
		}
		req.Status = strings.Join(parts, ",")
	}
	if raw := strings.TrimSpace(q.Get("q")); raw != "" {
		if utf8.RuneCountInString(raw) > maxVulnhubChainListQ {
			return req, vulnhubChainValidationError(fmt.Sprintf("筛选参数 q 过长（最多 %d 字符）", maxVulnhubChainListQ), "q", nil)
		}
		req.Q = raw
	}
	if raw := strings.TrimSpace(q.Get("origin")); raw != "" {
		if !vulnhub.ValidChainOrigin(raw) {
			return req, vulnhubChainValidationError("筛选参数 origin 非法", "origin", map[string]any{"allowed": []string{"ai_infer", "human"}})
		}
		req.Origin = raw
	}
	if raw := strings.TrimSpace(q.Get("hypothesisState")); raw != "" {
		if !vulnhub.ValidHypothesisState(raw) {
			return req, vulnhubChainValidationError("筛选参数 hypothesisState 非法", "hypothesisState", map[string]any{"allowed": []string{"pending_verify", "validated", "refuted"}})
		}
		req.HypothesisState = raw
	}
	return req, nil
}

// writeVulnhubChainError serializes a chain-orchestration error. The body
// mirrors the submission/retest handlers: error/code/missing/warnings, plus
// upstream_status/details/halted when actionable.
func writeVulnhubChainError(w http.ResponseWriter, err error) {
	var ce *vulnhubChainError
	if errors.As(err, &ce) {
		status := ce.Status
		if status == 0 {
			status = http.StatusBadGateway
		}
		msg := nonEmpty(ce.Message, nonEmpty(ce.Code, "vulnhub request failed"))
		body := map[string]any{"error": msg, "code": nonEmpty(ce.Code, "VULNHUB_UPSTREAM_ERROR")}
		if len(ce.Missing) > 0 {
			body["missing"] = ce.Missing
		}
		if len(ce.Warnings) > 0 {
			body["warnings"] = ce.Warnings
		}
		if ce.UpstreamStatus > 0 {
			body["upstream_status"] = ce.UpstreamStatus
		}
		if ce.Details != nil {
			switch d := ce.Details.(type) {
			case string:
				if json.Valid([]byte(d)) {
					body["details"] = json.RawMessage(d)
				} else {
					body["details"] = d
				}
			default:
				body["details"] = d
			}
		}
		if ce.Halted {
			body["halted"] = true
		}
		writeJSON(w, status, body)
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "code": "VULNHUB_UPSTREAM_ERROR"})
}
