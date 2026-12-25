package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// registerVulnhub wires the authenticated VulnHub routes. All routes sit under
// /api/* and therefore inherit the existing JWT admin session middleware.
func (s *Server) registerVulnhub(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/exploration/findings/{id}/vulnhub/submit", s.vulnhubSubmitFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/vulnhub", s.vulnhubFindingState)
	// M9 retest orchestration + ticket callback (all inherit the same JWT
	// admin middleware as every other /api/* route).
	mux.HandleFunc("GET /api/vulnhub/retest/pending", s.vulnhubRetestPending)
	mux.HandleFunc("GET /api/vulnhub/retest/{vulnId}/snapshot", s.vulnhubRetestSnapshot)
	mux.HandleFunc("GET /api/vulnhub/retest/{vulnId}/history", s.vulnhubRetestHistory)
	mux.HandleFunc("POST /api/exploration/findings/{id}/vulnhub/retest", s.vulnhubRetestFinding)
	mux.HandleFunc("POST /api/exploration/findings/{id}/vulnhub/ticket-callback", s.vulnhubTicketCallback)
	mux.HandleFunc("GET /api/vulnhub/status", s.vulnhubStatus)
	// Read-only submissions feed for the VulnHub UI (inherits the /api/* JWT
	// middleware). Handler lives in server/vulnhub_submissions_api.go.
	mux.HandleFunc("GET /api/vulnhub/submissions", s.vulnhubSubmissionsList)
	mux.HandleFunc("POST /api/vulnhub/test", s.vulnhubTest)
	mux.HandleFunc("POST /api/vulnhub/halt/clear", s.vulnhubClearHalt)
	// Manual heartbeat retry: resets the backoff and attempts immediately
	// (v19, P1-3). Inherits the same JWT admin middleware.
	mux.HandleFunc("POST /api/vulnhub/heartbeat/retry", s.vulnhubHeartbeatRetry)
	// System settings → 峰巢对接: effective settings GET/PUT (config.json) and
	// the read-only project picker. All inherit the JWT admin middleware.
	mux.HandleFunc("GET /api/vulnhub/settings", s.vulnhubSettingsGet)
	mux.HandleFunc("PUT /api/vulnhub/settings", s.vulnhubSettingsPut)
	mux.HandleFunc("GET /api/vulnhub/projects", s.vulnhubProjects)
	mux.HandleFunc("GET /api/vulnhub/task-projects", s.vulnhubTaskProjectsGet)
	mux.HandleFunc("PUT /api/vulnhub/task-projects/{taskId}", s.vulnhubTaskProjectPut)
	mux.HandleFunc("GET /api/vulnhub/project-sync", s.vulnhubProjectSyncGet)
	mux.HandleFunc("PUT /api/vulnhub/project-sync/{projectId}", s.vulnhubProjectSyncPut)
	// TSF-parity workbench routes: tickets/callback, chains, evidences, bulk/pull.
	s.registerVulnhubTickets(mux)
	s.registerVulnhubChains(mux)
	s.registerVulnhubEvidence(mux)
	s.registerVulnhubBulk(mux)
}

func (s *Server) vulnhubSubmitFinding(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	var req struct {
		ProjectID string `json:"projectId"`
		Force     bool   `json:"force"`
		CvssScore   *float64       `json:"cvssScore"`
		TypeDetails map[string]any `json:"typeDetails"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	// Task ↔ project binding is authoritative: a real submission requires the
	// finding's task to have exactly one bound sync project. No global default
	// project fallback is used. (Handler-core unit tests without a Manager keep
	// their injected/fake resolver behavior.)
	if s.m != nil && s.m.pg != nil {
		projectID, code, message := s.vulnhubTaskProjectResolutionForFindings(r.Context(), []int64{id})
		if code != "" {
			writeJSON(w, http.StatusConflict, map[string]any{"error": message, "code": code})
			return
		}
		req.ProjectID = projectID
		allowed, authErr := s.vulnhubProjectPushAuthorization(r.Context(), projectID)
		if authErr != nil || !allowed {
			status, body := vulnhubProjectAuthFailureBody(projectID, authErr)
			writeJSON(w, status, body)
			return
		}
	} else if strings.TrimSpace(req.ProjectID) == "" {
		req.ProjectID = s.vulnhubTaskProjectForFinding(r.Context(), id)
	}
	projectSyncRule := s.vulnhubProjectSyncRuleFor(r.Context(), req.ProjectID)
	sub, err := s.newVulnhubSubmitterWithTimeout(projectSyncRule.TimeoutSeconds)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": err.Error(), "code": "VULNHUB_NOT_CONFIGURED",
		})
		return
	}
	sub.cvssScore = req.CvssScore
	sub.typeDetails = req.TypeDetails
	projectID := strings.TrimSpace(req.ProjectID)
	out, err := s.runVulnhubSubmitWithRetry(r.Context(), id, func(ctx context.Context) (*vulnhubOutcome, error) {
		return sub.Submit(ctx, id, projectID, req.Force)
	})
	if err != nil {
		var se *vulnhubSubmitError
		if errors.As(err, &se) {
			body := map[string]any{"error": se.Message, "code": se.Code}
			if len(se.Missing) > 0 {
				body["missing"] = se.Missing
			}
			if len(se.Warnings) > 0 {
				body["warnings"] = se.Warnings
			}
			if se.TicketID != "" {
				body["ticket_id"] = se.TicketID
			}
			if se.CallbackURL != "" {
				body["callback_url"] = se.CallbackURL
			}
			if se.Halted {
				body["halted"] = true
			}
			if se.Submission != nil {
				body["submission"] = se.Submission
			}
			writeJSON(w, se.Status, body)
			return
		}
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"submission":       out.Submission,
		"idempotent":       out.Idempotent,
		"dedup":            out.Dedup,
		"verification":     out.Verification,
		"platform_vuln_id": out.PlatformVulnID,
		"platform_code":    out.PlatformCode,
		"warnings":         out.Warnings,
	})
}

func (s *Server) vulnhubFindingState(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	sub, err := s.m.pg.GetLatestVulnhubSubmission(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	events := []*db.VulnhubEvent{}
	if sub != nil {
		if list, eerr := s.m.pg.ListVulnhubEvents(r.Context(), sub.ID, id, 30); eerr == nil {
			events = list
		}
	}
	cfg, cfgErr := config.LoadVulnhub()
	body := map[string]any{
		"submission": sub,
		"events":     events,
		"configured": cfgErr == nil && cfg.Configured(),
	}
	if cfgErr != nil {
		body["config_error"] = cfgErr.Error()
	} else {
		body["auto_submit"] = cfg.AutoSubmit
		body["default_project_id"] = cfg.DefaultProjectID
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) vulnhubStatus(w http.ResponseWriter, r *http.Request) {
	cfg, cfgErr := config.LoadVulnhub()
	resp := map[string]any{"configured": false}
	if cfgErr != nil {
		resp["config_error"] = cfgErr.Error()
	}
	// Never serialize the API key; status only carries a short hint.
	resp["base_url"] = cfg.BaseURL
	resp["api_key_hint"] = cfg.MaskedAPIKey()
	resp["project_ids"] = cfg.ProjectIDs
	resp["default_project_id"] = cfg.DefaultProjectID
	resp["instance_id"] = cfg.InstanceID
	resp["auto_submit"] = cfg.AutoSubmit
	resp["block_new_in_retest"] = cfg.BlockNewInRetestEnabled()
	resp["bulk_async"] = cfg.BulkAsyncEnabled()
	resp["scope_guard_enabled"] = cfg.ScopeGuardEnabled()
	resp["timeout_seconds"] = cfg.TimeoutSeconds
	// Masked egress proxy (no credentials); empty = direct connect.
	resp["proxy"] = vulnhub.MaskProxy(cfg.Proxy)
	resp["configured"] = cfgErr == nil && cfg.Configured()
	for k, v := range s.vulnhubRuntimeStatus() {
		resp[k] = v
	}
	if cfgErr != nil {
		resp["config_error"] = cfgErr.Error()
	}
	if s.m != nil && s.m.pg != nil {
		halt, err := s.m.pg.GetVulnhubHalt(r.Context())
		if err != nil {
			resp["halt_error"] = err.Error()
		} else if halt != nil {
			resp["halted"] = true
			resp["halt"] = map[string]any{"code": halt.Code, "message": halt.Message, "at": halt.At}
		} else {
			resp["halted"] = false
		}
		if counts, cerr := s.m.pg.VulnhubCounts(r.Context()); cerr == nil {
			resp["counts"] = counts
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) vulnhubTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProjectID string `json:"projectId"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
			return
		}
	}
	sub, err := s.newVulnhubSubmitter()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error(), "code": "VULNHUB_NOT_CONFIGURED"})
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	// Default project has been removed and saved projectIds may include ones
	// whose key authorization was revoked. Connectivity testing targets the
	// first project the platform currently authorizes.
	if projectID == "" {
		if projects, perr := s.vulnhubAuthorizedProjects(r.Context()); perr == nil && len(projects) > 0 {
			projectID = strings.TrimSpace(projects[0].ID)
		}
	}
	actor, err := sub.api.Status(r.Context())
	if err != nil {
		s.vulnhubTestError(w, r, sub, err)
		return
	}
	out := map[string]any{"ok": true, "actor": actor}
	if projectID != "" {
		proj, perr := sub.api.GetProject(r.Context(), projectID)
		if perr != nil {
			s.vulnhubTestError(w, r, sub, perr)
			return
		}
		out["project"] = map[string]any{"id": proj.ID, "name": proj.Name, "status": proj.Status, "project_phase": proj.ProjectPhase, "phase": proj.Phase()}
	}
	// A successful explicit connectivity test clears a stale halt (e.g. after
	// rotating the key in config).
	if halt, herr := sub.store.GetVulnhubHalt(r.Context()); herr == nil && halt != nil {
		_ = sub.store.ClearVulnhubHalt(r.Context())
	}
	// A successful test also resets the heartbeat backoff and triggers an
	// immediate attempt so the connection card recovers without waiting out
	// the doubled delay (v19, P1-3).
	s.VulnhubHeartbeatRetryNow()
	writeJSON(w, http.StatusOK, out)
}

// vulnhubHeartbeatRetry implements POST /api/vulnhub/heartbeat/retry.
func (s *Server) vulnhubHeartbeatRetry(w http.ResponseWriter, r *http.Request) {
	if !s.VulnhubHeartbeatRetryNow() {
		writeJSON(w, http.StatusConflict, map[string]any{
			"ok":   false,
			"code": "VULNHUB_HEARTBEAT_NOT_RUNNING",
			"error": "心跳循环未运行（未配置、已熔断或 403 停止）；请先修复配置/轮换密钥，必要时重启 ARTEX",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"heartbeat": s.VulnhubHeartbeatStatus(),
	})
}

func (s *Server) vulnhubTestError(w http.ResponseWriter, r *http.Request, sub *vulnhubSubmitter, err error) {
	var ae *vulnhub.APIError
	body := map[string]any{"error": err.Error()}
	status := http.StatusBadGateway
	if errors.As(err, &ae) {
		body["code"] = ae.Code
		body["upstream_status"] = ae.Status
		if vulnhub.IsRevoked(err) {
			code := nonEmpty(ae.Code, "ARTEX_KEY_REVOKED")
			_ = sub.store.SetVulnhubHalt(r.Context(), db.VulnhubHalt{Code: code, Message: ae.Message, At: time.Now(), KeyHash: sub.keyHash})
			body["halted"] = true
			body["code"] = code
			status = http.StatusBadGateway
		} else if vulnhub.IsProjectDenied(err) {
			status = http.StatusForbidden
		} else if ae.Status == http.StatusNotFound {
			status = http.StatusNotFound
		}
	}
	writeJSON(w, status, body)
}

func (s *Server) vulnhubClearHalt(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	if err := s.m.pg.ClearVulnhubHalt(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cleared": true})
}
