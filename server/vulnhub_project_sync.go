package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
)

// Per-project submission behavior (sync rules). Defaults requested by the
// operator: auto-submit ON, bulk submission ON, request timeout 30s. The
// removed "block new findings during retest" setting is no longer part of a
// rule. Rules are stored in settings as {projectID: rule}; a missing entry
// means the defaults.
const vulnhubProjectSyncSettingKey = "vulnhub_project_sync"

type vulnhubProjectSyncRule struct {
	AutoSubmit     bool `json:"auto_submit"`
	BulkAsync      bool `json:"bulk_async"`
	TimeoutSeconds int  `json:"timeout_seconds"`
}

func defaultVulnhubProjectSyncRule() vulnhubProjectSyncRule {
	return vulnhubProjectSyncRule{AutoSubmit: true, BulkAsync: true, TimeoutSeconds: 30}
}

var vulnhubProjectSyncMu sync.Mutex

func (s *Server) loadVulnhubProjectSyncRules(ctx context.Context) (map[string]vulnhubProjectSyncRule, error) {
	out := map[string]vulnhubProjectSyncRule{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out, nil
	}
	raw, ok, err := s.m.pg.GetSetting(vulnhubProjectSyncSettingKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return out, err
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		return map[string]vulnhubProjectSyncRule{}, nil
	}
	// A stored rule must carry a valid timeout; a zero/absent timeout falls
	// back to the 30s default rather than disabling timeouts.
	for projectID, rule := range out {
		if strings.TrimSpace(projectID) == "" {
			delete(out, projectID)
			continue
		}
		if rule.TimeoutSeconds <= 0 {
			rule.TimeoutSeconds = defaultVulnhubProjectSyncRule().TimeoutSeconds
		}
		out[projectID] = rule
	}
	return out, nil
}

func (s *Server) vulnhubProjectSyncRuleFor(ctx context.Context, projectID string) vulnhubProjectSyncRule {
	projectID = strings.TrimSpace(projectID)
	if projectID == "" {
		return defaultVulnhubProjectSyncRule()
	}
	rules, err := s.loadVulnhubProjectSyncRules(ctx)
	if err == nil {
		if rule, ok := rules[projectID]; ok {
			return rule
		}
	}
	return defaultVulnhubProjectSyncRule()
}

func (s *Server) vulnhubProjectSyncGet(w http.ResponseWriter, r *http.Request) {
	rules, err := s.loadVulnhubProjectSyncRules(r.Context())
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "PROJECT_SYNC_READ_FAILED", "failed to read project sync rules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "rules": rules, "defaults": defaultVulnhubProjectSyncRule(),
	})
}

func (s *Server) vulnhubProjectSyncPut(w http.ResponseWriter, r *http.Request) {
	projectID := strings.TrimSpace(r.PathValue("projectId"))
	if projectID == "" {
		writeVulnhubTaskProjectsError(w, http.StatusBadRequest, "PROJECT_ID_REQUIRED", "projectId is required")
		return
	}
	var req vulnhubProjectSyncRule
	if err := decode(r, &req); err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusBadRequest, "BAD_JSON", "invalid JSON request body")
		return
	}
	if req.TimeoutSeconds < 1 || req.TimeoutSeconds > 300 {
		writeVulnhubTaskProjectsError(w, http.StatusBadRequest, "INVALID_TIMEOUT", "timeout_seconds must be between 1 and 300")
		return
	}
	cfg, err := config.LoadVulnhub()
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "CONFIG_INVALID", "VulnHub configuration is invalid")
		return
	}
	// Rules are keyed by a saved (possibly revoked) project or a currently
	// authorized one; revoked rules stay saved while pushing is paused.
	allowed := false
	for _, id := range cfg.ProjectIDs {
		if strings.TrimSpace(id) == projectID {
			allowed = true
			break
		}
	}
	if !allowed {
		if projects, perr := s.vulnhubAuthorizedProjects(r.Context()); perr == nil {
			for _, p := range projects {
				if strings.TrimSpace(p.ID) == projectID {
					allowed = true
					break
				}
			}
		}
	}
	if !allowed {
		writeVulnhubTaskProjectsError(w, http.StatusBadRequest, "PROJECT_NOT_AUTHORIZED", "project is not in the saved or currently authorized project list")
		return
	}
	vulnhubProjectSyncMu.Lock()
	defer vulnhubProjectSyncMu.Unlock()
	rules, err := s.loadVulnhubProjectSyncRules(r.Context())
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "PROJECT_SYNC_READ_FAILED", "failed to read project sync rules")
		return
	}
	rules[projectID] = req
	raw, err := json.Marshal(rules)
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "PROJECT_SYNC_WRITE_FAILED", "failed to encode project sync rules")
		return
	}
	if err := s.m.pg.SetSettingContext(r.Context(), vulnhubProjectSyncSettingKey, string(raw)); err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "PROJECT_SYNC_WRITE_FAILED", "failed to save project sync rules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "project_id": projectID, "rule": req,
		"rules": rules, "defaults": defaultVulnhubProjectSyncRule(),
	})
}
