package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
)

// Per-task VulnHub sync project overrides live in the local settings table so
// no schema migration is required. The mapping is {taskID: projectID}; an
// absent/empty entry means "use the default submission project". A mapping is
// only honored while its project is still in vulnhub.projectIds (the project
// authorization selected on 峰巢同步).
const vulnhubTaskProjectsSettingKey = "vulnhub_task_projects"

var vulnhubTaskProjectsMu sync.Mutex

// vulnhubTaskProjectMap is the JSON payload stored in settings and returned by
// GET/PUT /api/vulnhub/task-projects.
type vulnhubTaskProjectMap map[string]string

func (s *Server) loadVulnhubTaskProjects(ctx context.Context) (vulnhubTaskProjectMap, error) {
	out := vulnhubTaskProjectMap{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out, errVulnhubTaskProjectsUnavailable
	}
	raw, ok, err := s.m.pg.GetSetting(vulnhubTaskProjectsSettingKey)
	if err != nil {
		return out, err
	}
	if !ok || strings.TrimSpace(raw) == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil || out == nil {
		// A corrupted preference must not break submissions; treat it as empty
		// and let the next save overwrite it.
		return vulnhubTaskProjectMap{}, nil
	}
	return out, nil
}

// errVulnhubTaskProjectsUnavailable is matched by handlers (and avoids
// importing database/sql just for a sentinel).
var errVulnhubTaskProjectsUnavailable = &vulnhubTaskProjectsError{"database unavailable"}

type vulnhubTaskProjectsError struct{ msg string }

func (e *vulnhubTaskProjectsError) Error() string { return e.msg }

func vulnhubTaskProjectsFiltered(m vulnhubTaskProjectMap, allowed []string) vulnhubTaskProjectMap {
	out := vulnhubTaskProjectMap{}
	if len(m) == 0 || len(allowed) == 0 {
		return out
	}
	ok := make(map[string]struct{}, len(allowed))
	for _, id := range allowed {
		if id = strings.TrimSpace(id); id != "" {
			ok[id] = struct{}{}
		}
	}
	for taskID, projectID := range m {
		taskID, projectID = strings.TrimSpace(taskID), strings.TrimSpace(projectID)
		if taskID == "" || projectID == "" {
			continue
		}
		if _, found := ok[projectID]; found {
			out[taskID] = projectID
		}
	}
	return out
}

// vulnhubTaskProjectForTask returns the authorized task override, or "" when
// the task has none / the project is no longer authorized.
func (s *Server) vulnhubTaskProjectForTask(ctx context.Context, taskID string) string {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ""
	}
	cfg, err := config.LoadVulnhub()
	if err != nil || !cfg.Configured() {
		return ""
	}
	m, err := s.loadVulnhubTaskProjects(ctx)
	if err != nil {
		return ""
	}
	projectID := strings.TrimSpace(m[taskID])
	if projectID == "" {
		return ""
	}
	for _, id := range cfg.ProjectIDs {
		if strings.TrimSpace(id) == projectID {
			return projectID
		}
	}
	return ""
}

// vulnhubTaskProjectForFinding resolves the override from the finding's task.
func (s *Server) vulnhubTaskProjectForFinding(ctx context.Context, findingID int64) string {
	if findingID <= 0 || s == nil || s.m == nil || s.m.pg == nil {
		return ""
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil || f == nil || f.TaskID == nil {
		return ""
	}
	return s.vulnhubTaskProjectForTask(ctx, strconv.FormatInt(*f.TaskID, 10))
}

// vulnhubSharedTaskProjectForFindings returns a task project only when every
// listed finding belongs to a task with the same non-empty override. Mixed
// tasks (or any unmapped task) fall back to the default project.
func (s *Server) vulnhubSharedTaskProjectForFindings(ctx context.Context, findingIDs []int64) string {
	if len(findingIDs) == 0 || s == nil || s.m == nil || s.m.pg == nil {
		return ""
	}
	shared := ""
	for _, findingID := range findingIDs {
		if findingID <= 0 {
			return ""
		}
		f, err := s.m.pg.GetFinding(findingID)
		if err != nil || f == nil || f.TaskID == nil {
			return ""
		}
		p := s.vulnhubTaskProjectForTask(ctx, strconv.FormatInt(*f.TaskID, 10))
		if p == "" {
			return ""
		}
		if shared == "" {
			shared = p
			continue
		}
		if shared != p {
			return ""
		}
	}
	return shared
}

func writeVulnhubTaskProjectsError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": message, "code": code})
}

func (s *Server) vulnhubTaskProjectsGet(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeVulnhubTaskProjectsError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "database unavailable")
		return
	}
	cfg, err := config.LoadVulnhub()
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "CONFIG_INVALID", "VulnHub configuration is invalid")
		return
	}
	m, err := s.loadVulnhubTaskProjects(r.Context())
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "TASK_PROJECTS_READ_FAILED", "failed to read task project mapping")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"task_projects":      vulnhubTaskProjectsFiltered(m, cfg.ProjectIDs),
		"project_ids":        cfg.ProjectIDs,
		"default_project_id": cfg.DefaultProjectID,
	})
}

func (s *Server) vulnhubTaskProjectPut(w http.ResponseWriter, r *http.Request) {
	taskID := strings.TrimSpace(r.PathValue("taskId"))
	if taskID == "" {
		writeVulnhubTaskProjectsError(w, http.StatusBadRequest, "TASK_ID_REQUIRED", "taskId is required")
		return
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		writeVulnhubTaskProjectsError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "database unavailable")
		return
	}
	if _, ok := s.m.Task(taskID); !ok {
		writeVulnhubTaskProjectsError(w, http.StatusNotFound, "TASK_NOT_FOUND", "task not found")
		return
	}
	var req struct {
		ProjectID string `json:"projectId"`
	}
	if err := decode(r, &req); err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusBadRequest, "BAD_JSON", "invalid JSON request body")
		return
	}
	projectID := strings.TrimSpace(req.ProjectID)
	cfg, err := config.LoadVulnhub()
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "CONFIG_INVALID", "VulnHub configuration is invalid")
		return
	}
	if projectID != "" {
		allowed := false
		for _, id := range cfg.ProjectIDs {
			if strings.TrimSpace(id) == projectID {
				allowed = true
				break
			}
		}
		if !allowed {
			writeVulnhubTaskProjectsError(w, http.StatusBadRequest, "PROJECT_NOT_AUTHORIZED", "project is not in the authorized VulnHub project list")
			return
		}
	}
	vulnhubTaskProjectsMu.Lock()
	defer vulnhubTaskProjectsMu.Unlock()
	m, err := s.loadVulnhubTaskProjects(r.Context())
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "TASK_PROJECTS_READ_FAILED", "failed to read task project mapping")
		return
	}
	if projectID == "" {
		delete(m, taskID)
	} else {
		m[taskID] = projectID
	}
	raw, err := json.Marshal(m)
	if err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "TASK_PROJECTS_WRITE_FAILED", "failed to encode task project mapping")
		return
	}
	if err := s.m.pg.SetSettingContext(r.Context(), vulnhubTaskProjectsSettingKey, string(raw)); err != nil {
		writeVulnhubTaskProjectsError(w, http.StatusInternalServerError, "TASK_PROJECTS_WRITE_FAILED", "failed to save task project mapping")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"task_id":            taskID,
		"project_id":         projectID,
		"task_projects":      vulnhubTaskProjectsFiltered(m, cfg.ProjectIDs),
		"project_ids":        cfg.ProjectIDs,
		"default_project_id": cfg.DefaultProjectID,
	})
}
