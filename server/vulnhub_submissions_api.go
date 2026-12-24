package server

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// GET /api/vulnhub/submissions is the read-only submissions feed for the
// VulnHub UI: the persisted submission mappings newest-first, filtered
// server-side by project and (post-query) by finding, plus a best-effort
// lightweight finding enrichment. The heavy gate/payload/receipt blobs stay
// out of the list; callers that need them use the per-finding state endpoint.

const (
	vulnhubSubmissionsDefaultLimit = 100
	vulnhubSubmissionsMaxLimit     = 500
)

// vulnhubSubmissionsReader is the narrow database surface used by the list
// handler. *db.DB satisfies it; tests inject an in-memory fake or a
// SQLite-backed DB.
type vulnhubSubmissionsReader interface {
	ListVulnhubSubmissions(ctx context.Context, projectID string, limit int) ([]*db.VulnhubSubmission, error)
	GetFinding(id int64) (*db.DBFinding, error)
}

// vulnhubSubmissionsQuery is the validated GET /api/vulnhub/submissions query.
type vulnhubSubmissionsQuery struct {
	FindingID int64  // 0 = every finding
	ProjectID string // "" = every project
	Limit     int
}

// vulnhubSubmissionListItem is the list DTO. It deliberately drops gate,
// payload, payload_hash and receipt so the feed stays light. The enrichment
// fields are always present (empty/null when the finding lookup failed or the
// finding no longer exists).
type vulnhubSubmissionListItem struct {
	ID             int64      `json:"id"`
	FindingID      int64      `json:"finding_id"`
	CaseID         int64      `json:"case_id,omitempty"`
	ProjectID      string     `json:"project_id"`
	ExternalID     string     `json:"external_id"`
	PlatformVulnID string     `json:"platform_vuln_id,omitempty"`
	PlatformCode   string     `json:"platform_code,omitempty"`
	State          string     `json:"state"`
	Verification   string     `json:"verification,omitempty"`
	Attempts       int        `json:"attempts"`
	LastErrorCode  string     `json:"last_error_code,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	SubmittedAt    *time.Time `json:"submitted_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`

	// Best-effort finding enrichment (GetFinding errors leave these empty/nil).
	FindingName     string `json:"finding_name"`
	FindingSeverity string `json:"finding_severity"`
	FindingTaskID   *int64 `json:"finding_task_id"`
}

// parseVulnhubSubmissionsQuery validates the query string. limit defaults to
// 100 and any integer is clamped into 1..500; a non-integer limit or a
// findingId that is not a positive integer is a BAD_QUERY. projectId is
// trimmed; empty means all projects.
func parseVulnhubSubmissionsQuery(raw url.Values) (vulnhubSubmissionsQuery, string) {
	q := vulnhubSubmissionsQuery{Limit: vulnhubSubmissionsDefaultLimit}
	if v := strings.TrimSpace(raw.Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return q, "limit must be an integer"
		}
		if n < 1 {
			n = 1
		}
		if n > vulnhubSubmissionsMaxLimit {
			n = vulnhubSubmissionsMaxLimit
		}
		q.Limit = n
	}
	if v := strings.TrimSpace(raw.Get("findingId")); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return q, "findingId must be a positive integer"
		}
		q.FindingID = id
	}
	q.ProjectID = strings.TrimSpace(raw.Get("projectId"))
	return q, ""
}

// vulnhubSubmissionsList handles GET /api/vulnhub/submissions. The route is
// registered under /api/* so the existing JWT middleware protects it.
func (s *Server) vulnhubSubmissionsList(w http.ResponseWriter, r *http.Request) {
	// Only assign a non-nil concrete *db.DB: storing a typed nil in the
	// interface would make the availability check below miss it.
	var store vulnhubSubmissionsReader
	if s.m != nil && s.m.pg != nil {
		store = s.m.pg
	}
	s.handleVulnhubSubmissionsList(w, r, store)
}

// handleVulnhubSubmissionsList is the testable core. store may be nil to model
// an unavailable database.
func (s *Server) handleVulnhubSubmissionsList(w http.ResponseWriter, r *http.Request, store vulnhubSubmissionsReader) {
	q, bad := parseVulnhubSubmissionsQuery(r.URL.Query())
	if bad != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": bad,
			"code":  "BAD_QUERY",
		})
		return
	}
	if store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": "database unavailable",
			"code":  "DATABASE_UNAVAILABLE",
		})
		return
	}
	subs, err := store.ListVulnhubSubmissions(r.Context(), q.ProjectID, q.Limit)
	if err != nil {
		// Keep the database error server-side: it can carry connection details.
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": "failed to read submissions",
			"code":  "SUBMISSIONS_READ_FAILED",
		})
		return
	}
	items := buildVulnhubSubmissionListItems(r.Context(), store, subs, q.FindingID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"items": items,
		"total": len(items),
	})
}

// filterVulnhubSubmissionsByFinding narrows the post-query rows to one finding
// (findingID <= 0 means no finding filter). The order returned by the database
// is preserved.
func filterVulnhubSubmissionsByFinding(subs []*db.VulnhubSubmission, findingID int64) []*db.VulnhubSubmission {
	if findingID <= 0 {
		return subs
	}
	out := make([]*db.VulnhubSubmission, 0, len(subs))
	for _, sub := range subs {
		if sub != nil && sub.FindingID == findingID {
			out = append(out, sub)
		}
	}
	return out
}

// buildVulnhubSubmissionListItems filters by finding (when set) and enriches
// each kept row with its finding. GetFinding is best-effort: a lookup error (or
// a deleted finding) leaves the enrichment fields empty/null without failing
// the feed. The returned slice is always non-nil so an empty feed marshals as
// "items": [] rather than null.
func buildVulnhubSubmissionListItems(ctx context.Context, store vulnhubSubmissionsReader, subs []*db.VulnhubSubmission, findingID int64) []vulnhubSubmissionListItem {
	filtered := filterVulnhubSubmissionsByFinding(subs, findingID)
	items := make([]vulnhubSubmissionListItem, 0, len(filtered))
	for _, sub := range filtered {
		if sub == nil {
			continue
		}
		item := vulnhubSubmissionListItemFromSubmission(sub)
		if store != nil {
			if f, err := store.GetFinding(sub.FindingID); err == nil && f != nil {
				applyVulnhubFinding(&item, f)
			}
		}
		items = append(items, item)
	}
	return items
}

// vulnhubSubmissionListItemFromSubmission copies only the lightweight list
// columns from a persisted submission row.
func vulnhubSubmissionListItemFromSubmission(sub *db.VulnhubSubmission) vulnhubSubmissionListItem {
	return vulnhubSubmissionListItem{
		ID:             sub.ID,
		FindingID:      sub.FindingID,
		CaseID:         sub.CaseID,
		ProjectID:      sub.ProjectID,
		ExternalID:     sub.ExternalID,
		PlatformVulnID: sub.PlatformVulnID,
		PlatformCode:   sub.PlatformCode,
		State:          sub.State,
		Verification:   sub.Verification,
		Attempts:       sub.Attempts,
		LastErrorCode:  sub.LastErrorCode,
		LastError:      sub.LastError,
		SubmittedAt:    sub.SubmittedAt,
		CreatedAt:      sub.CreatedAt,
		UpdatedAt:      sub.UpdatedAt,
	}
}

// applyVulnhubFinding copies the three lightweight finding fields shown in the
// list. finding_name falls back to VulnClass when Name is empty.
func applyVulnhubFinding(item *vulnhubSubmissionListItem, f *db.DBFinding) {
	if item == nil || f == nil {
		return
	}
	item.FindingName = f.Name
	if strings.TrimSpace(item.FindingName) == "" {
		item.FindingName = f.VulnClass
	}
	item.FindingSeverity = f.Severity
	if f.TaskID != nil {
		taskID := *f.TaskID
		item.FindingTaskID = &taskID
	}
}
