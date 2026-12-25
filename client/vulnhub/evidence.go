package vulnhub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// EvidenceDetail is the evidence view returned by the platform's evidence
// endpoints. It mirrors evidenceView (evidences.view.ts): the raw kind plus
// the normalized evidence schema, storage path, public URL and linkage info.
type EvidenceDetail struct {
	ID           string          `json:"id"`
	ProjectID    string          `json:"projectId"`
	Kind         string          `json:"kind"`
	Filename     string          `json:"filename"`
	MIME         string          `json:"mime"`
	Size         int64           `json:"size"`
	Caption      *string         `json:"caption"`
	SHA256       string          `json:"sha256"`
	Role         string          `json:"role,omitempty"`
	EvidenceKind string          `json:"evidenceKind,omitempty"`
	Evidence     json.RawMessage `json:"evidence,omitempty"`
	StoragePath  string          `json:"storagePath,omitempty"`
	URL          string          `json:"url,omitempty"`
	AbsoluteURL  string          `json:"absoluteUrl,omitempty"`
	UploadedBy   string          `json:"uploadedBy,omitempty"`
	CreatedAt    string          `json:"createdAt,omitempty"`

	// List-only / detail-only / linkage extras.
	VulnCount    *int           `json:"vulnCount,omitempty"`
	Vulns        []EvidenceVuln `json:"vulns,omitempty"`
	Deduplicated *bool          `json:"deduplicated,omitempty"`
	VulnID       string         `json:"vulnId,omitempty"`
	SortOrder    *int           `json:"sortOrder,omitempty"`
	Linked       *bool          `json:"linked,omitempty"`
}

// EvidenceVuln is one linked vulnerability on GET /evidences/:id.
type EvidenceVuln struct {
	ID        string `json:"id"`
	Code      string `json:"code"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Status    string `json:"status"`
	SortOrder int    `json:"sortOrder"`
}

// EvidenceList is the paginated evidence envelope. Vuln-scoped listings only
// carry Items and Total (Page/PageSize are then zero and omitted).
type EvidenceList struct {
	Items    []EvidenceDetail `json:"items"`
	Total    int              `json:"total"`
	Page     int              `json:"page,omitempty"`
	PageSize int              `json:"pageSize,omitempty"`
}

// ListEvidencesFilter narrows GET /projects/:projectId/evidences.
type ListEvidencesFilter struct {
	Page     int
	PageSize int
	Kind     string
	Q        string
}

// EvidenceTarget is the minimal project-ownership projection of a vuln or
// chain. Evidence is project-scoped, so callers resolve the target's project
// before listing evidence.
type EvidenceTarget struct {
	ID        string `json:"id"`
	ProjectID string `json:"projectId"`
}

func evidencePath(evidenceID, suffix string) string {
	return "/evidences/" + url.PathEscape(strings.TrimSpace(evidenceID)) + suffix
}

// ListEvidences lists a project's evidence library
// (GET /projects/:projectId/evidences). page, pageSize, kind and q are
// forwarded only when set; the platform defaults pageSize to 50 and caps it at
// 200 (the ARTEX HTTP layer applies its own stricter cap).
func (c *Client) ListEvidences(ctx context.Context, projectID string, f ListEvidencesFilter) (*EvidenceList, error) {
	if err := requireProject(projectID); err != nil {
		return nil, err
	}
	q := url.Values{}
	if f.Page > 0 {
		q.Set("page", strconv.Itoa(f.Page))
	}
	if f.PageSize > 0 {
		q.Set("pageSize", strconv.Itoa(f.PageSize))
	}
	if v := strings.TrimSpace(f.Kind); v != "" {
		q.Set("kind", v)
	}
	if v := strings.TrimSpace(f.Q); v != "" {
		q.Set("q", v)
	}
	var out EvidenceList
	if err := c.getJSON(ctx, projectPath(projectID, "/evidences"), q, &out); err != nil {
		return nil, err
	}
	if out.Items == nil {
		out.Items = []EvidenceDetail{}
	}
	return &out, nil
}

// GetEvidence fetches one evidence view (GET /evidences/:id), including the
// vulnerabilities it is linked to and its owning projectId.
func (c *Client) GetEvidence(ctx context.Context, evidenceID string) (*EvidenceDetail, error) {
	id := strings.TrimSpace(evidenceID)
	if id == "" {
		return nil, errors.New("vulnhub: evidenceId is required")
	}
	var out EvidenceDetail
	if err := c.getJSON(ctx, evidencePath(id, ""), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListVulnEvidences lists the evidence linked to one vulnerability
// (GET /vulns/:id/evidences), ordered by sortOrder ascending by the platform.
func (c *Client) ListVulnEvidences(ctx context.Context, vulnID string) (*EvidenceList, error) {
	id := strings.TrimSpace(vulnID)
	if id == "" {
		return nil, errors.New("vulnhub: vulnId is required")
	}
	var out EvidenceList
	if err := c.getJSON(ctx, vulnPath(id, "/evidences"), nil, &out); err != nil {
		return nil, err
	}
	if out.Items == nil {
		out.Items = []EvidenceDetail{}
	}
	return &out, nil
}

// GetEvidenceTarget resolves the owning project of a vulnerability or chain
// (GET /vulns/:id or GET /chains/:id). It uses a distinct method name from the
// chain SDK surface (GetChain/ChainDetail) so both can coexist; callers use it
// to enforce the local project allowlist before evidence list calls.
func (c *Client) GetEvidenceTarget(ctx context.Context, targetType, targetID string) (*EvidenceTarget, error) {
	tt := strings.ToLower(strings.TrimSpace(targetType))
	tid := strings.TrimSpace(targetID)
	if tid == "" {
		return nil, errors.New("vulnhub: targetId is required")
	}
	var path string
	switch tt {
	case "vuln":
		path = vulnPath(tid, "")
	case "chain":
		path = "/chains/" + url.PathEscape(tid)
	default:
		return nil, fmt.Errorf("vulnhub: targetType must be vuln or chain")
	}
	var out EvidenceTarget
	if err := c.getJSON(ctx, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
