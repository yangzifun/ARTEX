package vulnhub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// MaxSignedEvidenceURLs is the platform's per-request batch cap for
// POST /evidences/signed-url (paths + evidenceIds combined).
const MaxSignedEvidenceURLs = 200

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

// SignedEvidenceURLInput is the POST /evidences/signed-url body. Paths and
// EvidenceIDs may be supplied separately or together (combined cap 200).
type SignedEvidenceURLInput struct {
	Paths       []string `json:"paths,omitempty"`
	EvidenceIDs []string `json:"evidenceIds,omitempty"`
}

// SignedEvidenceURL is one signed file item returned by the platform.
type SignedEvidenceURL struct {
	Path        string `json:"path"`
	URL         string `json:"url"`
	RelativeURL string `json:"relativeUrl,omitempty"`
	ExpiresAt   string `json:"expiresAt"`
	EvidenceID  string `json:"evidenceId,omitempty"`
}

// SignedEvidenceURLResult is the platform response envelope for signed URLs.
type SignedEvidenceURLResult struct {
	Items []SignedEvidenceURL `json:"items"`
}

// AttachEvidenceInput is the body for attaching an existing evidence item to a
// vulnerability (POST /vulns/:id/evidences) or attack chain
// (POST /chains/:id/evidences). SortOrder is only sent for vulnerabilities.
type AttachEvidenceInput struct {
	EvidenceID string `json:"evidenceId"`
	SortOrder  *int   `json:"sortOrder,omitempty"`
}

// UpdateEvidenceInput is the PATCH /evidences/:id body. Only the caption can
// be changed; the file itself is immutable.
type UpdateEvidenceInput struct {
	Caption *string `json:"caption,omitempty"`
}

// EvidenceTarget is the minimal project-ownership projection of a vuln or
// chain. Evidence is project-scoped, so callers resolve the target's project
// before listing or attaching evidence.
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

// SignedEvidenceURLs exchanges evidence paths / ids for short-lived signed
// download URLs (POST /evidences/signed-url). Unknown paths and ids are
// ignored by the platform; callers can still match items by path/evidenceId.
func (c *Client) SignedEvidenceURLs(ctx context.Context, in SignedEvidenceURLInput) (*SignedEvidenceURLResult, error) {
	total := len(in.Paths) + len(in.EvidenceIDs)
	if total == 0 {
		return nil, errors.New("vulnhub: paths or evidenceIds is required")
	}
	if total > MaxSignedEvidenceURLs {
		return nil, fmt.Errorf("vulnhub: paths and evidenceIds combined must not exceed %d", MaxSignedEvidenceURLs)
	}
	var out SignedEvidenceURLResult
	if err := c.writeJSON(ctx, http.MethodPost, "/evidences/signed-url", in, &out, true); err != nil {
		return nil, err
	}
	if out.Items == nil {
		out.Items = []SignedEvidenceURL{}
	}
	return &out, nil
}

// AttachEvidence links an existing evidence item to a vulnerability or chain
// and returns the platform's raw response. Vuln attach responds with the
// evidence view (plus vulnId/sortOrder/linked); chain attach responds with the
// updated chain detail. Both are idempotent upserts, so the call is retried on
// transient failures.
func (c *Client) AttachEvidence(ctx context.Context, targetType, targetID string, in AttachEvidenceInput) (json.RawMessage, error) {
	tt := strings.ToLower(strings.TrimSpace(targetType))
	tid := strings.TrimSpace(targetID)
	eid := strings.TrimSpace(in.EvidenceID)
	if tid == "" {
		return nil, errors.New("vulnhub: targetId is required")
	}
	if eid == "" {
		return nil, errors.New("vulnhub: evidenceId is required")
	}
	var path string
	body := AttachEvidenceInput{EvidenceID: eid}
	switch tt {
	case "vuln":
		path = vulnPath(tid, "/evidences")
		body.SortOrder = in.SortOrder
	case "chain":
		path = "/chains/" + url.PathEscape(tid) + "/evidences"
	default:
		return nil, fmt.Errorf("vulnhub: targetType must be vuln or chain")
	}
	var out json.RawMessage
	if err := c.writeJSON(ctx, http.MethodPost, path, body, &out, true); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateEvidence changes an evidence item's caption
// (PATCH /evidences/:id). File content, filename and kind are immutable.
func (c *Client) UpdateEvidence(ctx context.Context, evidenceID string, in UpdateEvidenceInput) (*EvidenceDetail, error) {
	id := strings.TrimSpace(evidenceID)
	if id == "" {
		return nil, errors.New("vulnhub: evidenceId is required")
	}
	var out EvidenceDetail
	if err := c.writeJSON(ctx, http.MethodPatch, evidencePath(id, ""), in, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetEvidenceTarget resolves the owning project of a vulnerability or chain
// (GET /vulns/:id or GET /chains/:id). It uses a distinct method name from the
// chain SDK surface (GetChain/ChainDetail) so both can coexist; callers use it
// to enforce the local project allowlist before evidence list/attach calls.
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
