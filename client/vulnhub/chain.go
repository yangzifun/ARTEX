package vulnhub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Chain status values from the platform's CHAIN_STATUSES enum. The platform
// enforces the allowed transitions (draft→validated→delivered→archived, with
// validated/delivered→archived); ARTEX validates membership and forwards the
// transition so the platform's error codes stay authoritative.
const (
	ChainStatusDraft     = "draft"
	ChainStatusValidated = "validated"
	ChainStatusDelivered = "delivered"
	ChainStatusArchived  = "archived"
)

// ChainStatuses returns the platform's chain status enum in display order.
func ChainStatuses() []string {
	return []string{ChainStatusDraft, ChainStatusValidated, ChainStatusDelivered, ChainStatusArchived}
}

// ValidChainStatus reports whether s is one of the platform's chain statuses.
func ValidChainStatus(s string) bool {
	switch strings.TrimSpace(s) {
	case ChainStatusDraft, ChainStatusValidated, ChainStatusDelivered, ChainStatusArchived:
		return true
	}
	return false
}

// ValidChainOrigin reports whether s is a valid list `origin` filter value.
func ValidChainOrigin(s string) bool {
	switch strings.TrimSpace(s) {
	case "ai_infer", "human":
		return true
	}
	return false
}

// ValidHypothesisState reports whether s is a valid list `hypothesisState`
// filter value.
func ValidHypothesisState(s string) bool {
	switch strings.TrimSpace(s) {
	case "pending_verify", "validated", "refuted":
		return true
	}
	return false
}

// ChainStepDetail is the read-side step shape. It extends the create-side
// ChainStep subset with the platform's ATT&CK annotations and resolved
// vuln/asset/evidence objects so detail views do not silently drop fields.
type ChainStepDetail struct {
	ChainStep
	ID              string            `json:"id,omitempty"`
	AttackTactic    string            `json:"attackTactic,omitempty"`
	AttackTechnique string            `json:"attackTechnique,omitempty"`
	Evidences       []json.RawMessage `json:"evidences,omitempty"`
	Vuln            json.RawMessage   `json:"vuln,omitempty"`
	Asset           json.RawMessage   `json:"asset,omitempty"`
	AssetSource     string            `json:"assetSource,omitempty"`
}

// ChainDetail is the full attack-chain view returned by the platform's
// GET/PATCH /chains/{id}, POST /chains/{id}/status and list endpoints.
//
// Unlike the minimal Chain summary returned by PushChain, ChainDetail carries
// projectId (ARTEX uses it to verify the owning project is inside the
// configured allowlist) plus the content fields and steps.
type ChainDetail struct {
	ID                   string            `json:"id"`
	Code                 string            `json:"code"`
	Name                 string            `json:"name"`
	ProjectID            string            `json:"projectId"`
	ProjectCode          string            `json:"projectCode,omitempty"`
	DisplayCode          string            `json:"displayCode,omitempty"`
	Goal                 string            `json:"goal,omitempty"`
	EntryPoint           string            `json:"entryPoint,omitempty"`
	Prerequisites        string            `json:"prerequisites,omitempty"`
	Impact               string            `json:"impact,omitempty"`
	Description          string            `json:"description,omitempty"`
	Severity             string            `json:"severity,omitempty"`
	Status               string            `json:"status,omitempty"`
	Tags                 []string          `json:"tags,omitempty"`
	ExternalID           string            `json:"externalId,omitempty"`
	Dedup                string            `json:"dedup,omitempty"`
	Idempotent           bool              `json:"idempotent,omitempty"`
	KeyCommand           string            `json:"keyCommand,omitempty"`
	KeyResult            string            `json:"keyResult,omitempty"`
	JudgmentBasis        string            `json:"judgmentBasis,omitempty"`
	Origin               string            `json:"origin,omitempty"`
	AiInfer              bool              `json:"aiInfer,omitempty"`
	HypothesisState      string            `json:"hypothesisState,omitempty"`
	HypothesisConfidence *float64          `json:"hypothesisConfidence,omitempty"`
	Steps                []ChainStepDetail `json:"steps,omitempty"`
	Evidences            []json.RawMessage `json:"evidences,omitempty"`
	Unchanged            bool              `json:"unchanged,omitempty"`
	CreatedAt            string            `json:"createdAt,omitempty"`
	UpdatedAt            string            `json:"updatedAt,omitempty"`
	DiscoveredAt         string            `json:"discoveredAt,omitempty"`
}

// ChainList is the paginated envelope from GET /projects/{projectId}/chains.
// The platform spells the page-size field `pageSize`.
type ChainList struct {
	Items    []ChainDetail `json:"items"`
	Total    int           `json:"total"`
	Page     int           `json:"page"`
	PageSize int           `json:"pageSize"`
}

// ChainListFilter narrows a project chain listing. Status is the platform's
// comma-separated status filter (e.g. "draft,validated").
type ChainListFilter struct {
	Page            int
	PageSize        int
	Status          string
	Q               string
	Origin          string
	HypothesisState string
}

// UpdateChainInput mirrors the platform's UpdateChainDto. Only chain-level
// fields are accepted: steps are intentionally absent (the platform PATCH
// endpoint does not update them) and status must go through
// UpdateChainStatus / POST /chains/{id}/status.
//
// Fields are pointers so an omitted field is distinguished from an explicit
// empty value: nil leaves the field untouched, a pointer to "" (or an empty
// Tags slice) clears it, matching the platform DTO's presence semantics.
type UpdateChainInput struct {
	Name          *string   `json:"name,omitempty"`
	Goal          *string   `json:"goal,omitempty"`
	EntryPoint    *string   `json:"entryPoint,omitempty"`
	Prerequisites *string   `json:"prerequisites,omitempty"`
	Impact        *string   `json:"impact,omitempty"`
	Description   *string   `json:"description,omitempty"`
	Severity      *string   `json:"severity,omitempty"`
	Tags          *[]string `json:"tags,omitempty"`
	ExternalID    *string   `json:"externalId,omitempty"`
	KeyCommand    *string   `json:"keyCommand,omitempty"`
	KeyResult     *string   `json:"keyResult,omitempty"`
	JudgmentBasis *string   `json:"judgmentBasis,omitempty"`
}

// IsEmpty reports whether no update field is set.
func (in UpdateChainInput) IsEmpty() bool {
	return in.Name == nil && in.Goal == nil && in.EntryPoint == nil &&
		in.Prerequisites == nil && in.Impact == nil && in.Description == nil &&
		in.Severity == nil && in.Tags == nil && in.ExternalID == nil &&
		in.KeyCommand == nil && in.KeyResult == nil && in.JudgmentBasis == nil
}

// ChainStatusInput mirrors UpdateChainStatusDto.
type ChainStatusInput struct {
	Status string `json:"status"`
	Note   string `json:"note,omitempty"`
}

// ChainValidationResult mirrors the platform's POST
// /projects/{projectId}/chains/validate dry-run response.
type ChainValidationResult struct {
	Valid            bool      `json:"valid"`
	OK               *bool     `json:"ok,omitempty"`
	Missing          []Missing `json:"missing"`
	Warnings         []string  `json:"warnings"`
	RequiredElements []string  `json:"requiredElements"`
}

// Passed reports whether the dry-run accepted the payload. It accepts either
// `valid` (current chain endpoint) or `ok` (older generic validate envelope).
func (r *ChainValidationResult) Passed() bool {
	if r == nil {
		return false
	}
	if r.OK != nil {
		return *r.OK
	}
	return r.Valid
}

func chainPath(chainID, suffix string) string {
	return "/chains/" + url.PathEscape(strings.TrimSpace(chainID)) + suffix
}

func requireChainID(chainID string) (string, error) {
	id := strings.TrimSpace(chainID)
	if id == "" {
		return "", fmt.Errorf("vulnhub: chainId is required")
	}
	return id, nil
}

// ListChains lists attack chains of one project. It calls the project-scoped
// GET /projects/{projectId}/chains route so the platform enforces the project
// boundary on the server side as well.
func (c *Client) ListChains(ctx context.Context, projectID string, f ChainListFilter) (*ChainList, error) {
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
	if s := strings.TrimSpace(f.Status); s != "" {
		q.Set("status", s)
	}
	if s := strings.TrimSpace(f.Q); s != "" {
		q.Set("q", s)
	}
	if s := strings.TrimSpace(f.Origin); s != "" {
		q.Set("origin", s)
	}
	if s := strings.TrimSpace(f.HypothesisState); s != "" {
		q.Set("hypothesisState", s)
	}
	var out ChainList
	if err := c.getJSON(ctx, projectPath(projectID, "/chains"), q, &out); err != nil {
		return nil, err
	}
	if out.Items == nil {
		out.Items = []ChainDetail{}
	}
	return &out, nil
}

// GetChain fetches one attack chain (full detail, including projectId and
// steps). It calls GET /chains/{id}.
func (c *Client) GetChain(ctx context.Context, chainID string) (*ChainDetail, error) {
	id, err := requireChainID(chainID)
	if err != nil {
		return nil, err
	}
	var out ChainDetail
	if err := c.getJSON(ctx, chainPath(id, ""), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateChain patches the chain-level fields accepted by the platform's
// UpdateChainDto (PATCH /chains/{id}). It is idempotent: retrying the same
// patch cannot create a second record.
func (c *Client) UpdateChain(ctx context.Context, chainID string, in UpdateChainInput, opts ...CallOption) (*ChainDetail, error) {
	id, err := requireChainID(chainID)
	if err != nil {
		return nil, err
	}
	var out ChainDetail
	if err := c.writeJSON(ctx, http.MethodPatch, chainPath(id, ""), in, &out, true, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateChainStatus posts one status transition (POST /chains/{id}/status).
// Same-value transitions are idempotent on the platform (unchanged=true); a
// real transition is safe to retry because re-posting the same target status
// becomes a same-value no-op.
func (c *Client) UpdateChainStatus(ctx context.Context, chainID string, in ChainStatusInput, opts ...CallOption) (*ChainDetail, error) {
	id, err := requireChainID(chainID)
	if err != nil {
		return nil, err
	}
	var out ChainDetail
	if err := c.writeJSON(ctx, http.MethodPost, chainPath(id, "/status"), in, &out, true, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// ValidateChain runs the platform's chain completeness dry-run (POST
// /projects/{projectId}/chains/validate). It is read-only (no record is
// created) and returns the friendly missing[]/warnings[] report.
func (c *Client) ValidateChain(ctx context.Context, projectID string, in PushChainInput, opts ...CallOption) (*ChainValidationResult, error) {
	if err := requireProject(projectID); err != nil {
		return nil, err
	}
	var out ChainValidationResult
	if err := c.writeJSON(ctx, http.MethodPost, projectPath(projectID, "/chains/validate"), in, &out, true, opts...); err != nil {
		return nil, err
	}
	if out.Missing == nil {
		out.Missing = []Missing{}
	}
	if out.Warnings == nil {
		out.Warnings = []string{}
	}
	return &out, nil
}
