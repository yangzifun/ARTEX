package vulnhub

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const (
	// The platform caps target pages at 200 and asset pages at 500. Requesting
	// the maximum minimizes round-trips for large projects.
	scopeTargetsPageSize = 200
	scopeAssetsPageSize  = 500
	// Defensive bound against a misbehaving server that never reports a total
	// or keeps returning full pages; 1000 pages covers 200k targets / 500k
	// assets, far beyond a realistic authorized scope.
	scopeMaxPages = 1000
)

// ProjectTarget is one network-relevant row from GET /projects/{id}/targets.
// The platform target kinds are system, ip, cidr, domain, org and repo; only
// ip/cidr/domain carry a network scope value (system/org/repo are descriptive
// and are skipped by LoadProjectScope).
type ProjectTarget struct {
	ID        string `json:"id"`
	ProjectID string `json:"projectId,omitempty"`
	Kind      string `json:"kind"`
	Value     string `json:"value,omitempty"`
	Name      string `json:"name,omitempty"`
}

// Asset is one row from GET /projects/{id}/assets. Value is the asset's
// canonical value (a domain, IP, URL, ...), Hostname may carry the resolved
// host name and URL/ExternalURL an absolute URL for URL-ish assets.
type Asset struct {
	ID          string `json:"id"`
	ProjectID   string `json:"projectId,omitempty"`
	Kind        string `json:"kind"`
	Value       string `json:"value,omitempty"`
	Name        string `json:"name,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	URL         string `json:"url,omitempty"`
	ExternalURL string `json:"externalUrl,omitempty"`
}

// scopePage is the paginated envelope returned by the project targets and
// assets list endpoints: {items,total,page,pageSize} (plus additive fields that
// are ignored here).
type scopePage[T any] struct {
	Items    []T `json:"items"`
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"pageSize"`
}

// listProjectScopePages fetches every page of a project-scoped list endpoint.
// It relies on the server-reported total when present and falls back to a
// short-page heuristic when the total is missing. Every request is a plain
// idempotent GET, so the client's normal retry policy applies.
func listProjectScopePages[T any](ctx context.Context, c *Client, projectID, suffix string, pageSize int) ([]T, error) {
	if err := requireProject(projectID); err != nil {
		return nil, err
	}
	out := make([]T, 0)
	for page := 1; page <= scopeMaxPages; page++ {
		// Pace every scope page request. A project can have a dozen target pages
		// and the loader walks all projects sequentially; without this pause the
		// whole load reaches VulnHub as a >40 req/s burst, which triggers its
		// SafeLine "access too fast" human-verification challenge (HTTP 468).
		if c.scopeRequestInterval > 0 {
			if err := c.sleep(ctx, c.scopeRequestInterval); err != nil {
				return nil, fmt.Errorf("vulnhub: list %s page %d: %w", strings.TrimPrefix(suffix, "/"), page, err)
			}
		}
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("pageSize", strconv.Itoa(pageSize))
		var env scopePage[T]
		if err := c.getJSON(ctx, projectPath(projectID, suffix), q, &env); err != nil {
			return nil, fmt.Errorf("vulnhub: list %s page %d: %w", strings.TrimPrefix(suffix, "/"), page, err)
		}
		out = append(out, env.Items...)
		if len(env.Items) == 0 {
			break
		}
		if env.Total > 0 {
			if len(out) >= env.Total {
				break
			}
			continue
		}
		// No total reported: a short page ends the listing.
		effective := env.PageSize
		if effective <= 0 {
			effective = pageSize
		}
		if len(env.Items) < effective {
			break
		}
	}
	return out, nil
}

// ListProjectTargets returns every target of a project (GET
// /projects/{id}/targets?pageSize=200), following pagination until total is
// reached or the server returns an empty/short page.
func (c *Client) ListProjectTargets(ctx context.Context, projectID string) ([]ProjectTarget, error) {
	return listProjectScopePages[ProjectTarget](ctx, c, projectID, "/targets", scopeTargetsPageSize)
}

// ListAssets returns every asset of a project (GET
// /projects/{id}/assets?pageSize=500), following pagination until total is
// reached or the server returns an empty/short page.
func (c *Client) ListAssets(ctx context.Context, projectID string) ([]Asset, error) {
	return listProjectScopePages[Asset](ctx, c, projectID, "/assets", scopeAssetsPageSize)
}

// LoadProjectScope loads the authorized network scope for all project IDs and
// flattens it into target tokens suitable for guard.NewTargetPolicy:
//
//   - targets with kind ip, cidr or domain contribute their Value;
//     system, org and repo targets are descriptive and skipped;
//   - assets contribute their Value, Hostname and URL/ExternalURL. Values that
//     are not network targets (display names, free text) are ignored later by
//     the policy parser.
//
// Results are deduplicated case-insensitively while preserving order. Any
// paging error aborts the load (callers keep the previous policy / fail
// closed); a partial scope is never silently installed.
func (c *Client) LoadProjectScope(ctx context.Context, projectIDs []string) ([]string, error) {
	out := make([]string, 0)
	seen := make(map[string]struct{})
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		key := strings.ToLower(s)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}

	seenProject := make(map[string]struct{}, len(projectIDs))
	for _, rawID := range projectIDs {
		projectID := strings.TrimSpace(rawID)
		if projectID == "" {
			continue
		}
		if _, ok := seenProject[projectID]; ok {
			continue
		}
		seenProject[projectID] = struct{}{}

		targets, err := c.ListProjectTargets(ctx, projectID)
		if err != nil {
			return nil, fmt.Errorf("vulnhub: load scope for project %s targets: %w", projectID, err)
		}
		for _, t := range targets {
			switch strings.ToLower(strings.TrimSpace(t.Kind)) {
			case "ip", "cidr", "domain":
				add(t.Value)
			}
		}

		assets, err := c.ListAssets(ctx, projectID)
		if err != nil {
			return nil, fmt.Errorf("vulnhub: load scope for project %s assets: %w", projectID, err)
		}
		for _, a := range assets {
			add(a.Value)
			add(a.Hostname)
			add(a.URL)
			add(a.ExternalURL)
		}
	}
	return out, nil
}
