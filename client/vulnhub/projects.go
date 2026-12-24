package vulnhub

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
)

const (
	// listProjectsPageSize is the page size used by ListProjects. The platform
	// caps pageSize at 200, so 100 is always accepted and keeps each response
	// small enough for the settings picker.
	listProjectsPageSize = 100
	// listProjectsMaxPages is a defensive bound against a misbehaving server
	// that never reports a total or ignores the page parameter. 50 pages cover
	// 5,000 projects, far beyond a single ARTEX deployment's authorized set.
	listProjectsMaxPages = 50
)

// projectListPage is the paginated envelope returned by GET /projects:
// {items,total,page,pageSize}. Extra project fields are ignored here.
type projectListPage struct {
	Items    []Project `json:"items"`
	Total    int       `json:"total"`
	Page     int       `json:"page"`
	PageSize int       `json:"pageSize"`
}

// ListProjects returns every project visible to the configured credential,
// following the platform pagination (GET /projects?pageSize=100&page=N).
//
// It relies on the server-reported total when present and falls back to a
// short-page heuristic when the total is missing. An empty page also ends the
// listing, and 50 pages is a hard upper bound. The platform order is kept as-is.
// The call is a plain idempotent GET, so the client's usual retry policy
// applies; upstream errors are returned as *APIError (possibly wrapped).
func (c *Client) ListProjects(ctx context.Context) ([]Project, error) {
	out := make([]Project, 0)
	for page := 1; page <= listProjectsMaxPages; page++ {
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("pageSize", strconv.Itoa(listProjectsPageSize))
		var env projectListPage
		if err := c.getJSON(ctx, "/projects", q, &env); err != nil {
			return nil, fmt.Errorf("vulnhub: list projects page %d: %w", page, err)
		}
		if len(env.Items) == 0 {
			break
		}
		out = append(out, env.Items...)
		if env.Total > 0 {
			if len(out) >= env.Total {
				break
			}
			continue
		}
		// No total reported: a short page ends the listing.
		effective := env.PageSize
		if effective <= 0 {
			effective = listProjectsPageSize
		}
		if len(env.Items) < effective {
			break
		}
	}
	return out, nil
}
