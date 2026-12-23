package vulnhub

import (
	"context"
	"strings"
)

// VulnProjectRef is the embedded project summary returned by the VulnHub
// vulnerability detail endpoint (GET /vulns/:id).
type VulnProjectRef struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
	Code string `json:"code,omitempty"`
}

// VulnDetail is the projection of GET /vulns/:id used by the ARTEX pull
// endpoints. It embeds the Vuln list-row subset and adds the owning project so
// callers can enforce vulnhub.projectIds on by-id reads. The platform's
// detail response carries both a top-level projectId and an embedded project
// object; either is accepted.
type VulnDetail struct {
	Vuln
	ProjectID string          `json:"projectId,omitempty"`
	Project   *VulnProjectRef `json:"project,omitempty"`
}

// OwnerProjectID returns the owning project id from projectId or the embedded
// project object. An empty result means the platform did not return an owner
// (callers that require ownership proof must fail closed).
func (d *VulnDetail) OwnerProjectID() string {
	if d == nil {
		return ""
	}
	if s := strings.TrimSpace(d.ProjectID); s != "" {
		return s
	}
	if d.Project != nil {
		return strings.TrimSpace(d.Project.ID)
	}
	return ""
}

// GetVulnDetail fetches one vulnerability with its owning project. It hits the
// same GET /vulns/:id as GetVuln; the response is decoded into the wider
// VulnDetail so project ownership can be checked before exposing the record.
func (c *Client) GetVulnDetail(ctx context.Context, vulnID string) (*VulnDetail, error) {
	var out VulnDetail
	if err := c.getJSON(ctx, vulnPath(vulnID, ""), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
