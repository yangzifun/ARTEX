package vulnhub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

func projectPath(projectID, suffix string) string {
	return "/projects/" + url.PathEscape(strings.TrimSpace(projectID)) + suffix
}

func vulnPath(vulnID, suffix string) string {
	return "/vulns/" + url.PathEscape(strings.TrimSpace(vulnID)) + suffix
}

// ValidateVuln performs the platform's dry-run completeness check. It is a
// read-only call (no record is created).
func (c *Client) ValidateVuln(ctx context.Context, projectID string, in PushVulnInput, opts ...CallOption) (*ValidationResult, error) {
	var out ValidationResult
	if err := c.writeJSON(ctx, http.MethodPost, projectPath(projectID, "/vulns/validate"), in, &out, true, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// PushVuln creates a vulnerability or upserts the existing record matched by
// externalId. It is safe to retry: the platform is idempotent on externalId.
func (c *Client) PushVuln(ctx context.Context, projectID string, in PushVulnInput, opts ...CallOption) (*Vuln, error) {
	var out Vuln
	if err := c.writeJSON(ctx, http.MethodPost, projectPath(projectID, "/vulns"), in, &out, true, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// UploadEvidence uploads one file through JSON base64. The platform computes
// sha256 and deduplicates by (projectId, sha256).
func (c *Client) UploadEvidence(ctx context.Context, projectID string, in EvidenceUpload, opts ...CallOption) (*Evidence, error) {
	if len(in.Content) == 0 {
		return nil, errors.New("vulnhub: evidence content is empty")
	}
	kind := strings.TrimSpace(in.Kind)
	if kind == "" {
		kind = "file"
	}
	filename := strings.TrimSpace(in.Filename)
	if filename == "" {
		filename = "evidence.bin"
	}
	body := struct {
		Filename string `json:"filename"`
		MIME     string `json:"mime,omitempty"`
		Base64   string `json:"base64"`
		Caption  string `json:"caption,omitempty"`
		Kind     string `json:"kind,omitempty"`
	}{
		Filename: filename,
		MIME:     strings.TrimSpace(in.MIME),
		Base64:   base64.StdEncoding.EncodeToString(in.Content),
		Caption:  strings.TrimSpace(in.Caption),
		Kind:     kind,
	}
	var out Evidence
	if err := c.writeJSON(ctx, http.MethodPost, projectPath(projectID, "/evidences"), body, &out, true, opts...); err != nil {
		return nil, err
	}
	if out.ID == "" {
		return nil, errors.New("vulnhub: evidence upload returned no id")
	}
	return &out, nil
}

// GetVuln fetches one vulnerability.
func (c *Client) GetVuln(ctx context.Context, vulnID string) (*Vuln, error) {
	var out Vuln
	if err := c.getJSON(ctx, vulnPath(vulnID, ""), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListVulns lists vulnerabilities in a project.
func (c *Client) ListVulns(ctx context.Context, projectID string, f ListVulnsFilter) (*VulnList, error) {
	q := url.Values{}
	if f.Page > 0 {
		q.Set("page", strconv.Itoa(f.Page))
	}
	if f.PageSize > 0 {
		q.Set("pageSize", strconv.Itoa(f.PageSize))
	}
	if f.FlowState != "" {
		q.Set("flowState", f.FlowState)
	}
	if f.Severity != "" {
		q.Set("severity", f.Severity)
	}
	if f.Status != "" {
		q.Set("status", f.Status)
	}
	if f.Q != "" {
		q.Set("q", f.Q)
	}
	var out VulnList
	if err := c.getJSON(ctx, projectPath(projectID, "/vulns"), q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetProject fetches project metadata including status/phase.
func (c *Client) GetProject(ctx context.Context, projectID string) (*Project, error) {
	var out Project
	if err := c.getJSON(ctx, projectPath(projectID, ""), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Heartbeat is implemented in heartbeat.go: it posts to the platform's
// dedicated ARTEX center endpoint (POST /artex/heartbeat) instead of probing
// a project.

// Status verifies the credential and returns a synthetic ARTEX actor.
//
// The platform's GET /auth/me is JWT-only ("仅登录用户可访问") and rejects
// service keys with 401. The dedicated ARTEX endpoint is POST /artex/heartbeat:
// it both authenticates the key and returns the owning client identity, so
// Status uses it and maps clientId/clientName into the Actor shape. This keeps
// the settings-page "测试连接" action working with vh_at_ keys.
func (c *Client) Status(ctx context.Context) (*Actor, error) {
	res, err := c.HeartbeatWithOptions(ctx, HeartbeatOptions{})
	if err != nil {
		return nil, err
	}
	return &Actor{
		Type:     "artex",
		UserID:   res.ClientID,
		Username: res.ClientID,
		Name:     res.ClientName,
	}, nil
}

// PushChain creates or updates an attack chain (idempotent on externalId).
func (c *Client) PushChain(ctx context.Context, projectID string, in PushChainInput, opts ...CallOption) (*Chain, error) {
	var out Chain
	if err := c.writeJSON(ctx, http.MethodPost, projectPath(projectID, "/chains"), in, &out, true, opts...); err != nil {
		return nil, err
	}
	return &out, nil
}

// PushVulnBulkAsync enqueues a bulk vulnerability submission (≤2000 rows per
// request; the server chunks into 100-row jobs). batchKey makes the submit
// idempotent. The call is retried because the server deduplicates by batchKey.
func (c *Client) PushVulnBulkAsync(ctx context.Context, projectID string, in BulkAsyncInput) (*Job, error) {
	var out Job
	if err := c.writeJSON(ctx, http.MethodPost, projectPath(projectID, "/vulns/bulk-async"), in, &out, true); err != nil {
		return nil, err
	}
	if out.JobID == "" {
		return nil, errors.New("vulnhub: bulk-async returned no jobId")
	}
	return &out, nil
}

// GetJob returns the current state of a bulk-async job.
func (c *Client) GetJob(ctx context.Context, projectID, jobID string) (*Job, error) {
	var out Job
	if err := c.getJSON(ctx, projectPath(projectID, "/vulns/bulk-async/"+url.PathEscape(strings.TrimSpace(jobID))), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RetryJob retries failed rows of a bulk-async job. It is not retried
// automatically: callers may safely call it again explicitly (breakpoint
// resume semantics are implemented by the platform).
func (c *Client) RetryJob(ctx context.Context, projectID, jobID string) (*Job, error) {
	var out Job
	if err := c.writeJSON(ctx, http.MethodPost, projectPath(projectID, "/vulns/bulk-async/"+url.PathEscape(strings.TrimSpace(jobID))+"/retry"), map[string]any{}, &out, false); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListRetestPending lists vulnerabilities in the project's retest queue.
func (c *Client) ListRetestPending(ctx context.Context, projectID string) (*VulnList, error) {
	return c.ListVulns(ctx, projectID, ListVulnsFilter{Page: 1, PageSize: 200, FlowState: "retest_pending"})
}

// GetInitialSnapshot fetches the frozen initial-test snapshot of a vuln. It
// returns ErrNotFound when the platform has no snapshot (HTTP 404) so callers
// can fall back to the live vulnerability detail.
func (c *Client) GetInitialSnapshot(ctx context.Context, vulnID string) (json.RawMessage, error) {
	raw, err := c.do(ctx, http.MethodGet, vulnPath(vulnID, "/initial-snapshot"), nil, nil, true)
	if err != nil {
		if IsStatus(err, http.StatusNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return json.RawMessage(raw), nil
}

// ListRetests lists prior retest rounds of a vulnerability.
func (c *Client) ListRetests(ctx context.Context, vulnID string) ([]Retest, error) {
	var out struct {
		Items []Retest `json:"items"`
	}
	if err := c.getJSON(ctx, vulnPath(vulnID, "/retests"), nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// PushRetest records one retest round. It is sent exactly once: the server
// allocates the round number and a blind retry could open a second round.
func (c *Client) PushRetest(ctx context.Context, vulnID string, in PushRetestInput) (*PushRetestResult, error) {
	var out PushRetestResult
	if err := c.writeJSON(ctx, http.MethodPost, vulnPath(vulnID, "/retests"), in, &out, false); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListTickets lists report tickets, optionally filtered by project and
// statuses (comma separated, e.g. "open,answered").
func (c *Client) ListTickets(ctx context.Context, projectID, statuses string) (*TicketList, error) {
	q := url.Values{}
	if projectID != "" {
		q.Set("projectId", projectID)
	}
	if statuses == "" {
		statuses = "open,answered"
	}
	q.Set("status", statuses)
	var out TicketList
	if err := c.getJSON(ctx, "/report-tickets", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetTicket fetches one report ticket.
func (c *Client) GetTicket(ctx context.Context, ticketID string) (*Ticket, error) {
	var out Ticket
	if err := c.getJSON(ctx, "/report-tickets/"+url.PathEscape(strings.TrimSpace(ticketID)), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CallbackTicket supplies missing material through the ticket callback. This
// is the only valid supplementation path for an active ticket; send exactly
// once (no automatic retry) and surface TICKET_CALLBACK_MISSING to the caller.
func (c *Client) CallbackTicket(ctx context.Context, ticketID string, in TicketCallbackInput) (json.RawMessage, error) {
	var out json.RawMessage
	if err := c.writeJSON(ctx, http.MethodPost, "/report-tickets/"+url.PathEscape(strings.TrimSpace(ticketID))+"/callback", in, &out, false); err != nil {
		return nil, err
	}
	return out, nil
}

// ErrNotFound is returned by snapshot fetches when the platform has no record.
var ErrNotFound = errors.New("vulnhub: not found")

// IsNotFound reports whether err is a platform 404.
func IsNotFound(err error) bool {
	return errors.Is(err, ErrNotFound) || IsStatus(err, http.StatusNotFound)
}

// Ensure fmt is used in this file's helper below.
func requireProject(projectID string) error {
	if strings.TrimSpace(projectID) == "" {
		return fmt.Errorf("vulnhub: projectId is required")
	}
	return nil
}
