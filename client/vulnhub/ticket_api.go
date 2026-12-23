package vulnhub

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

func ticketPath(ticketID, suffix string) string {
	return "/report-tickets/" + url.PathEscape(strings.TrimSpace(ticketID)) + suffix
}

// ListTicketsFiltered lists report tickets with the full query surface
// (projectId/status/targetType/sourceType/q/page/pageSize/includeClosed/...).
// The original ListTickets(ctx, projectID, statuses) in api.go is unchanged for
// existing callers. Empty fields are omitted so the platform defaults apply.
func (c *Client) ListTicketsFiltered(ctx context.Context, f TicketListFilter) (*TicketList, error) {
	q := url.Values{}
	if p := strings.TrimSpace(f.ProjectID); p != "" {
		q.Set("projectId", p)
	}
	if s := strings.TrimSpace(f.Status); s != "" {
		q.Set("status", s)
	}
	if t := strings.TrimSpace(f.TargetType); t != "" {
		q.Set("targetType", t)
	}
	if s := strings.TrimSpace(f.SourceType); s != "" {
		q.Set("sourceType", s)
	}
	if s := strings.TrimSpace(f.Q); s != "" {
		q.Set("q", s)
	}
	if f.Page > 0 {
		q.Set("page", strconv.Itoa(f.Page))
	}
	if f.PageSize > 0 {
		q.Set("pageSize", strconv.Itoa(f.PageSize))
	}
	if f.IncludeClosed {
		q.Set("includeClosed", "true")
	}
	if f.IncludeInAudit {
		q.Set("includeInAudit", "true")
	}
	if a := strings.TrimSpace(f.AssigneeID); a != "" {
		q.Set("assigneeId", a)
	}
	var out TicketList
	if err := c.getJSON(ctx, "/report-tickets", q, &out); err != nil {
		return nil, err
	}
	if out.Items == nil {
		out.Items = []Ticket{}
	}
	return &out, nil
}

// GetTicketDetail fetches one report ticket with its detail-only blocks
// (contentSnapshot.auditItem.missing[], related, isRetestTicket, latestRetest).
func (c *Client) GetTicketDetail(ctx context.Context, ticketID string) (*TicketDetail, error) {
	id := strings.TrimSpace(ticketID)
	if id == "" {
		return nil, errors.New("vulnhub: ticket id is required")
	}
	var out TicketDetail
	if err := c.getJSON(ctx, ticketPath(id, ""), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ReplyTicket posts an author reply to a report ticket. public replies are
// mirrored to the target's review by the platform; internal ones stay
// internal. It is not retried automatically: a blind retry would duplicate the
// reply.
func (c *Client) ReplyTicket(ctx context.Context, ticketID, body, visibility string) (*TicketReplyResult, error) {
	id := strings.TrimSpace(ticketID)
	if id == "" {
		return nil, errors.New("vulnhub: ticket id is required")
	}
	if strings.TrimSpace(body) == "" {
		return nil, errors.New("vulnhub: reply body is required")
	}
	if utf8.RuneCountInString(body) > TicketReplyMax {
		return nil, fmt.Errorf("vulnhub: reply body exceeds %d characters", TicketReplyMax)
	}
	vis := strings.ToLower(strings.TrimSpace(visibility))
	if vis != "public" && vis != "internal" {
		return nil, errors.New("vulnhub: visibility must be public or internal")
	}
	var out TicketReplyResult
	in := struct {
		Body       string `json:"body"`
		Visibility string `json:"visibility"`
	}{Body: body, Visibility: vis}
	if err := c.writeJSON(ctx, http.MethodPost, ticketPath(id, "/replies"), in, &out, false); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateTicketStatus patches a report ticket's status (open/answered/closed).
// It is idempotent, so a transient failure may be retried safely.
func (c *Client) UpdateTicketStatus(ctx context.Context, ticketID, status string) (*TicketStatusResult, error) {
	id := strings.TrimSpace(ticketID)
	if id == "" {
		return nil, errors.New("vulnhub: ticket id is required")
	}
	st := strings.ToLower(strings.TrimSpace(status))
	switch st {
	case "open", "answered", "closed":
	default:
		return nil, errors.New("vulnhub: status must be open, answered or closed")
	}
	var out TicketStatusResult
	if err := c.writeJSON(ctx, http.MethodPatch, ticketPath(id, ""), map[string]any{"status": st}, &out, true); err != nil {
		return nil, err
	}
	return &out, nil
}
