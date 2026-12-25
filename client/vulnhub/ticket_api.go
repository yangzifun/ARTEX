package vulnhub

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
)

func ticketPath(ticketID, suffix string) string {
	return "/report-tickets/" + url.PathEscape(strings.TrimSpace(ticketID)) + suffix
}

// ListTicketsFiltered lists report tickets with the full query surface
// (projectId/status/targetType/sourceType/q/page/pageSize/includeClosed/...).
// Empty fields are omitted so the platform defaults apply.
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
