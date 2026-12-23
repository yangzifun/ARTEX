package vulnhub

import (
	"bytes"
	"encoding/json"
	"strings"
)

// MissingList is a []Missing decoded from a ticket content snapshot. It also
// accepts legacy string[] missing items (see ShapeMissing). A nil MissingList
// means the snapshot carried no missing[] array at all; an empty non-nil list
// means missing[] was present but empty.
type MissingList []Missing

// UnmarshalJSON tolerantly parses the missing[] array (structured objects or
// legacy strings). Non-array values (including null) leave the list nil.
func (l *MissingList) UnmarshalJSON(data []byte) error {
	items := ShapeMissing(json.RawMessage(data))
	if items == nil {
		*l = nil
		return nil
	}
	*l = MissingList(items)
	return nil
}

// TicketListFilter narrows GET /report-tickets. Zero values are omitted; an
// empty Status leaves the platform's default (open,answered) untouched.
type TicketListFilter struct {
	ProjectID      string
	Status         string // comma-separated: open,answered,closed
	TargetType     string // vuln | chain | general
	SourceType     string // report | audit | audit_assign | report_gate | vuln
	Q              string
	Page           int
	PageSize       int
	IncludeClosed  bool
	IncludeInAudit bool
	AssigneeID     string
}

// TicketReplyResult is the platform receipt of POST /report-tickets/:id/replies.
type TicketReplyResult struct {
	ID         string `json:"id"`
	TicketID   string `json:"ticketId"`
	No         string `json:"no"`
	Status     string `json:"status"`
	Visibility string `json:"visibility"`
	ReviewID   string `json:"reviewId,omitempty"`
}

// TicketStatusResult is the platform receipt of PATCH /report-tickets/:id.
type TicketStatusResult struct {
	ID       string `json:"id"`
	No       string `json:"no"`
	Status   string `json:"status"`
	Changed  bool   `json:"changed"`
	ClosedAt string `json:"closedAt,omitempty"`
}

// TicketMessage is one author-visible reply/visitor message of a ticket thread.
type TicketMessage struct {
	ID           string `json:"id"`
	AuthorKind   string `json:"authorKind"`
	AuthorUserID string `json:"authorUserId,omitempty"`
	AuthorName   string `json:"authorName,omitempty"`
	AuthorRole   string `json:"authorRole,omitempty"`
	Body         string `json:"body"`
	Visibility   string `json:"visibility"`
	CreatedAt    string `json:"createdAt"`
}

// TicketEvent is one aggregated processing-timeline event (callback, status,
// assign, ...) returned in the ticket detail.
type TicketEvent struct {
	ID        string `json:"id"`
	Action    string `json:"action"`
	Kind      string `json:"kind"`
	ActorName string `json:"actorName"`
	Summary   string `json:"summary"`
	CreatedAt string `json:"createdAt"`
}

// TicketAuditItem is the audit block embedded in contentSnapshot.auditItem (or
// related.auditItem). Missing is the callback coverage gate input; when the
// related block is the degraded {missing:true} marker, Missing stays nil.
type TicketAuditItem struct {
	ID          string          `json:"id,omitempty"`
	Status      string          `json:"status,omitempty"`
	Cycle       int             `json:"cycle,omitempty"`
	AuditAction string          `json:"auditAction,omitempty"`
	FixStatus   string          `json:"fixStatus,omitempty"`
	RetestRound json.RawMessage `json:"retestRound,omitempty"`
	TargetType  string          `json:"targetType,omitempty"`
	TargetCode  string          `json:"targetCode,omitempty"`
	TargetTitle string          `json:"targetTitle,omitempty"`
	Missing     MissingList     `json:"missing,omitempty"`
	Payload     json.RawMessage `json:"payload,omitempty"`
}

// TicketFixStatus is the fixStatus block embedded in the content snapshot
// (auditAction=retest marks a retest ticket).
type TicketFixStatus struct {
	AuditAction string `json:"auditAction,omitempty"`
	FixStatus   string `json:"fixStatus,omitempty"`
}

// TicketContentSnapshot is the frozen content snapshot block returned by the
// ticket detail (P0 additive). Only fields consumed by ARTEX are declared;
// target/report/gate remain raw JSON for callers that need them.
type TicketContentSnapshot struct {
	AuditItem *TicketAuditItem `json:"auditItem"`
	FixStatus *TicketFixStatus `json:"fixStatus"`
	Target    json.RawMessage  `json:"target,omitempty"`
	Report    json.RawMessage  `json:"report,omitempty"`
	Gate      json.RawMessage  `json:"gate,omitempty"`
	Retests   json.RawMessage  `json:"retests,omitempty"`
	Project   json.RawMessage  `json:"project,omitempty"`
}

// TicketRelated is the additive related block of the ticket detail: owning
// project, linked audit item (may carry missing[] on older platform builds),
// target vuln/chain (raw) and per-block degraded errors.
type TicketRelated struct {
	AuditItem *TicketAuditItem `json:"auditItem"`
	Target    json.RawMessage  `json:"target,omitempty"`
	Project   json.RawMessage  `json:"project,omitempty"`
	Errors    json.RawMessage  `json:"errors,omitempty"`
}

// TicketDetail is the subset of GET /report-tickets/:id ARTEX consumes. It is
// additive over Ticket (list fields) and keeps contentSnapshot/related as typed
// blocks so the callback gate can read missing[] without a second fetch.
type TicketDetail struct {
	Ticket
	Content         string                 `json:"content,omitempty"`
	Messages        []TicketMessage        `json:"messages,omitempty"`
	Events          []TicketEvent          `json:"events,omitempty"`
	ContentSnapshot *TicketContentSnapshot `json:"contentSnapshot"`
	Related         *TicketRelated         `json:"related"`
	Provenance      string                 `json:"provenance,omitempty"`
	IsRetestTicket  bool                   `json:"isRetestTicket,omitempty"`
	LatestRetest    json.RawMessage        `json:"latestRetest,omitempty"`
	// Missing is an additive top-level fallback (older/defensive responses may
	// put missing[] at the detail root). The platform shape is
	// contentSnapshot.auditItem.missing[] / related.auditItem.missing[].
	Missing         MissingList     `json:"missing,omitempty"`
	DeletionRequest json.RawMessage `json:"deletionRequest,omitempty"`
}

// ExtractMissing returns the ticket's missing[] items for the callback coverage
// gate, in the platform/TSF order: contentSnapshot.auditItem.missing, then
// related.auditItem.missing (fallback), then a top-level missing[] fallback.
// The bool is false when none of those carried a missing[] array ("no local
// gate" → the body is allowed through to the platform gate).
func (d *TicketDetail) ExtractMissing() (MissingList, bool) {
	if d == nil {
		return nil, false
	}
	if d.ContentSnapshot != nil && d.ContentSnapshot.AuditItem != nil && d.ContentSnapshot.AuditItem.Missing != nil {
		return d.ContentSnapshot.AuditItem.Missing, true
	}
	if d.Related != nil && d.Related.AuditItem != nil && d.Related.AuditItem.Missing != nil {
		return d.Related.AuditItem.Missing, true
	}
	if d.Missing != nil {
		return d.Missing, true
	}
	return nil, false
}

// IsRetest reports whether this ticket is a retest ticket (vuln target
// only): the v1.38 isRetestTicket flag, or snapshot/related auditAction=retest,
// or a linked retest round. Mirrors VulnHub's isRetestCallbackTicket.
func (d *TicketDetail) IsRetest() bool {
	if d == nil || strings.ToLower(strings.TrimSpace(d.TargetType)) != "vuln" {
		return false
	}
	if d.IsRetestTicket {
		return true
	}
	if d.ContentSnapshot != nil {
		if d.ContentSnapshot.AuditItem != nil && strings.EqualFold(strings.TrimSpace(d.ContentSnapshot.AuditItem.AuditAction), "retest") {
			return true
		}
		if d.ContentSnapshot.FixStatus != nil && strings.EqualFold(strings.TrimSpace(d.ContentSnapshot.FixStatus.AuditAction), "retest") {
			return true
		}
	}
	if d.Related != nil && d.Related.AuditItem != nil {
		if auditItemMarksRetest(d.Related.AuditItem) {
			return true
		}
	}
	return false
}

// auditItemMarksRetest mirrors VulnHub's isRetestCallbackTicket probe for one
// linked audit item: auditAction=retest or a retest round in its payload.
func auditItemMarksRetest(ai *TicketAuditItem) bool {
	if ai == nil {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(ai.AuditAction), "retest") {
		return true
	}
	if auditItemRetestRound(ai) >= 1 {
		return true
	}
	payload := bytes.TrimSpace(ai.Payload)
	if len(payload) == 0 || payload[0] != '{' {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return false
	}
	var action string
	if json.Unmarshal(m["auditAction"], &action) == nil &&
		strings.EqualFold(strings.TrimSpace(action), "retest") {
		return true
	}
	return false
}

func auditItemRetestRound(ai *TicketAuditItem) int {
	if ai == nil {
		return 0
	}
	// Top-level retestRound (if the platform/fixture exposes it).
	if n := jsonInt(ai.RetestRound); n >= 1 {
		return n
	}
	payload := bytes.TrimSpace(ai.Payload)
	if len(payload) == 0 || payload[0] != '{' {
		return 0
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return 0
	}
	for _, key := range []string{"fixRetestRound", "retestRound"} {
		if n := jsonInt(m[key]); n >= 1 {
			return n
		}
	}
	return 0
}

func jsonInt(raw json.RawMessage) int {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return 0
	}
	var n int
	if json.Unmarshal(t, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(t, &s) == nil {
		s = strings.TrimSpace(s)
		n = 0
		for _, r := range s {
			if r < '0' || r > '9' {
				return 0
			}
			n = n*10 + int(r-'0')
		}
		return n
	}
	return 0
}
