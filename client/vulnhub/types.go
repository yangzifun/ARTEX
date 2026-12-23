package vulnhub

import "encoding/json"

// Missing is one missing submission element, matching the platform's
// {key,label,hint} shape. Level/Required are additive fields used by ticket
// content snapshots' missing[] items (shapeMissingItems); older validation
// responses omit them and Required stays nil ("unknown" → treated required).
type Missing struct {
	Key      string `json:"key"`
	Label    string `json:"label"`
	Level    string `json:"level,omitempty"`
	Required *bool  `json:"required,omitempty"`
	Hint     string `json:"hint,omitempty"`
}

// VulnTestCase mirrors VulnTestCaseDto.
type VulnTestCase struct {
	Order    int    `json:"order,omitempty"`
	Name     string `json:"name,omitempty"`
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	Note     string `json:"note,omitempty"`
}

// PushVulnInput is the create/upsert body for POST /projects/:id/vulns.
//
// Verification is deliberately absent: the platform no longer persists it.
// The local ARTEX classification is sent only in the X-ARTEX-Verification
// header (see WithVerification).
type PushVulnInput struct {
	Title        string         `json:"title"`
	Severity     string         `json:"severity,omitempty"`
	Location     string         `json:"location,omitempty"`
	VulnType     string         `json:"vulnType,omitempty"`
	Description  string         `json:"description,omitempty"`
	Impact       string         `json:"impact,omitempty"`
	Reproduction string         `json:"reproduction,omitempty"`
	Remediation  string         `json:"remediation,omitempty"`
	POC          string         `json:"pocCode,omitempty"`
	AccessProof  string         `json:"accessProof,omitempty"`
	TestCases    []VulnTestCase `json:"testCases,omitempty"`
	ExternalID   string         `json:"externalId,omitempty"`
	EvidenceIDs  []string       `json:"evidenceIds,omitempty"`
	Tags         []string       `json:"tags,omitempty"`
	CWE          string         `json:"cwe,omitempty"`
	CVE          string         `json:"cve,omitempty"`
	AssetIDs     []string       `json:"assetIds,omitempty"`
	DiscoveredAt string         `json:"discoveredAt,omitempty"`
}

// Vuln is the subset of a platform vulnerability view ARTEX consumes.
type Vuln struct {
	ID         string `json:"id"`
	Code       string `json:"code"`
	Title      string `json:"title"`
	Severity   string `json:"severity"`
	Location   string `json:"location"`
	ExternalID string `json:"externalId"`
	VulnType   string `json:"vulnType"`
	Status     string `json:"status"`
	FlowState  string `json:"flowState"`
	Dedup      string `json:"dedup"`
	Idempotent bool   `json:"idempotent"`
}

// ValidationResult mirrors POST /projects/:id/vulns/validate.
type ValidationResult struct {
	OK                  *bool     `json:"ok"`
	Valid               *bool     `json:"valid"`
	Missing             []Missing `json:"missing"`
	Warnings            []string  `json:"warnings"`
	DuplicateExternalID string    `json:"duplicateExternalId"`
	RequiredElements    []string  `json:"requiredElements"`
}

// Passed reports whether the dry-run accepted the payload.
func (r *ValidationResult) Passed() bool {
	if r == nil {
		return false
	}
	if r.Valid != nil {
		return *r.Valid
	}
	if r.OK != nil {
		return *r.OK
	}
	return len(r.Missing) == 0
}

// EvidenceUpload is the logical evidence input. Content is encoded as base64
// by the client; the platform computes sha256 itself.
type EvidenceUpload struct {
	Filename string
	MIME     string
	Caption  string
	Kind     string // screenshot | http | file
	Content  []byte
}

// Evidence is the subset of the upload response ARTEX consumes.
type Evidence struct {
	ID        string `json:"id"`
	SHA256    string `json:"sha256"`
	Kind      string `json:"kind"`
	Filename  string `json:"filename"`
	ProjectID string `json:"projectId"`
}

// Project is the subset of GET /projects/:id ARTEX needs.
type Project struct {
	ID           string `json:"id"`
	Code         string `json:"code"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	ProjectPhase string `json:"projectPhase"`
}

// Phase returns the most specific known project phase.
func (p *Project) Phase() string {
	if p == nil {
		return ""
	}
	if p.ProjectPhase != "" {
		return p.ProjectPhase
	}
	return p.Status
}

// VulnList is the paginated list envelope from GET /projects/:id/vulns.
type VulnList struct {
	Items    []Vuln `json:"items"`
	Total    int    `json:"total"`
	Page     int    `json:"page"`
	PageSize int    `json:"pageSize"`
}

// ListVulnsFilter narrows a project vulnerability listing.
type ListVulnsFilter struct {
	Page      int
	PageSize  int
	FlowState string
	Severity  string
	Status    string
	Q         string
}

// ChainStep mirrors ChainStepDto. Only fields used by ARTEX are declared;
// extra platform fields can be added without breaking callers.
type ChainStep struct {
	Order           int      `json:"order,omitempty"`
	Title           string   `json:"title,omitempty"`
	Detail          string   `json:"detail,omitempty"`
	VulnID          string   `json:"vulnId,omitempty"`
	AssetID         string   `json:"assetId,omitempty"`
	EvidenceIDs     []string `json:"evidenceIds,omitempty"`
	RequestPacket   string   `json:"requestPacket,omitempty"`
	ResponsePacket  string   `json:"responsePacket,omitempty"`
	PrivilegeChange string   `json:"privilegeChange,omitempty"`
	Verification    string   `json:"verification,omitempty"`
}

// PushChainInput mirrors the current CreateChainDto.
type PushChainInput struct {
	Name          string      `json:"name"`
	Goal          string      `json:"goal"`
	EntryPoint    string      `json:"entryPoint"`
	Prerequisites string      `json:"prerequisites,omitempty"`
	Impact        string      `json:"impact,omitempty"`
	Description   string      `json:"description,omitempty"`
	Severity      string      `json:"severity,omitempty"`
	Tags          []string    `json:"tags,omitempty"`
	ExternalID    string      `json:"externalId,omitempty"`
	KeyCommand    string      `json:"keyCommand,omitempty"`
	KeyResult     string      `json:"keyResult,omitempty"`
	JudgmentBasis string      `json:"judgmentBasis,omitempty"`
	Steps         []ChainStep `json:"steps,omitempty"`
}

// Chain is the subset of a chain response ARTEX consumes.
type Chain struct {
	ID         string `json:"id"`
	Code       string `json:"code"`
	Name       string `json:"name"`
	ExternalID string `json:"externalId"`
	Dedup      string `json:"dedup"`
	Idempotent bool   `json:"idempotent"`
}

// BulkAsyncInput is the POST /projects/:id/vulns/bulk-async body.
type BulkAsyncInput struct {
	Vulns    []PushVulnInput `json:"vulns"`
	BatchKey string          `json:"batchKey,omitempty"`
	Options  map[string]any  `json:"options,omitempty"`
}

// Job is the subset of a bulk-async job returned by create/status.
type Job struct {
	JobID     string          `json:"jobId"`
	Status    string          `json:"status"`
	Progress  json.RawMessage `json:"progress,omitempty"`
	Stage     string          `json:"stage,omitempty"`
	Kind      string          `json:"kind,omitempty"`
	BatchKey  string          `json:"batchKey,omitempty"`
	Received  int             `json:"received,omitempty"`
	DedupHit  bool            `json:"dedupHit,omitempty"`
	Processed json.RawMessage `json:"processed,omitempty"`
	Results   []BulkResult    `json:"results,omitempty"`
	Error     string          `json:"error,omitempty"`
}

// BulkResult is one per-row result of a bulk job.
type BulkResult struct {
	Index      int    `json:"index,omitempty"`
	ExternalID string `json:"externalId,omitempty"`
	ID         string `json:"id,omitempty"`
	Code       string `json:"code,omitempty"`
	Dedup      string `json:"dedup,omitempty"`
	Error      string `json:"error,omitempty"`
}

// RetestEvidence mirrors RetestEvidenceDto.
type RetestEvidence struct {
	EvidenceID string `json:"evidenceId"`
	Role       string `json:"role,omitempty"` // existence | fix | other
}

// PushRetestInput mirrors CreateRetestDto. vulnStatus/isFixed intentionally
// have no omitempty: D100 requires explicit null for "unverifiable".
type PushRetestInput struct {
	Result     string           `json:"result"`
	VulnStatus *string          `json:"vulnStatus"`
	IsFixed    *bool            `json:"isFixed"`
	Summary    string           `json:"summary,omitempty"`
	Notes      string           `json:"notes,omitempty"`
	Method     string           `json:"method,omitempty"`
	Evidences  []RetestEvidence `json:"evidences,omitempty"`
	TestCases  []VulnTestCase   `json:"testCases,omitempty"`
	POC        string           `json:"pocCode,omitempty"`
	// RetestDate (ISO date) and RetesterID are optional platform metadata. The
	// platform defaults them to the current time / current actor when empty.
	RetestDate string `json:"retestDate,omitempty"`
	RetesterID string `json:"retesterId,omitempty"`
}

// PushRetestResult is the subset of POST /vulns/:id/retests ARTEX consumes.
type PushRetestResult struct {
	RetestID   string  `json:"retestId"`
	Round      int     `json:"round"`
	VulnStatus *string `json:"vulnStatus"`
	IsFixed    *bool   `json:"isFixed"`
}

// Retest is one row of GET /vulns/:id/retests.
type Retest struct {
	ID         string `json:"id"`
	VulnID     string `json:"vulnId"`
	Round      int    `json:"round"`
	Result     string `json:"result"`
	VulnStatus string `json:"vulnStatus"`
	Summary    string `json:"summary"`
	Notes      string `json:"notes"`
	CreatedAt  string `json:"createdAt"`
}

// Ticket is the subset of a report ticket ARTEX consumes. The detail/list
// fields are additive; older callers only read the original subset.
type Ticket struct {
	ID           string `json:"id"`
	No           string `json:"no"`
	Status       string `json:"status"`
	SourceType   string `json:"sourceType"`
	TargetType   string `json:"targetType"`
	TargetID     string `json:"targetId"`
	TargetCode   string `json:"targetCode"`
	TargetTitle  string `json:"targetTitle"`
	Title        string `json:"title,omitempty"`
	ProjectID    string `json:"projectId"`
	ProjectCode  string `json:"projectCode,omitempty"`
	ProjectName  string `json:"projectName,omitempty"`
	ReportID     string `json:"reportId,omitempty"`
	Cycle        int    `json:"cycle,omitempty"`
	AssigneeID   string `json:"assigneeId,omitempty"`
	AssigneeName string `json:"assigneeName,omitempty"`
	MessageCount int    `json:"messageCount,omitempty"`
	CreatedAt    string `json:"createdAt,omitempty"`
	UpdatedAt    string `json:"updatedAt,omitempty"`
	ClosedAt     string `json:"closedAt,omitempty"`
}

// TicketList is the envelope from GET /report-tickets.
type TicketList struct {
	Items    []Ticket     `json:"items"`
	Total    int          `json:"total"`
	Page     int          `json:"page,omitempty"`
	PageSize int          `json:"pageSize,omitempty"`
	Stats    *TicketStats `json:"stats,omitempty"`
}

// TicketStats mirrors the platform's ticket counters (same visibility scope as
// the list). A nil Stats pointer means the platform did not provide counters.
type TicketStats struct {
	Open     int `json:"open"`
	Answered int `json:"answered"`
	Closed   int `json:"closed"`
	Total    int `json:"total"`
}

// TicketCallbackInput mirrors CreateTicketCallbackDto.
//
// Retest is kept as raw JSON because the callback's `retest` member is a
// partial object (a callback may edit the latest round without `result`, and
// must not gain explicit null vulnStatus/isFixed fields). Callers can pass an
// already-encoded object; BuildTicketCallback leaves Retest nil.
type TicketCallbackInput struct {
	TicketID            string          `json:"ticketId,omitempty"`
	VerificationSummary string          `json:"verificationSummary,omitempty"`
	Fields              map[string]any  `json:"fields,omitempty"`
	TestCases           []VulnTestCase  `json:"testCases,omitempty"`
	EvidenceIDs         []string        `json:"evidenceIds,omitempty"`
	Retest              json.RawMessage `json:"retest,omitempty"`
}

// Actor is the small status object returned by Status().
type Actor struct {
	Type     string   `json:"type"`
	UserID   string   `json:"userId"`
	Username string   `json:"username"`
	Name     string   `json:"name"`
	Scopes   []string `json:"scopes"`
}
