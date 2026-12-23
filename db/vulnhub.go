package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// Submission states persisted in vulnhub_submissions.state.
const (
	VulnhubStateBlocked    = "blocked"
	VulnhubStateSubmitting = "submitting"
	VulnhubStateSubmitted  = "submitted"
	VulnhubStateFailed     = "failed"
	VulnhubStateConflict   = "conflict"
	VulnhubStateHalted     = "halted"
)

// Settings keys for the persisted global halt state. The key hash lets a
// rotated API key clear an old halt automatically.
const (
	settingVulnhubHaltedCode    = "vulnhub_halted_code"
	settingVulnhubHaltedMessage = "vulnhub_halted_message"
	settingVulnhubHaltedAt      = "vulnhub_halted_at"
	settingVulnhubHaltedKeyHash = "vulnhub_halted_key_hash"
)

// VulnhubSubmission is the persistent ARTEX ↔ VulnHub mapping for one finding
// and project. It is kept independently of findings so the audit trail and
// platform id survive finding deletion.
type VulnhubSubmission struct {
	ID             int64           `json:"id"`
	FindingID      int64           `json:"finding_id"`
	CaseID         int64           `json:"case_id,omitempty"`
	ProjectID      string          `json:"project_id"`
	ExternalID     string          `json:"external_id"`
	PlatformVulnID string          `json:"platform_vuln_id,omitempty"`
	PlatformCode   string          `json:"platform_code,omitempty"`
	State          string          `json:"state"`
	Verification   string          `json:"verification,omitempty"`
	Gate           json.RawMessage `json:"gate,omitempty"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	PayloadHash    string          `json:"payload_hash,omitempty"`
	Receipt        json.RawMessage `json:"receipt,omitempty"`
	Attempts       int             `json:"attempts"`
	LastErrorCode  string          `json:"last_error_code,omitempty"`
	LastError      string          `json:"last_error,omitempty"`
	SubmittedAt    *time.Time      `json:"submitted_at,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
}

// VulnhubEvent is one append-only audit row.
type VulnhubEvent struct {
	ID           int64           `json:"id"`
	SubmissionID int64           `json:"submission_id"`
	FindingID    int64           `json:"finding_id"`
	Kind         string          `json:"kind"`
	Detail       json.RawMessage `json:"detail,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
}

// VulnhubHalt is the persisted auto-submit halt state.
type VulnhubHalt struct {
	Code    string    `json:"code"`
	Message string    `json:"message"`
	At      time.Time `json:"at"`
	KeyHash string    `json:"-"`
}

// VulnhubCounts is the aggregate used by GET /api/vulnhub/status.
type VulnhubCounts struct {
	Total      int `json:"total"`
	Submitted  int `json:"submitted"`
	Blocked    int `json:"blocked"`
	Failed     int `json:"failed"`
	Conflict   int `json:"conflict"`
	Halted     int `json:"halted"`
	Submitting int `json:"submitting"`
}

const vulnhubSubmissionCols = `id, finding_id, case_id, project_id, external_id,
	platform_vuln_id, platform_code, state, verification, gate, payload, payload_hash,
	receipt, attempts, last_error_code, last_error, submitted_at, created_at, updated_at`

func scanVulnhubSubmission(row interface{ Scan(...any) error }) (*VulnhubSubmission, error) {
	s := &VulnhubSubmission{}
	var gate, payload, receipt []byte
	var submitted sql.NullTime
	err := row.Scan(&s.ID, &s.FindingID, &s.CaseID, &s.ProjectID, &s.ExternalID,
		&s.PlatformVulnID, &s.PlatformCode, &s.State, &s.Verification, &gate, &payload, &s.PayloadHash,
		&receipt, &s.Attempts, &s.LastErrorCode, &s.LastError, &submitted, &s.CreatedAt, &s.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(gate) > 0 {
		s.Gate = gate
	}
	if len(payload) > 0 {
		s.Payload = payload
	}
	if len(receipt) > 0 {
		s.Receipt = receipt
	}
	if submitted.Valid {
		t := submitted.Time
		s.SubmittedAt = &t
	}
	return s, nil
}

func validJSONOrEmpty(raw json.RawMessage) string {
	if len(raw) == 0 || !json.Valid(raw) {
		return "{}"
	}
	return string(raw)
}

// GetVulnhubSubmission returns the mapping for one finding+project, or nil.
func (d *DB) GetVulnhubSubmission(ctx context.Context, findingID int64, projectID string) (*VulnhubSubmission, error) {
	row := d.QueryRowContext(ctx, `SELECT `+vulnhubSubmissionCols+`
		FROM vulnhub_submissions WHERE finding_id=$1 AND project_id=$2`, findingID, projectID)
	return scanVulnhubSubmission(row)
}

// GetLatestVulnhubSubmission returns the most recently updated mapping for a
// finding across projects, or nil.
func (d *DB) GetLatestVulnhubSubmission(ctx context.Context, findingID int64) (*VulnhubSubmission, error) {
	row := d.QueryRowContext(ctx, `SELECT `+vulnhubSubmissionCols+`
		FROM vulnhub_submissions WHERE finding_id=$1 ORDER BY updated_at DESC, id DESC LIMIT 1`, findingID)
	return scanVulnhubSubmission(row)
}

// UpsertVulnhubSubmission inserts or replaces one finding+project mapping.
// Callers are expected to load the existing row and mutate it so platform ids,
// attempts and timestamps are not accidentally cleared.
func (d *DB) UpsertVulnhubSubmission(ctx context.Context, s *VulnhubSubmission) (*VulnhubSubmission, error) {
	if s == nil || s.FindingID <= 0 || s.ProjectID == "" || s.ExternalID == "" {
		return nil, errors.New("vulnhub submission requires finding_id, project_id and external_id")
	}
	if s.State == "" {
		s.State = VulnhubStateBlocked
	}
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO vulnhub_submissions
  (finding_id, case_id, project_id, external_id, platform_vuln_id, platform_code, state,
   verification, gate, payload, payload_hash, receipt, attempts, last_error_code, last_error, submitted_at)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10::jsonb,$11,$12::jsonb,$13,$14,$15,$16)
ON CONFLICT (finding_id, project_id) DO UPDATE SET
  case_id=EXCLUDED.case_id, external_id=EXCLUDED.external_id,
  platform_vuln_id=EXCLUDED.platform_vuln_id, platform_code=EXCLUDED.platform_code,
  state=EXCLUDED.state, verification=EXCLUDED.verification,
  gate=EXCLUDED.gate, payload=EXCLUDED.payload, payload_hash=EXCLUDED.payload_hash,
  receipt=EXCLUDED.receipt, attempts=EXCLUDED.attempts,
  last_error_code=EXCLUDED.last_error_code, last_error=EXCLUDED.last_error,
  submitted_at=EXCLUDED.submitted_at, updated_at=now()
RETURNING id`,
		s.FindingID, s.CaseID, s.ProjectID, s.ExternalID, s.PlatformVulnID, s.PlatformCode, s.State,
		s.Verification, validJSONOrEmpty(s.Gate), validJSONOrEmpty(s.Payload), s.PayloadHash,
		validJSONOrEmpty(s.Receipt), s.Attempts, s.LastErrorCode, s.LastError, s.SubmittedAt,
	).Scan(&id)
	if err != nil {
		return nil, err
	}
	s.ID = id
	return s, nil
}

// ListVulnhubSubmissions lists mappings newest-first. Empty projectID means all
// projects. limit defaults to 100 (max 500).
func (d *DB) ListVulnhubSubmissions(ctx context.Context, projectID string, limit int) ([]*VulnhubSubmission, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	var rows *sql.Rows
	var err error
	if projectID == "" {
		rows, err = d.QueryContext(ctx, `SELECT `+vulnhubSubmissionCols+`
			FROM vulnhub_submissions ORDER BY updated_at DESC, id DESC LIMIT $1`, limit)
	} else {
		rows, err = d.QueryContext(ctx, `SELECT `+vulnhubSubmissionCols+`
			FROM vulnhub_submissions WHERE project_id=$1 ORDER BY updated_at DESC, id DESC LIMIT $2`, projectID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*VulnhubSubmission{}
	for rows.Next() {
		s, err := scanVulnhubSubmission(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// AppendVulnhubEvent appends one audit event. It never deletes old events.
func (d *DB) AppendVulnhubEvent(ctx context.Context, submissionID, findingID int64, kind string, detail any) error {
	if kind == "" {
		return errors.New("vulnhub event kind is required")
	}
	raw := []byte("{}")
	switch v := detail.(type) {
	case nil:
	case json.RawMessage:
		if len(v) > 0 && json.Valid(v) {
			raw = v
		}
	default:
		if b, err := json.Marshal(v); err == nil {
			raw = b
		}
	}
	var sid any
	if submissionID > 0 {
		sid = submissionID
	}
	_, err := d.ExecContext(ctx, `INSERT INTO vulnhub_submission_events
		(submission_id, finding_id, kind, detail) VALUES ($1, $2, $3, $4::jsonb)`,
		sid, findingID, kind, string(raw))
	return err
}

// ListVulnhubEvents lists audit events for one submission (or all events for a
// finding when submissionID <= 0), newest first.
func (d *DB) ListVulnhubEvents(ctx context.Context, submissionID, findingID int64, limit int) ([]*VulnhubEvent, error) {
	if limit <= 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}
	var rows *sql.Rows
	var err error
	if submissionID > 0 {
		rows, err = d.QueryContext(ctx, `SELECT id, submission_id, finding_id, kind, detail, created_at
			FROM vulnhub_submission_events WHERE submission_id=$1 ORDER BY id DESC LIMIT $2`, submissionID, limit)
	} else {
		rows, err = d.QueryContext(ctx, `SELECT id, submission_id, finding_id, kind, detail, created_at
			FROM vulnhub_submission_events WHERE finding_id=$1 ORDER BY id DESC LIMIT $2`, findingID, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*VulnhubEvent{}
	for rows.Next() {
		e := &VulnhubEvent{}
		var sid sql.NullInt64
		var detail []byte
		if err := rows.Scan(&e.ID, &sid, &e.FindingID, &e.Kind, &detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		if sid.Valid {
			e.SubmissionID = sid.Int64
		}
		if len(detail) > 0 {
			e.Detail = detail
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetVulnhubHalt persists the global auto-submit halt state.
func (d *DB) SetVulnhubHalt(ctx context.Context, halt VulnhubHalt) error {
	if halt.Code == "" {
		return errors.New("vulnhub halt requires a code")
	}
	at := halt.At
	if at.IsZero() {
		at = time.Now()
	}
	return d.SetSettingsAtomic(ctx, map[string]string{
		settingVulnhubHaltedCode:    halt.Code,
		settingVulnhubHaltedMessage: halt.Message,
		settingVulnhubHaltedAt:      at.UTC().Format(time.RFC3339),
		settingVulnhubHaltedKeyHash: halt.KeyHash,
	})
}

// GetVulnhubHalt returns nil when no halt is stored.
func (d *DB) GetVulnhubHalt(ctx context.Context) (*VulnhubHalt, error) {
	code, ok, err := getSettingContext(ctx, d, settingVulnhubHaltedCode)
	if err != nil || !ok || code == "" {
		return nil, err
	}
	msg, _, _ := getSettingContext(ctx, d, settingVulnhubHaltedMessage)
	atRaw, _, _ := getSettingContext(ctx, d, settingVulnhubHaltedAt)
	keyHash, _, _ := getSettingContext(ctx, d, settingVulnhubHaltedKeyHash)
	h := &VulnhubHalt{Code: code, Message: msg, KeyHash: keyHash}
	if t, e := time.Parse(time.RFC3339, atRaw); e == nil {
		h.At = t
	}
	return h, nil
}

// ClearVulnhubHalt removes the persisted halt.
func (d *DB) ClearVulnhubHalt(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `DELETE FROM settings WHERE key IN ($1,$2,$3,$4)`,
		settingVulnhubHaltedCode, settingVulnhubHaltedMessage, settingVulnhubHaltedAt, settingVulnhubHaltedKeyHash)
	return err
}

// getSettingContext is the context-aware counterpart of GetSetting.
func getSettingContext(ctx context.Context, d *DB, key string) (string, bool, error) {
	var value string
	err := d.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

// VulnhubCounts aggregates submission states for the status endpoint.
func (d *DB) VulnhubCounts(ctx context.Context) (*VulnhubCounts, error) {
	rows, err := d.QueryContext(ctx, `SELECT state, count(*) FROM vulnhub_submissions GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	c := &VulnhubCounts{}
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return nil, err
		}
		c.Total += n
		switch state {
		case VulnhubStateSubmitted:
			c.Submitted += n
		case VulnhubStateBlocked:
			c.Blocked += n
		case VulnhubStateFailed:
			c.Failed += n
		case VulnhubStateConflict:
			c.Conflict += n
		case VulnhubStateHalted:
			c.Halted += n
		case VulnhubStateSubmitting:
			c.Submitting += n
		}
	}
	return c, rows.Err()
}
