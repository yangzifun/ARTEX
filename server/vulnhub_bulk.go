package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// Limits mirrored from the VulnHub bulk-async API (`batch-limits.ts` and the
// ingest body-limit middleware). One job accepts at most 2000 rows; the
// platform splits them into 100-row chunks internally. `batchKey` is capped at
// 200 characters. The read filters mirror the TSF workbench: pageSize is
// clamped to 50 and q is capped at 500 characters.
const (
	vulnhubBulkMaxItems        = 2000
	vulnhubBulkMaxBatchKeyLen  = 200
	vulnhubBulkDefaultPage     = 1
	vulnhubBulkDefaultPageSize = 20
	vulnhubBulkMaxPageSize     = 50
	vulnhubBulkMaxQLen         = 500
)

// Event kinds written to vulnhub_submission_events. Bulk requests are not tied
// to one finding (submissionID=0); per-finding events in findingIds mode use
// finding_id=id and submission_id=0 so they never collide with single-submit
// receipt events.
const (
	vulnhubBulkEventQueued      = "bulk_async_item_queued"
	vulnhubBulkEventSkipped     = "bulk_async_item_skipped"
	vulnhubBulkEventSubmitted   = "bulk_async_submitted"
	vulnhubBulkEventGateBlocked = "bulk_async_gate_blocked"
	vulnhubBulkEventRejected    = "bulk_async_rejected"
	vulnhubBulkEventFailed      = "bulk_async_failed"
	vulnhubBulkEventHalted      = "bulk_async_halted"
	vulnhubBulkEventRetry       = "bulk_async_retry_requested"
	vulnhubBulkEventRetryFailed = "bulk_async_retry_failed"
)

// vulnhubBulkAPI is the subset of *vulnhub.Client used by the bulk/job/pull
// endpoints. It is separate from vulnhubAPI so the single-submit fakes keep
// working unchanged.
type vulnhubBulkAPI interface {
	GetProject(ctx context.Context, projectID string) (*vulnhub.Project, error)
	UploadEvidence(ctx context.Context, projectID string, in vulnhub.EvidenceUpload, opts ...vulnhub.CallOption) (*vulnhub.Evidence, error)
	ListVulns(ctx context.Context, projectID string, f vulnhub.ListVulnsFilter) (*vulnhub.VulnList, error)
	GetVuln(ctx context.Context, vulnID string) (*vulnhub.Vuln, error)
	PushVulnBulkAsync(ctx context.Context, projectID string, in vulnhub.BulkAsyncInput, opts ...vulnhub.CallOption) (*vulnhub.Job, error)
	GetJob(ctx context.Context, projectID, jobID string) (*vulnhub.Job, error)
	RetryJob(ctx context.Context, projectID, jobID string) (*vulnhub.Job, error)
}

// vulnhubBulkVulnDetailAPI is the optional wider by-id read used for project
// ownership checks. *vulnhub.Client implements it (GET /vulns/:id decoded with
// projectId/project); an injected API without it falls back to GetVuln and the
// response is marked project_verified=false.
type vulnhubBulkVulnDetailAPI interface {
	GetVulnDetail(ctx context.Context, vulnID string) (*vulnhub.VulnDetail, error)
}

var (
	_ vulnhubBulkAPI           = (*vulnhub.Client)(nil)
	_ vulnhubBulkVulnDetailAPI = (*vulnhub.Client)(nil)
)

// vulnhubBulkError is the structured error surfaced by the bulk/pull handlers.
type vulnhubBulkError struct {
	Status         int
	Code           string
	Message        string
	Missing        []vulnhub.Missing
	Warnings       []string
	Details        string
	TicketID       string
	CallbackURL    string
	UpstreamStatus int
	RetryAfter     time.Duration
	Halted         bool

	// All-local-gate-failed responses carry the per-item breakdown.
	ProjectID string
	BatchKey  string
	Mode      string
	Total     int
	Sent      int
	Skipped   int
	Items     []vulnhubBulkItem

	Err error
}

func (e *vulnhubBulkError) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return e.Code
}

func (e *vulnhubBulkError) Unwrap() error { return e.Err }

func vulnhubBulkBadRequest(code, message string) *vulnhubBulkError {
	return &vulnhubBulkError{Status: http.StatusBadRequest, Code: code, Message: message}
}

// vulnhubBulkItem is the per-item summary returned by the bulk endpoint. It
// reports queued rows and locally skipped rows (never sent to the platform).
type vulnhubBulkItem struct {
	Index         int               `json:"index"`
	Kind          string            `json:"kind"` // finding | vuln
	FindingID     int64             `json:"finding_id,omitempty"`
	ExternalID    string            `json:"external_id,omitempty"`
	Title         string            `json:"title,omitempty"`
	Status        string            `json:"status"` // queued | skipped
	Code          string            `json:"code,omitempty"`
	Message       string            `json:"message,omitempty"`
	Missing       []vulnhub.Missing `json:"missing,omitempty"`
	Warnings      []string          `json:"warnings,omitempty"`
	EvidenceCount int               `json:"evidence_count,omitempty"`
}

// vulnhubBulkSubmitRequest is the POST /api/vulnhub/vulns/bulk-async body.
// findingIds and vulns may be combined; findings are processed first so item
// indexes stay in request order (findings, then explicit vulns).
type vulnhubBulkSubmitRequest struct {
	ProjectID  string                  `json:"projectId"`
	BatchKey   string                  `json:"batchKey"`
	FindingIDs []int64                 `json:"findingIds"`
	Vulns      []vulnhub.PushVulnInput `json:"vulns"`
	Options    map[string]any          `json:"options"`
}

// vulnhubBulkSubmitOutcome is the accepted job plus the per-item summary.
type vulnhubBulkSubmitOutcome struct {
	ProjectID    string
	Mode         string
	BatchKey     string
	BatchKeyAuto bool
	Job          *vulnhub.Job
	Items        []vulnhubBulkItem
	Total        int
	Sent         int
	Skipped      int
	Warnings     []string
}

// vulnhubBulkListQuery is the validated GET /api/vulnhub/vulns filter.
type vulnhubBulkListQuery struct {
	ProjectID string
	Page      int
	PageSize  int
	FlowState string
	Severity  string
	Status    string
	Q         string
}

// vulnhubBulkService implements the TSF-parity bulk submit / job / pull logic.
// Like vulnhubSubmitter it is independent of Server so unit tests can drive it
// with a fake API/store and no PostgreSQL.
type vulnhubBulkService struct {
	cfg     config.Vulnhub
	api     vulnhubBulkAPI
	store   vulnhubStore
	build   func(ctx context.Context, findingID int64) (*vulnhub.FindingView, error)
	now     func() time.Time
	keyHash string
	logf    func(format string, args ...any)
}

// vulnhubBulkFactory builds the bulk service for one request. It is the seam
// handler tests use to inject a fake-backed service; production always passes
// s.newVulnhubBulkService.
type vulnhubBulkFactory func() (*vulnhubBulkService, error)

// newVulnhubBulkService builds the production service from the same config,
// client and store the single-submission flow uses.
func (s *Server) newVulnhubBulkService() (*vulnhubBulkService, error) {
	sub, err := s.newVulnhubSubmitter()
	if err != nil {
		return nil, err
	}
	api, ok := sub.api.(vulnhubBulkAPI)
	if !ok {
		return nil, errors.New("vulnhub client does not support bulk/pull operations")
	}
	return &vulnhubBulkService{
		cfg: sub.cfg, api: api, store: sub.store, build: sub.build,
		now: sub.now, keyHash: sub.keyHash, logf: sub.logf,
	}, nil
}

func (b *vulnhubBulkService) timeNow() time.Time {
	if b != nil && b.now != nil {
		return b.now()
	}
	return time.Now()
}

func (b *vulnhubBulkService) ensureConfigured() error {
	if b == nil || !b.cfg.Configured() || b.api == nil {
		return &vulnhubBulkError{
			Status: http.StatusServiceUnavailable, Code: "VULNHUB_NOT_CONFIGURED",
			Message: "VulnHub 未配置：请设置 vulnhub.baseUrl 与 vulnhub.apiKey",
		}
	}
	return nil
}

// resolveProject reuses the submitter's requested → default → single project
// resolution and the vulnhub.projectIds allowlist check.
func (b *vulnhubBulkService) resolveProject(requested string) (string, error) {
	p, err := (&vulnhubSubmitter{cfg: b.cfg}).resolveProject(requested)
	if err != nil {
		var se *vulnhubSubmitError
		if errors.As(err, &se) {
			return "", &vulnhubBulkError{Status: se.Status, Code: se.Code, Message: se.Message, Err: err}
		}
		return "", err
	}
	return p, nil
}

// activeHalt returns the persisted halt unless it belongs to a rotated key
// (cleared best-effort, exactly like the submitter/retester).
func (b *vulnhubBulkService) activeHalt(ctx context.Context) (*db.VulnhubHalt, error) {
	if b.store == nil {
		return nil, nil
	}
	halt, err := b.store.GetVulnhubHalt(ctx)
	if err != nil {
		return nil, &vulnhubBulkError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交熔断状态失败", Err: err}
	}
	if halt == nil {
		return nil, nil
	}
	if halt.KeyHash != "" && halt.KeyHash != b.keyHash {
		_ = b.store.ClearVulnhubHalt(ctx)
		return nil, nil
	}
	return halt, nil
}

// checkWritable blocks bulk submits and job retries while the 401 halt is
// active. Reads stay available (same split as the retest orchestration).
func (b *vulnhubBulkService) checkWritable(ctx context.Context) error {
	halt, err := b.activeHalt(ctx)
	if err != nil {
		return err
	}
	if halt == nil {
		return nil
	}
	return &vulnhubBulkError{
		Status: http.StatusConflict, Code: "VULNHUB_HALTED", Halted: true,
		Message: "VulnHub 自动提交已熔断：" + halt.Code + "（" + halt.Message + "）；请轮换 API Key 或调用 POST /api/vulnhub/halt/clear 后重试",
	}
}

// appendEvent records one best-effort audit row. Audit write failures never
// change the outcome of an already executed remote write.
func (b *vulnhubBulkService) appendEvent(ctx context.Context, submissionID, findingID int64, kind string, detail any) {
	if b == nil || b.store == nil {
		return
	}
	if err := b.store.AppendVulnhubEvent(ctx, submissionID, findingID, kind, detail); err != nil && b.logf != nil {
		b.logf("[vulnhub] append event %s for finding #%d: %v", kind, findingID, err)
	}
}

// remoteError converts an upstream error into the endpoint error shape. A 401
// persists the global halt (same as the submit/retest flows) and returns 502
// with halted=true; 403/404/409/429 and 400 platform codes keep their status.
func (b *vulnhubBulkService) remoteError(ctx context.Context, err error, op string) *vulnhubBulkError {
	var ae *vulnhub.APIError
	if errors.As(err, &ae) {
		be := &vulnhubBulkError{
			Message: nonEmpty(ae.Message, http.StatusText(ae.Status)), Code: ae.Code,
			Missing: ae.Missing, Details: ae.Details, TicketID: ae.TicketID,
			CallbackURL: ae.CallbackURL, UpstreamStatus: ae.Status,
			RetryAfter: ae.RetryAfter, Err: err,
		}
		if vulnhub.IsRevoked(err) {
			code := nonEmpty(ae.Code, "ARTEX_KEY_REVOKED")
			be.Status = http.StatusBadGateway
			be.Code = code
			be.Message = "VulnHub 密钥无效或已吊销，自动提交已熔断"
			be.Halted = true
			if b.store != nil {
				if herr := b.store.SetVulnhubHalt(ctx, db.VulnhubHalt{Code: code, Message: ae.Message, At: b.timeNow(), KeyHash: b.keyHash}); herr != nil && b.logf != nil {
					b.logf("[vulnhub] persist halt after %s: %v", op, herr)
				}
			}
			b.appendEvent(ctx, 0, 0, vulnhubBulkEventHalted, map[string]any{"op": op, "code": code, "message": ae.Message})
			return be
		}
		if vulnhub.IsProjectDenied(err) {
			be.Status = http.StatusForbidden
			be.Code = nonEmpty(ae.Code, "ARTEX_PROJECT_DENIED")
			return be
		}
		switch ae.Status {
		case http.StatusBadRequest:
			be.Status = http.StatusBadRequest
			be.Code = nonEmpty(ae.Code, "VULNHUB_BAD_REQUEST")
		case http.StatusNotFound:
			be.Status = http.StatusNotFound
			be.Code = nonEmpty(ae.Code, "VULNHUB_NOT_FOUND")
		case http.StatusConflict:
			be.Status = http.StatusConflict
			be.Code = nonEmpty(ae.Code, "VULNHUB_CONFLICT")
		case http.StatusRequestEntityTooLarge:
			be.Status = http.StatusRequestEntityTooLarge
			be.Code = nonEmpty(ae.Code, "VULNHUB_BODY_TOO_LARGE")
		case http.StatusTooManyRequests:
			be.Status = http.StatusTooManyRequests
			be.Code = nonEmpty(ae.Code, "VULNHUB_RATE_LIMITED")
		default:
			be.Status = http.StatusBadGateway
			be.Code = nonEmpty(ae.Code, "VULNHUB_UPSTREAM_ERROR")
		}
		return be
	}
	return &vulnhubBulkError{
		Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
		Message: "VulnHub 请求失败: " + err.Error(), Err: err,
	}
}

// recordSubmitFailure appends the global rejection/failure audit event for a
// submit that did not produce a job. A halted error was already recorded by
// remoteError.
func (b *vulnhubBulkService) recordSubmitFailure(ctx context.Context, be *vulnhubBulkError, projectID, batchKey, mode, op string, total, sent, skipped int) {
	if be == nil || be.Halted {
		return
	}
	kind := vulnhubBulkEventFailed
	switch be.Status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound,
		http.StatusConflict, http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
		kind = vulnhubBulkEventRejected
	}
	b.appendEvent(ctx, 0, 0, kind, map[string]any{
		"op": op, "project_id": projectID, "batch_key": batchKey, "mode": mode,
		"total": total, "sent": sent, "skipped": skipped,
		"code": be.Code, "message": be.Message, "upstream_status": be.UpstreamStatus,
	})
}

// --- read side (pull / job polling) ---

// List lists one project's vulnerabilities through the SDK ListVulns call. The
// requested project falls back to vulnhub.defaultProjectId / a single
// configured project and must be inside vulnhub.projectIds.
func (b *vulnhubBulkService) List(ctx context.Context, q vulnhubBulkListQuery) (*vulnhub.VulnList, string, error) {
	if err := b.ensureConfigured(); err != nil {
		return nil, "", err
	}
	projectID, err := b.resolveProject(q.ProjectID)
	if err != nil {
		return nil, "", err
	}
	f := vulnhub.ListVulnsFilter{
		Page: q.Page, PageSize: q.PageSize,
		FlowState: q.FlowState, Severity: q.Severity, Status: q.Status, Q: q.Q,
	}
	list, lerr := b.api.ListVulns(ctx, projectID, f)
	if lerr != nil {
		return nil, "", b.remoteError(ctx, lerr, "list_vulns")
	}
	if list == nil {
		list = &vulnhub.VulnList{}
	}
	if list.Items == nil {
		list.Items = []vulnhub.Vuln{}
	}
	if list.Total < len(list.Items) {
		list.Total = len(list.Items)
	}
	return list, projectID, nil
}

// Get fetches one vulnerability and enforces project ownership when the API
// exposes the owning project (production *vulnhub.Client does, through the
// GetVulnDetail wrapper over the same GET /vulns/:id route).
//
// Ownership rules:
//   - an explicit projectId query must resolve inside the allowlist before any
//     remote call, and the vuln must belong to that project (else 404);
//   - without an explicit projectId the vuln's owning project must be inside
//     vulnhub.projectIds (else 403);
//   - a detail without an owner fails closed (403 VULN_PROJECT_UNVERIFIED).
//
// The optional GetVuln fallback (API without GetVulnDetail) cannot prove the
// owner; the handler then reports project_verified=false.
func (b *vulnhubBulkService) Get(ctx context.Context, vulnID, requestedProject string) (*vulnhub.VulnDetail, string, bool, error) {
	if err := b.ensureConfigured(); err != nil {
		return nil, "", false, err
	}
	vulnID = strings.TrimSpace(vulnID)
	if vulnID == "" {
		return nil, "", false, vulnhubBulkBadRequest("VULN_ID_REQUIRED", "vulnId is required")
	}
	requested := strings.TrimSpace(requestedProject)
	projectFilter := ""
	if requested != "" {
		p, err := b.resolveProject(requested)
		if err != nil {
			return nil, "", false, err
		}
		projectFilter = p
	}

	if dapi, ok := b.api.(vulnhubBulkVulnDetailAPI); ok {
		detail, derr := dapi.GetVulnDetail(ctx, vulnID)
		if derr != nil {
			return nil, "", false, b.remoteError(ctx, derr, "get_vuln")
		}
		if detail == nil {
			return nil, "", false, &vulnhubBulkError{Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR", Message: "VulnHub 返回了空的漏洞详情"}
		}
		owner := detail.OwnerProjectID()
		if owner == "" {
			return nil, "", false, &vulnhubBulkError{
				Status: http.StatusForbidden, Code: "VULN_PROJECT_UNVERIFIED",
				Message: "平台未返回漏洞所属项目，无法校验项目归属，已拒绝读取",
			}
		}
		if !vulnhubBulkProjectAllowed(b.cfg, owner) {
			return nil, "", false, &vulnhubBulkError{
				Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED",
				Message: "漏洞所属项目不在 vulnhub.projectIds 授权列表中",
			}
		}
		if projectFilter != "" && projectFilter != owner {
			return nil, "", false, &vulnhubBulkError{
				Status: http.StatusNotFound, Code: "VULN_NOT_FOUND",
				Message: "漏洞不属于指定项目",
			}
		}
		return detail, owner, true, nil
	}

	// Fallback for an API that only exposes GetVuln (no owning project in the
	// typed Vuln). Ownership cannot be proven here; the handler marks the
	// response project_verified=false. The production client always takes the
	// GetVulnDetail path above.
	vuln, verr := b.api.GetVuln(ctx, vulnID)
	if verr != nil {
		return nil, "", false, b.remoteError(ctx, verr, "get_vuln")
	}
	if vuln == nil {
		return nil, "", false, &vulnhubBulkError{Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR", Message: "VulnHub 返回了空的漏洞详情"}
	}
	return &vulnhub.VulnDetail{Vuln: *vuln}, projectFilter, false, nil
}

// GetJob fetches the current state of a bulk-async job. The platform route is
// project-scoped, so job ownership is verified by the platform plus the
// vulnhub.projectIds allowlist on projectId.
func (b *vulnhubBulkService) GetJob(ctx context.Context, requestedProject, jobID string) (*vulnhub.Job, string, error) {
	if err := b.ensureConfigured(); err != nil {
		return nil, "", err
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return nil, "", vulnhubBulkBadRequest("JOB_ID_REQUIRED", "jobId is required")
	}
	projectID, err := b.resolveProject(requestedProject)
	if err != nil {
		return nil, "", err
	}
	job, jerr := b.api.GetJob(ctx, projectID, jobID)
	if jerr != nil {
		return nil, "", b.remoteError(ctx, jerr, "get_job")
	}
	if job == nil {
		return nil, "", &vulnhubBulkError{Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR", Message: "VulnHub 返回了空的 job"}
	}
	if strings.TrimSpace(job.JobID) == "" {
		job.JobID = jobID
	}
	// Job results carry the platform ids: write them back into the local
	// externalId→platform_vuln_id mapping (idempotent) so the sync page counts
	// bulk submissions exactly like single ones (v19, P2-6).
	b.writeBackJobResults(ctx, projectID, job)
	return job, projectID, nil
}

// RetryJob retries failed/cancelled rows of a bulk-async job. Retry is a write:
// an active 401 halt blocks it before any remote call.
func (b *vulnhubBulkService) RetryJob(ctx context.Context, requestedProject, jobID string) (*vulnhub.Job, string, error) {
	if err := b.ensureConfigured(); err != nil {
		return nil, "", err
	}
	jobID = strings.TrimSpace(jobID)
	if jobID == "" {
		return nil, "", vulnhubBulkBadRequest("JOB_ID_REQUIRED", "jobId is required")
	}
	projectID, err := b.resolveProject(requestedProject)
	if err != nil {
		return nil, "", err
	}
	if err := b.checkWritable(ctx); err != nil {
		return nil, "", err
	}
	job, jerr := b.api.RetryJob(ctx, projectID, jobID)
	if jerr != nil {
		be := b.remoteError(ctx, jerr, "retry_job")
		if !be.Halted {
			b.appendEvent(ctx, 0, 0, vulnhubBulkEventRetryFailed, map[string]any{
				"project_id": projectID, "job_id": jobID, "code": be.Code,
				"message": be.Message, "upstream_status": be.UpstreamStatus,
			})
		}
		return nil, "", be
	}
	if job == nil {
		be := &vulnhubBulkError{Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR", Message: "VulnHub 返回了空的 job"}
		b.appendEvent(ctx, 0, 0, vulnhubBulkEventRetryFailed, map[string]any{"project_id": projectID, "job_id": jobID, "code": be.Code})
		return nil, "", be
	}
	if strings.TrimSpace(job.JobID) == "" {
		job.JobID = jobID
	}
	b.appendEvent(ctx, 0, 0, vulnhubBulkEventRetry, map[string]any{
		"project_id": projectID, "job_id": job.JobID, "status": job.Status, "batch_key": job.BatchKey,
	})
	b.writeBackJobResults(ctx, projectID, job)
	return job, projectID, nil
}

// --- bulk submit ---

type vulnhubBulkPendingFinding struct {
	itemIndex int
	findingID int64
	mapped    bool
	build     vulnhub.SubmissionBuild
	proofs    []vulnhub.Proof
}

type vulnhubBulkPendingVuln struct {
	itemIndex int
	payload   vulnhub.PushVulnInput
}

// BulkSubmit validates the batch locally, builds and gates local findings (and
// explicit payloads), then creates one VulnHub bulk-async job.
//
// Ordering is deliberate: every local build/gate check runs before the first
// remote call, so an all-invalid batch performs zero remote calls and returns
// 422 with the per-item errors. Only gate-passing items are sent; gate-failing
// items are reported as skipped. Evidence for gate-passing local findings is
// uploaded before the job (bulk-async bodies cannot carry base64 evidence);
// explicit vulns must already carry evidenceIds, which the local gate counts.
func (b *vulnhubBulkService) BulkSubmit(ctx context.Context, req *vulnhubBulkSubmitRequest) (*vulnhubBulkSubmitOutcome, error) {
	if req == nil {
		return nil, vulnhubBulkBadRequest("BAD_REQUEST", "request body is required")
	}
	if err := b.ensureConfigured(); err != nil {
		return nil, err
	}
	projectID, err := b.resolveProject(req.ProjectID)
	if err != nil {
		return nil, err
	}
	if err := b.checkWritable(ctx); err != nil {
		return nil, err
	}

	batchKey := strings.TrimSpace(req.BatchKey)
	if utf8.RuneCountInString(batchKey) > vulnhubBulkMaxBatchKeyLen {
		return nil, vulnhubBulkBadRequest("BATCH_KEY_TOO_LONG", fmt.Sprintf("batchKey 过长（≤%d 字符）", vulnhubBulkMaxBatchKeyLen))
	}
	for i, id := range req.FindingIDs {
		if id <= 0 {
			return nil, vulnhubBulkBadRequest("BAD_FINDING_ID", fmt.Sprintf("findingIds[%d] 必须是正整数", i))
		}
	}
	findingIDs, duplicates := normalizeVulnhubBulkFindingIDs(req.FindingIDs)
	totalInput := len(findingIDs) + len(req.Vulns)
	if totalInput == 0 {
		return nil, vulnhubBulkBadRequest("BULK_EMPTY", "findingIds 或 vulns 至少提供一个")
	}
	if totalInput > vulnhubBulkMaxItems {
		return nil, vulnhubBulkBadRequest("BULK_TOO_LARGE", fmt.Sprintf("单次批量最多 %d 条，当前 %d 条；请拆分为多个批次提交", vulnhubBulkMaxItems, totalInput))
	}
	mode := "findings"
	switch {
	case len(findingIDs) == 0:
		mode = "vulns"
	case len(req.Vulns) > 0:
		mode = "mixed"
	}

	var warnings []string
	if duplicates > 0 {
		warnings = append(warnings, fmt.Sprintf("已忽略 %d 个重复的 findingId", duplicates))
	}

	items := make([]vulnhubBulkItem, 0, totalInput)
	pendingFindings := make([]vulnhubBulkPendingFinding, 0, len(findingIDs))
	pendingVulns := make([]vulnhubBulkPendingVuln, 0, len(req.Vulns))

	// --- Phase 1: local build + gate for local findings (zero remote calls) ---
	for _, fid := range findingIDs {
		item := vulnhubBulkItem{Index: len(items), Kind: "finding", FindingID: fid, Status: "skipped"}
		view, berr := b.build(ctx, fid)
		if berr != nil {
			if errors.Is(berr, errVulnhubFindingNotFound) {
				item.Code = "FINDING_NOT_FOUND"
				item.Message = "finding not found"
			} else {
				item.Code = "BUILD_VIEW_FAILED"
				item.Message = "构建提交视图失败: " + berr.Error()
			}
			items = append(items, item)
			b.appendEvent(ctx, 0, fid, vulnhubBulkEventSkipped, map[string]any{
				"project_id": projectID, "code": item.Code, "message": item.Message,
			})
			continue
		}
		if view == nil {
			item.Code = "BUILD_VIEW_FAILED"
			item.Message = "构建提交视图失败: empty view"
			items = append(items, item)
			b.appendEvent(ctx, 0, fid, vulnhubBulkEventSkipped, map[string]any{
				"project_id": projectID, "code": item.Code, "message": item.Message,
			})
			continue
		}
		switch strings.ToLower(strings.TrimSpace(view.Status)) {
		case db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate:
			item.Code = "FINDING_NOT_SUBMITTABLE"
			item.Message = "该漏洞处置状态为 " + view.Status + "，不提交到峰巢"
			items = append(items, item)
			b.appendEvent(ctx, 0, fid, vulnhubBulkEventSkipped, map[string]any{
				"project_id": projectID, "code": item.Code, "message": item.Message, "finding_status": view.Status,
			})
			continue
		}

		build := vulnhub.BuildVulnSubmission(*view, vulnhub.SubmissionOptions{InstanceID: b.cfg.InstanceID})
		proofs := vulnhub.BuildProofs(*view)
		item.Title = build.Payload.Title
		item.ExternalID = build.ExternalID
		if !build.Gate.OK || len(proofs) == 0 {
			item.Code = "LOCAL_GATE_FAILED"
			item.Message = "本地提交门禁未通过"
			item.Missing = build.Gate.Missing
			if len(proofs) == 0 && len(item.Missing) == 0 {
				item.Missing = []vulnhub.Missing{{Key: "evidence", Label: "补充证据", Hint: "至少需要截图、证据文本、报告或 HTTP 流量之一"}}
			}
			item.Warnings = build.Warnings
			items = append(items, item)
			b.appendEvent(ctx, 0, fid, vulnhubBulkEventSkipped, map[string]any{
				"project_id": projectID, "code": item.Code, "message": item.Message,
				"missing": item.Missing, "warnings": item.Warnings,
			})
			continue
		}

		// Preserve the permanent externalId once first saved, exactly like the
		// single-submit flow, so bulk updates never drift identity.
		mapped := false
		if b.store != nil {
			existing, serr := b.store.GetVulnhubSubmission(ctx, fid, projectID)
			if serr != nil {
				return nil, &vulnhubBulkError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交记录失败", Err: serr}
			}
			if existing != nil && strings.TrimSpace(existing.ExternalID) != "" {
				build.ExternalID = existing.ExternalID
				build.Payload.ExternalID = existing.ExternalID
				item.ExternalID = build.ExternalID
			}
			mapped = existing != nil && strings.TrimSpace(existing.PlatformVulnID) != ""
		}

		pendingFindings = append(pendingFindings, vulnhubBulkPendingFinding{
			itemIndex: len(items), findingID: fid, mapped: mapped,
			build: build, proofs: proofs,
		})
		items = append(items, item)
	}

	// --- Phase 1b: local gate for explicit payloads (zero remote calls) ---
	for _, p := range req.Vulns {
		item := vulnhubBulkItem{
			Index: len(items), Kind: "vuln", Status: "skipped",
			ExternalID: strings.TrimSpace(p.ExternalID), Title: strings.TrimSpace(p.Title),
		}
		gate := vulnhub.GateForPayload(p, len(p.EvidenceIDs))
		if !gate.OK {
			item.Code = "LOCAL_GATE_FAILED"
			item.Message = "本地提交门禁未通过"
			item.Missing = gate.Missing
			item.Warnings = gate.Warnings
			items = append(items, item)
			continue
		}
		pendingVulns = append(pendingVulns, vulnhubBulkPendingVuln{itemIndex: len(items), payload: p})
		items = append(items, item)
	}

	queuedCount := len(pendingFindings) + len(pendingVulns)
	skippedCount := len(items) - queuedCount
	if queuedCount == 0 {
		// All items failed local build/gate: zero remote calls and a 422 with
		// the full per-item breakdown.
		detail := map[string]any{
			"project_id": projectID, "mode": mode, "batch_key": batchKey,
			"total": len(items), "sent": 0, "skipped": skippedCount,
		}
		b.appendEvent(ctx, 0, 0, vulnhubBulkEventGateBlocked, detail)
		return nil, &vulnhubBulkError{
			Status: http.StatusUnprocessableEntity, Code: "LOCAL_GATE_FAILED",
			Message: "本地提交门禁未通过：所有条目均未发送", Warnings: warnings,
			ProjectID: projectID, BatchKey: batchKey, Mode: mode,
			Total: len(items), Sent: 0, Skipped: skippedCount, Items: items,
		}
	}

	fail := func(be *vulnhubBulkError, op string) (*vulnhubBulkSubmitOutcome, error) {
		be.ProjectID = projectID
		be.Mode = mode
		if be.BatchKey == "" {
			be.BatchKey = batchKey
		}
		b.recordSubmitFailure(ctx, be, projectID, batchKey, mode, op, len(items), queuedCount, skippedCount)
		return nil, be
	}

	// --- Phase 2: project phase guard (single read, after local gate) ---
	var proj *vulnhub.Project
	proj, perr := b.api.GetProject(ctx, projectID)
	if perr != nil {
		return fail(b.remoteError(ctx, perr, "get_project"), "get_project")
	}
	phase := ""
	if proj != nil {
		phase = proj.Phase()
	}
	switch phase {
	case "first_test", "retest":
	case "":
		warnings = append(warnings, "平台未返回项目 phase，跳过阶段守卫")
	default:
		return fail(&vulnhubBulkError{
			Status: http.StatusConflict, Code: "PROJECT_TSF_LOCKED",
			Message: "项目阶段为 " + phase + "，当前不可提交",
		}, "project_phase_guard")
	}
	if phase == "retest" && b.cfg.BlockNewInRetestEnabled() && len(pendingFindings) > 0 {
		var blocked []int64
		for _, pf := range pendingFindings {
			if !pf.mapped {
				blocked = append(blocked, pf.findingID)
			}
		}
		if len(blocked) > 0 {
			be := &vulnhubBulkError{
				Status: http.StatusConflict, Code: "RETEST_NEW_VULN_FORBIDDEN",
				Message: "项目处于复测阶段，新发现禁止提交（blockNewInRetest）；已映射漏洞的补料仍可批量提交",
			}
			be.Details = fmt.Sprintf(`{"blocked_finding_ids":%s}`, int64ListJSON(blocked))
			return fail(be, "retest_guard")
		}
	}

	// --- Phase 3: upload proof evidence for gate-passing local findings ---
	for i := range pendingFindings {
		pf := &pendingFindings[i]
		payload := pf.build.Payload
		evidenceIDs := make([]string, 0, len(pf.proofs))
		for _, pr := range pf.proofs {
			ev, uerr := b.api.UploadEvidence(ctx, projectID, pr.EvidenceUpload)
			if uerr != nil {
				return fail(b.remoteError(ctx, uerr, "upload_evidence"), "upload_evidence")
			}
			if ev == nil || strings.TrimSpace(ev.ID) == "" {
				return fail(&vulnhubBulkError{
					Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
					Message: "evidence upload returned no id",
				}, "upload_evidence")
			}
			evidenceIDs = append(evidenceIDs, ev.ID)
		}
		payload.EvidenceIDs = evidenceIDs
		pf.build.Payload = payload
	}

	// Payload order follows item indexes: findings first, then explicit vulns.
	payloads := make([]vulnhub.PushVulnInput, 0, queuedCount)
	for _, pf := range pendingFindings {
		payloads = append(payloads, pf.build.Payload)
	}
	for _, pv := range pendingVulns {
		payloads = append(payloads, pv.payload)
	}
	for _, pf := range pendingFindings {
		it := &items[pf.itemIndex]
		it.Status = "queued"
		it.Title = pf.build.Payload.Title
		it.ExternalID = pf.build.ExternalID
		it.EvidenceCount = len(pf.build.Payload.EvidenceIDs)
		it.Warnings = pf.build.Warnings
	}
	for _, pv := range pendingVulns {
		it := &items[pv.itemIndex]
		it.Status = "queued"
		it.Title = pv.payload.Title
		it.ExternalID = pv.payload.ExternalID
		it.EvidenceCount = len(pv.payload.EvidenceIDs)
	}

	// Auto batchKey mirrors the TSF default: sha256(projectId|kind|sorted item
	// JSON). Identical re-submissions therefore hit the platform's batchKey
	// dedup (options.forceNew=true forces a new job).
	batchKeyAuto := false
	if batchKey == "" {
		batchKey = vulnhubBulkContentBatchKey(projectID, payloads)
		batchKeyAuto = true
	}

	// --- Phase 4: create the async job ---
	// Same monitoring header as single submission (v19, P2-6): the batch
	// label is derived from the per-finding local classifications; explicit
	// payloads passed the gate with evidenceIds and count as evidenced.
	batchVerification := vulnhubBulkBatchVerification(pendingFindings, len(pendingVulns))
	job, jerr := b.api.PushVulnBulkAsync(ctx, projectID, vulnhub.BulkAsyncInput{
		Vulns: payloads, BatchKey: batchKey, Options: req.Options,
	}, vulnhub.WithVerification(batchVerification))
	if jerr != nil {
		return fail(b.remoteError(ctx, jerr, "push_bulk_async"), "push_bulk_async")
	}
	if job == nil || strings.TrimSpace(job.JobID) == "" {
		return fail(&vulnhubBulkError{
			Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
			Message: "vulnhub: bulk-async returned no jobId",
		}, "push_bulk_async")
	}

	for _, pf := range pendingFindings {
		b.appendEvent(ctx, 0, pf.findingID, vulnhubBulkEventQueued, map[string]any{
			"project_id": projectID, "job_id": job.JobID, "batch_key": batchKey,
			"external_id": pf.build.ExternalID,
		})
	}
	b.appendEvent(ctx, 0, 0, vulnhubBulkEventSubmitted, map[string]any{
		"project_id": projectID, "mode": mode, "batch_key": batchKey,
		"batch_key_auto": batchKeyAuto, "job_id": job.JobID, "job_status": job.Status,
		"total": len(items), "sent": len(payloads), "skipped": skippedCount,
		"dedup_hit": job.DedupHit, "finding_ids": findingIDs,
	})
	// A dedup-hit or synchronously completed job may already carry results.
	b.writeBackJobResults(ctx, projectID, job)

	return &vulnhubBulkSubmitOutcome{
		ProjectID: projectID, Mode: mode, BatchKey: batchKey, BatchKeyAuto: batchKeyAuto,
		Job: job, Items: items, Total: len(items), Sent: len(payloads), Skipped: skippedCount,
		Warnings: warnings,
	}, nil
}

// normalizeVulnhubBulkFindingIDs keeps the first occurrence of each id and
// reports how many duplicates were dropped.
func normalizeVulnhubBulkFindingIDs(in []int64) ([]int64, int) {
	if len(in) == 0 {
		return nil, 0
	}
	seen := make(map[int64]bool, len(in))
	out := make([]int64, 0, len(in))
	dups := 0
	for _, id := range in {
		if seen[id] {
			dups++
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out, dups
}

// vulnhubBulkContentBatchKey derives the TSF-compatible default batchKey:
// sha256 over "<projectId>|vulns|<sorted item JSON joined by \x01>". The hex
// digest is 64 characters, well below the platform's 200-character limit.
func vulnhubBulkContentBatchKey(projectID string, payloads []vulnhub.PushVulnInput) string {
	parts := make([]string, 0, len(payloads))
	for _, p := range payloads {
		raw, err := json.Marshal(p)
		if err != nil {
			raw = []byte("{}")
		}
		parts = append(parts, string(raw))
	}
	sort.Strings(parts)
	h := sha256.New()
	h.Write([]byte(projectID))
	h.Write([]byte("|vulns|"))
	h.Write([]byte(strings.Join(parts, "\x01")))
	return hex.EncodeToString(h.Sum(nil))
}

func vulnhubBulkProjectAllowed(cfg config.Vulnhub, projectID string) bool {
	if len(cfg.ProjectIDs) == 0 {
		return true
	}
	for _, id := range cfg.ProjectIDs {
		if id == projectID {
			return true
		}
	}
	return false
}

func int64ListJSON(ids []int64) string {
	if len(ids) == 0 {
		return "[]"
	}
	raw, err := json.Marshal(ids)
	if err != nil {
		return "[]"
	}
	return string(raw)
}

// vulnhubBulkBatchVerification derives the batch-level X-ARTEX-Verification
// label: reproduced only when every row is reproduced; otherwise the
// strongest present class (evidenced > inferred > unverified).
func vulnhubBulkBatchVerification(findings []vulnhubBulkPendingFinding, explicitCount int) string {
	labels := make([]string, 0, len(findings)+explicitCount)
	for _, pf := range findings {
		labels = append(labels, pf.build.Verification)
	}
	for i := 0; i < explicitCount; i++ {
		labels = append(labels, vulnhub.VerificationEvidenced)
	}
	if len(labels) == 0 {
		return vulnhub.VerificationUnverified
	}
	allReproduced, anyEvidenced, anyInferred := true, false, false
	for _, l := range labels {
		switch l {
		case vulnhub.VerificationReproduced:
			anyEvidenced = true
		case vulnhub.VerificationEvidenced:
			anyEvidenced = true
			allReproduced = false
		case vulnhub.VerificationInferred:
			anyInferred = true
			allReproduced = false
		default:
			allReproduced = false
		}
	}
	switch {
	case allReproduced:
		return vulnhub.VerificationReproduced
	case anyEvidenced:
		return vulnhub.VerificationEvidenced
	case anyInferred:
		return vulnhub.VerificationInferred
	default:
		return vulnhub.VerificationUnverified
	}
}

// vulnhubFindingIDFromExternalID extracts the finding id from the stable
// artex:<instance>:finding:<id> identity. Non-finding externalIds (explicit
// vulns mode) return 0: they have no local finding to map.
func vulnhubFindingIDFromExternalID(externalID string) int64 {
	const marker = ":finding:"
	i := strings.LastIndex(externalID, marker)
	if i < 0 {
		return 0
	}
	n, err := strconv.ParseInt(externalID[i+len(marker):], 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// writeBackJobResults maps completed bulk rows (externalId→platform_vuln_id)
// into vulnhub_submissions so the sync page's "已提交漏洞" includes bulk
// entries. It is idempotent: a row already submitted with the same platform id
// is left untouched; existing payload/gate/verification are preserved.
// Returns the number of rows written.
func (b *vulnhubBulkService) writeBackJobResults(ctx context.Context, projectID string, job *vulnhub.Job) int {
	if b == nil || b.store == nil || job == nil || len(job.Results) == 0 {
		return 0
	}
	written := 0
	for _, res := range job.Results {
		vulnID := strings.TrimSpace(res.ID)
		extID := strings.TrimSpace(res.ExternalID)
		if vulnID == "" || extID == "" || strings.TrimSpace(res.Error) != "" {
			continue
		}
		findingID := vulnhubFindingIDFromExternalID(extID)
		if findingID <= 0 {
			continue
		}
		existing, err := b.store.GetVulnhubSubmission(ctx, findingID, projectID)
		if err != nil {
			if b.logf != nil {
				b.logf("[vulnhub] bulk writeback read mapping finding #%d: %v", findingID, err)
			}
			continue
		}
		if existing != nil && existing.State == db.VulnhubStateSubmitted && existing.PlatformVulnID == vulnID {
			continue // idempotent replay
		}
		var sub *db.VulnhubSubmission
		if existing != nil {
			cp := *existing
			sub = &cp
		} else {
			sub = &db.VulnhubSubmission{FindingID: findingID, ProjectID: projectID}
		}
		sub.ExternalID = extID
		sub.State = db.VulnhubStateSubmitted
		sub.PlatformVulnID = vulnID
		sub.PlatformCode = res.Code
		sub.LastErrorCode = ""
		sub.LastError = ""
		if sub.SubmittedAt == nil {
			ts := b.timeNow()
			sub.SubmittedAt = &ts
		}
		sub.Receipt = jsonRaw(map[string]any{
			"bulk_job_id": job.JobID, "batch_key": job.BatchKey,
			"id": res.ID, "code": res.Code, "externalId": extID, "dedup": res.Dedup,
		})
		saved, uerr := b.store.UpsertVulnhubSubmission(ctx, sub)
		if uerr != nil {
			if b.logf != nil {
				b.logf("[vulnhub] bulk writeback upsert finding #%d: %v", findingID, uerr)
			}
			continue
		}
		b.appendEvent(ctx, saved.ID, findingID, "bulk_async_result_mapped", map[string]any{
			"job_id": job.JobID, "platform_vuln_id": vulnID, "platform_code": res.Code,
			"external_id": extID, "dedup": res.Dedup,
		})
		written++
	}
	return written
}
