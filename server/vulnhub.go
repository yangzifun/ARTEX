package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// maxVulnhubTrafficBody caps one evidence body included in testCases. Bodies
// above this size are truncated (with a warning) so one huge upload cannot
// balloon an HTTP submission; the raw evidence store keeps the full body.
const maxVulnhubTrafficBody = 8 << 20

var errVulnhubFindingNotFound = errors.New("vulnhub: finding not found")

// vulnhubAPI is the part of *vulnhub.Client the submission flow uses. Tests
// replace it with a fake to assert gate-blocked paths perform no HTTP calls.
type vulnhubAPI interface {
	GetProject(ctx context.Context, projectID string) (*vulnhub.Project, error)
	UploadEvidence(ctx context.Context, projectID string, in vulnhub.EvidenceUpload, opts ...vulnhub.CallOption) (*vulnhub.Evidence, error)
	PushVuln(ctx context.Context, projectID string, in vulnhub.PushVulnInput, opts ...vulnhub.CallOption) (*vulnhub.Vuln, error)
	Status(ctx context.Context) (*vulnhub.Actor, error)
}

// vulnhubStore is the DB subset used by the submitter. *db.DB satisfies it.
type vulnhubStore interface {
	GetVulnhubSubmission(ctx context.Context, findingID int64, projectID string) (*db.VulnhubSubmission, error)
	UpsertVulnhubSubmission(ctx context.Context, s *db.VulnhubSubmission) (*db.VulnhubSubmission, error)
	AppendVulnhubEvent(ctx context.Context, submissionID, findingID int64, kind string, detail any) error
	SetVulnhubHalt(ctx context.Context, halt db.VulnhubHalt) error
	GetVulnhubHalt(ctx context.Context) (*db.VulnhubHalt, error)
	ClearVulnhubHalt(ctx context.Context) error
}

// vulnhubSubmitError carries the HTTP status/code the handler should surface.
type vulnhubSubmitError struct {
	Status      int
	Code        string
	Message     string
	Missing     []vulnhub.Missing
	Warnings    []string
	TicketID    string
	CallbackURL string
	Halted      bool
	Submission  *db.VulnhubSubmission
	Err         error
}

func (e *vulnhubSubmitError) Error() string {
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

func (e *vulnhubSubmitError) Unwrap() error { return e.Err }

// vulnhubOutcome is the successful result returned by Submit.
type vulnhubOutcome struct {
	Submission     *db.VulnhubSubmission
	Idempotent     bool
	Dedup          string
	Verification   string
	PlatformVulnID string
	PlatformCode   string
	Warnings       []string
}

// vulnhubSubmitter implements the manual/auto submission state machine. It is
// deliberately independent of Server so unit tests can exercise it with a fake
// API and store without PostgreSQL.
type vulnhubSubmitter struct {
	cfg     config.Vulnhub
	api     vulnhubAPI
	store   vulnhubStore
	build   func(ctx context.Context, findingID int64) (*vulnhub.FindingView, error)
	now     func() time.Time
	keyHash string
	logf    func(format string, args ...any)
	// Optional per-request platform passthrough (v19, P2-5): the submit
	// handler copies them from the request body before calling Submit.
	cvssScore   *float64
	typeDetails map[string]any
}

func (v *vulnhubSubmitter) log(format string, args ...any) {
	if v.logf != nil {
		v.logf(format, args...)
	}
}

// Submit runs the complete local-first submission flow:
//
//	build payload → local gate (zero remote writes) → resolvable project →
//	halt check → phase/D26 guard → evidence upload → push vuln → receipt.
//
// An already-submitted, unchanged finding returns the stored mapping without
// any remote call (unless force is set). force never bypasses the gate.
func (v *vulnhubSubmitter) Submit(ctx context.Context, findingID int64, requestedProject string, force bool) (*vulnhubOutcome, error) {
	now := time.Now
	if v.now != nil {
		now = v.now
	}
	if findingID <= 0 {
		return nil, &vulnhubSubmitError{Status: http.StatusBadRequest, Code: "BAD_FINDING_ID", Message: "bad finding id"}
	}
	if !v.cfg.Configured() {
		return nil, &vulnhubSubmitError{Status: http.StatusServiceUnavailable, Code: "VULNHUB_NOT_CONFIGURED", Message: "VulnHub 未配置：请设置 vulnhub.baseUrl 与 vulnhub.apiKey"}
	}
	projectID, perr := v.resolveProject(requestedProject)
	if perr != nil {
		return nil, perr
	}
	// A persisted halt stops both auto and manual submission until the key is
	// rotated (hash change) or an operator clears it.
	halt, err := v.store.GetVulnhubHalt(ctx)
	if err != nil {
		return nil, &vulnhubSubmitError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交熔断状态失败", Err: err}
	}
	if halt != nil {
		if halt.KeyHash != "" && halt.KeyHash != v.keyHash {
			_ = v.store.ClearVulnhubHalt(ctx)
		} else {
			return nil, &vulnhubSubmitError{
				Status: http.StatusConflict, Code: "VULNHUB_HALTED", Halted: true,
				Message: "VulnHub 自动提交已熔断：" + halt.Code + "（" + halt.Message + "）；请轮换 API Key 或调用 POST /api/vulnhub/halt/clear 后重试",
			}
		}
	}

	view, err := v.build(ctx, findingID)
	if err != nil {
		if errors.Is(err, errVulnhubFindingNotFound) {
			return nil, &vulnhubSubmitError{Status: http.StatusNotFound, Code: "FINDING_NOT_FOUND", Message: "finding not found", Err: err}
		}
		return nil, &vulnhubSubmitError{Status: http.StatusInternalServerError, Code: "BUILD_VIEW_FAILED", Message: "构建提交视图失败: " + err.Error(), Err: err}
	}
	switch strings.ToLower(strings.TrimSpace(view.Status)) {
	case db.FindingFalsePositive, db.FindingIgnored, db.FindingDuplicate:
		return nil, &vulnhubSubmitError{Status: http.StatusConflict, Code: "FINDING_NOT_SUBMITTABLE", Message: "该漏洞处置状态为 " + view.Status + "，不提交到峰巢"}
	}

	build := vulnhub.BuildVulnSubmission(*view, vulnhub.SubmissionOptions{InstanceID: v.cfg.InstanceID})
	proofs := vulnhub.BuildProofs(*view)
	// Per-request cvssScore/typeDetails passthrough: apply to the payload and
	// re-run the local gate so structured proofs count exactly like the
	// platform's vuln-quality gate.
	if v.cvssScore != nil || len(v.typeDetails) > 0 {
		if v.cvssScore != nil {
			build.Payload.CvssScore = v.cvssScore
			build.GateInput.CvssScore = v.cvssScore
		}
		if len(v.typeDetails) > 0 {
			build.Payload.TypeDetails = v.typeDetails
			build.GateInput.TypeDetails = v.typeDetails
		}
		build.Gate = vulnhub.EvaluateGate(build.GateInput)
		if len(view.Warnings) > 0 {
			build.Gate.Warnings = append(append([]string{}, view.Warnings...), build.Gate.Warnings...)
		}
		build.Warnings = build.Gate.Warnings
	}

	existing, err := v.store.GetVulnhubSubmission(ctx, findingID, projectID)
	if err != nil {
		return nil, &vulnhubSubmitError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交记录失败", Err: err}
	}
	// The externalId is a permanent identity once first saved. Never drift it
	// if the configured instanceId changes later.
	if existing != nil && strings.TrimSpace(existing.ExternalID) != "" {
		build.ExternalID = existing.ExternalID
		build.Payload.ExternalID = existing.ExternalID
	}
	payloadHash := vulnhub.HashSubmission(build.Payload, build.Verification, proofs)

	// Idempotent replay: same payload/proofs already accepted → no remote call.
	if !force && existing != nil && existing.State == db.VulnhubStateSubmitted &&
		existing.PlatformVulnID != "" && existing.PayloadHash == payloadHash && existing.ExternalID == build.ExternalID {
		return &vulnhubOutcome{
			Submission: existing, Idempotent: true, Verification: existing.Verification,
			Dedup: "unchanged", PlatformVulnID: existing.PlatformVulnID, PlatformCode: existing.PlatformCode,
			Warnings: build.Warnings,
		}, nil
	}

	base := v.newSubmission(existing, view, projectID, build, payloadHash)
	base.Gate = jsonRaw(build.Gate)
	base.Payload = jsonRaw(build.Payload)
	base.Verification = build.Verification
	base.PayloadHash = payloadHash
	base.LastErrorCode = ""
	base.LastError = ""

	// Local gate: zero remote writes (in fact zero remote calls) on failure.
	if !build.Gate.OK {
		base.State = db.VulnhubStateBlocked
		base.LastErrorCode = "LOCAL_GATE_FAILED"
		base.LastError = "本地提交门禁未通过"
		saved, serr := v.store.UpsertVulnhubSubmission(ctx, base)
		if serr != nil {
			return nil, &vulnhubSubmitError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "保存门禁结果失败", Err: serr}
		}
		_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "gate_failed", map[string]any{
			"missing": build.Gate.Missing, "warnings": build.Gate.Warnings, "verification": build.Verification,
		})
		return nil, &vulnhubSubmitError{
			Status: http.StatusUnprocessableEntity, Code: "LOCAL_GATE_FAILED",
			Message: "本地提交门禁未通过", Missing: build.Gate.Missing, Warnings: build.Gate.Warnings,
			Submission: saved,
		}
	}

	// Project phase is read-only and is only called after the local gate passes.
	proj, err := v.api.GetProject(ctx, projectID)
	if err != nil {
		return nil, v.handlePrePushError(ctx, base, err, "get_project")
	}
	phase := proj.Phase()
	switch phase {
	case "first_test", "retest":
	case "":
		build.Warnings = append(build.Warnings, "平台未返回项目 phase，跳过阶段守卫")
	default:
		base.State = db.VulnhubStateFailed
		base.LastErrorCode = "PROJECT_TSF_LOCKED"
		base.LastError = "项目阶段为 " + phase + "，只有 first_test/retest 可写"
		saved, _ := v.store.UpsertVulnhubSubmission(ctx, base)
		_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "phase_locked", map[string]any{"phase": phase})
		return nil, &vulnhubSubmitError{Status: http.StatusConflict, Code: "PROJECT_TSF_LOCKED", Message: "项目阶段为 " + phase + "，当前不可提交", Submission: saved}
	}
	mapped := existing != nil && existing.PlatformVulnID != ""
	if phase == "retest" && v.cfg.BlockNewInRetestEnabled() && !mapped {
		base.State = db.VulnhubStateBlocked
		base.LastErrorCode = "RETEST_NEW_VULN_FORBIDDEN"
		base.LastError = "复测阶段禁止新发现；仅允许已映射漏洞的补料/复测"
		saved, _ := v.store.UpsertVulnhubSubmission(ctx, base)
		_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "retest_new_finding_blocked", map[string]any{"phase": phase})
		return nil, &vulnhubSubmitError{Status: http.StatusConflict, Code: "RETEST_NEW_VULN_FORBIDDEN", Message: "项目处于复测阶段，新发现禁止提交（blockNewInRetest）", Submission: saved}
	}

	// Evidence must be uploaded before the vulnerability so evidenceIds≥1.
	if len(proofs) == 0 {
		return nil, &vulnhubSubmitError{Status: http.StatusUnprocessableEntity, Code: "LOCAL_GATE_FAILED", Message: "没有可上传的证明证据", Missing: []vulnhub.Missing{{Key: "evidence", Label: "补充证据", Hint: "至少需要截图、证据文本、报告或 HTTP 流量之一"}}}
	}
	evidenceIDs := make([]string, 0, len(proofs))
	for _, pr := range proofs {
		ev, uerr := v.api.UploadEvidence(ctx, projectID, pr.EvidenceUpload)
		if uerr != nil {
			return nil, v.handlePrePushError(ctx, base, uerr, "upload_evidence")
		}
		if ev == nil || ev.ID == "" {
			return nil, v.handlePrePushError(ctx, base, errors.New("evidence upload returned no id"), "upload_evidence")
		}
		evidenceIDs = append(evidenceIDs, ev.ID)
	}
	payload := build.Payload
	payload.EvidenceIDs = evidenceIDs
	base.Payload = jsonRaw(payload)
	base.State = db.VulnhubStateSubmitting
	base.Attempts++
	base.Gate = jsonRaw(build.Gate)
	saved, serr := v.store.UpsertVulnhubSubmission(ctx, base)
	if serr != nil {
		return nil, &vulnhubSubmitError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "保存提交状态失败", Err: serr}
	}
	_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "submitting", map[string]any{
		"attempt": saved.Attempts, "evidence_ids": evidenceIDs, "verification": build.Verification,
	})

	res, perr := v.api.PushVuln(ctx, projectID, payload, vulnhub.WithVerification(build.Verification))
	if perr != nil {
		return nil, v.handlePushError(ctx, saved, perr, findingID)
	}
	if res == nil {
		return nil, v.handlePushError(ctx, saved, errors.New("empty push response"), findingID)
	}
	// A non-empty response externalId must match the requested identity.
	if strings.TrimSpace(res.ExternalID) != "" && res.ExternalID != build.ExternalID {
		saved.State = db.VulnhubStateConflict
		saved.LastErrorCode = "EXTERNAL_ID_CONFLICT"
		saved.LastError = fmt.Sprintf("externalId 冲突：请求 %s，平台返回 %s", build.ExternalID, res.ExternalID)
		saved.Receipt = jsonRaw(res)
		done, uerr := v.store.UpsertVulnhubSubmission(ctx, saved)
		if uerr != nil {
			return nil, &vulnhubSubmitError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "保存冲突状态失败", Err: uerr}
		}
		_ = v.store.AppendVulnhubEvent(ctx, done.ID, findingID, "external_id_conflict", map[string]any{
			"requested": build.ExternalID, "returned": res.ExternalID, "platform_vuln_id": res.ID,
		})
		return nil, &vulnhubSubmitError{Status: http.StatusConflict, Code: "EXTERNAL_ID_CONFLICT", Message: saved.LastError, Submission: done}
	}
	if res.ID == "" {
		return nil, v.handlePushError(ctx, saved, errors.New("vuln response returned no id"), findingID)
	}
	saved.State = db.VulnhubStateSubmitted
	saved.PlatformVulnID = res.ID
	saved.PlatformCode = res.Code
	saved.LastErrorCode = ""
	saved.LastError = ""
	saved.Receipt = jsonRaw(res)
	ts := now()
	saved.SubmittedAt = &ts
	saved.Gate = jsonRaw(build.Gate)
	saved.PayloadHash = payloadHash
	saved.Verification = build.Verification
	done, serr := v.store.UpsertVulnhubSubmission(ctx, saved)
	if serr != nil {
		return nil, &vulnhubSubmitError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "保存提交回执失败", Err: serr}
	}
	_ = v.store.AppendVulnhubEvent(ctx, done.ID, findingID, "submitted", map[string]any{
		"platform_vuln_id": res.ID, "platform_code": res.Code, "idempotent": res.Idempotent,
		"dedup": res.Dedup, "external_id": build.ExternalID, "verification": build.Verification,
	})
	return &vulnhubOutcome{
		Submission: done, Idempotent: res.Idempotent, Dedup: res.Dedup, Verification: build.Verification,
		PlatformVulnID: res.ID, PlatformCode: res.Code, Warnings: build.Warnings,
	}, nil
}

func (v *vulnhubSubmitter) resolveProject(requested string) (string, error) {
	p := strings.TrimSpace(requested)
	if p == "" {
		p = strings.TrimSpace(v.cfg.DefaultProjectID)
	}
	if p == "" && len(v.cfg.ProjectIDs) == 1 {
		p = v.cfg.ProjectIDs[0]
	}
	if p == "" {
		return "", &vulnhubSubmitError{Status: http.StatusBadRequest, Code: "PROJECT_REQUIRED", Message: "requested projectId is required (set vulnhub.defaultProjectId or pass projectId)"}
	}
	if len(v.cfg.ProjectIDs) > 0 {
		ok := false
		for _, id := range v.cfg.ProjectIDs {
			if id == p {
				ok = true
				break
			}
		}
		if !ok {
			return "", &vulnhubSubmitError{Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED", Message: "项目不在 vulnhub.projectIds 授权列表中"}
		}
	}
	return p, nil
}

func (v *vulnhubSubmitter) newSubmission(existing *db.VulnhubSubmission, view *vulnhub.FindingView, projectID string, build vulnhub.SubmissionBuild, payloadHash string) *db.VulnhubSubmission {
	s := &db.VulnhubSubmission{
		FindingID: view.ID, CaseID: view.CaseID, ProjectID: projectID,
		ExternalID: build.ExternalID, State: db.VulnhubStateBlocked,
		Verification: build.Verification, PayloadHash: payloadHash,
	}
	if existing != nil {
		cp := *existing
		s = &cp
		s.FindingID = view.ID
		s.CaseID = view.CaseID
		s.ProjectID = projectID
		s.ExternalID = build.ExternalID
		s.PayloadHash = payloadHash
	}
	return s
}

func (v *vulnhubSubmitter) handlePrePushError(ctx context.Context, base *db.VulnhubSubmission, err error, stage string) error {
	var ae *vulnhub.APIError
	if errors.As(err, &ae) {
		challenge := vulnhub.IsWAFChallenge(err) || vulnhubErrorLooksLikeHTMLChallenge(err)
		base.State = db.VulnhubStateFailed
		base.LastErrorCode = ae.Code
		if challenge {
			base.LastErrorCode = vulnhub.CodeWAFChallenge
		}
		base.LastError = ae.Message
		base.Receipt = jsonRaw(map[string]any{
			"error": map[string]any{"status": ae.Status, "code": ae.Code, "message": ae.Message},
		})
		saved, _ := v.store.UpsertVulnhubSubmission(ctx, base)
		_ = v.store.AppendVulnhubEvent(ctx, saved.ID, base.FindingID, stage+"_failed", map[string]any{
			"status": ae.Status, "code": ae.Code, "message": ae.Message,
		})
		if vulnhub.IsRevoked(err) {
			_ = v.store.SetVulnhubHalt(ctx, db.VulnhubHalt{Code: nonEmpty(ae.Code, "ARTEX_KEY_REVOKED"), Message: ae.Message, At: time.Now(), KeyHash: v.keyHash})
			base.State = db.VulnhubStateHalted
			_, _ = v.store.UpsertVulnhubSubmission(ctx, base)
			_ = v.store.AppendVulnhubEvent(ctx, saved.ID, base.FindingID, "halted", map[string]any{"code": ae.Code})
			return &vulnhubSubmitError{Status: http.StatusBadGateway, Code: nonEmpty(ae.Code, "ARTEX_KEY_REVOKED"), Message: "VulnHub 密钥无效或已吊销，自动提交已熔断", Halted: true, Err: err}
		}
		if challenge {
			return &vulnhubSubmitError{Status: http.StatusBadGateway, Code: vulnhub.CodeWAFChallenge, Message: ae.Message, Err: err}
		}
		code := nonEmpty(ae.Code, "VULNHUB_UPSTREAM_ERROR")
		if vulnhub.IsProjectDenied(err) {
			return &vulnhubSubmitError{Status: http.StatusForbidden, Code: nonEmpty(ae.Code, "ARTEX_PROJECT_DENIED"), Message: ae.Message, Err: err}
		}
		if ae.Status == http.StatusConflict {
			return &vulnhubSubmitError{Status: http.StatusConflict, Code: code, Message: ae.Message, TicketID: ae.TicketID, CallbackURL: ae.CallbackURL, Err: err}
		}
		return &vulnhubSubmitError{Status: http.StatusBadGateway, Code: code, Message: ae.Message, Err: err}
	}
	base.State = db.VulnhubStateFailed
	base.LastErrorCode = "VULNHUB_UPSTREAM_ERROR"
	base.LastError = err.Error()
	saved, _ := v.store.UpsertVulnhubSubmission(ctx, base)
	_ = v.store.AppendVulnhubEvent(ctx, saved.ID, base.FindingID, stage+"_failed", map[string]any{"error": err.Error()})
	return &vulnhubSubmitError{Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR", Message: "VulnHub 请求失败: " + err.Error(), Err: err}
}

func (v *vulnhubSubmitter) handlePushError(ctx context.Context, sub *db.VulnhubSubmission, err error, findingID int64) error {
	var ae *vulnhub.APIError
	if errors.As(err, &ae) {
		challenge := vulnhub.IsWAFChallenge(err) || vulnhubErrorLooksLikeHTMLChallenge(err)
		sub.LastErrorCode = ae.Code
		if challenge {
			sub.LastErrorCode = vulnhub.CodeWAFChallenge
		}
		sub.LastError = ae.Message
		sub.Receipt = jsonRaw(map[string]any{
			"error": map[string]any{"status": ae.Status, "code": ae.Code, "message": ae.Message, "missing": ae.Missing, "ticketId": ae.TicketID, "callbackUrl": ae.CallbackURL},
		})
		if vulnhub.IsRevoked(err) {
			code := nonEmpty(ae.Code, "ARTEX_KEY_REVOKED")
			sub.State = db.VulnhubStateHalted
			_ = v.store.SetVulnhubHalt(ctx, db.VulnhubHalt{Code: code, Message: ae.Message, At: time.Now(), KeyHash: v.keyHash})
			saved, _ := v.store.UpsertVulnhubSubmission(ctx, sub)
			_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "halted", map[string]any{"code": code, "message": ae.Message})
			return &vulnhubSubmitError{Status: http.StatusBadGateway, Code: code, Message: "VulnHub 密钥无效或已吊销，自动提交已熔断", Halted: true, Submission: saved, Err: err}
		}
		if challenge {
			sub.State = db.VulnhubStateFailed
			saved, _ := v.store.UpsertVulnhubSubmission(ctx, sub)
			_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "push_failed", map[string]any{"status": ae.Status, "code": vulnhub.CodeWAFChallenge, "challenge": true})
			return &vulnhubSubmitError{Status: http.StatusBadGateway, Code: vulnhub.CodeWAFChallenge, Message: ae.Message, Submission: saved, Err: err}
		}
		if vulnhub.IsTicketCallbackRequired(err) {
			sub.State = db.VulnhubStateFailed
			saved, _ := v.store.UpsertVulnhubSubmission(ctx, sub)
			_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "ticket_callback_required", map[string]any{"ticket_id": ae.TicketID, "callback_url": ae.CallbackURL})
			return &vulnhubSubmitError{Status: http.StatusConflict, Code: "TICKET_CALLBACK_REQUIRED", Message: nonEmpty(ae.Message, "存在活跃工单，必须通过 POST /report-tickets/:id/callback 补料"), TicketID: ae.TicketID, CallbackURL: ae.CallbackURL, Submission: saved, Err: err}
		}
		if ae.Status == http.StatusBadRequest || len(ae.Missing) > 0 {
			sub.State = db.VulnhubStateBlocked
			saved, _ := v.store.UpsertVulnhubSubmission(ctx, sub)
			_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "platform_rejected", map[string]any{"status": ae.Status, "code": ae.Code, "missing": ae.Missing})
			return &vulnhubSubmitError{Status: http.StatusUnprocessableEntity, Code: nonEmpty(ae.Code, "VULN_ELEMENTS_MISSING"), Message: nonEmpty(ae.Message, "平台提交门禁未通过"), Missing: ae.Missing, Submission: saved, Err: err}
		}
		if vulnhub.IsProjectDenied(err) {
			sub.State = db.VulnhubStateFailed
			saved, _ := v.store.UpsertVulnhubSubmission(ctx, sub)
			_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "push_failed", map[string]any{"status": ae.Status, "code": ae.Code})
			return &vulnhubSubmitError{Status: http.StatusForbidden, Code: nonEmpty(ae.Code, "ARTEX_PROJECT_DENIED"), Message: ae.Message, Submission: saved, Err: err}
		}
		if ae.Status == http.StatusConflict {
			sub.State = db.VulnhubStateFailed
			saved, _ := v.store.UpsertVulnhubSubmission(ctx, sub)
			_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "push_failed", map[string]any{"status": ae.Status, "code": ae.Code})
			return &vulnhubSubmitError{Status: http.StatusConflict, Code: nonEmpty(ae.Code, "VULNHUB_CONFLICT"), Message: ae.Message, Submission: saved, Err: err}
		}
		sub.State = db.VulnhubStateFailed
		saved, _ := v.store.UpsertVulnhubSubmission(ctx, sub)
		_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "push_failed", map[string]any{"status": ae.Status, "code": ae.Code})
		return &vulnhubSubmitError{Status: http.StatusBadGateway, Code: nonEmpty(ae.Code, "VULNHUB_UPSTREAM_ERROR"), Message: ae.Message, Submission: saved, Err: err}
	}
	sub.State = db.VulnhubStateFailed
	sub.LastErrorCode = "VULNHUB_UPSTREAM_ERROR"
	sub.LastError = err.Error()
	saved, _ := v.store.UpsertVulnhubSubmission(ctx, sub)
	_ = v.store.AppendVulnhubEvent(ctx, saved.ID, findingID, "push_failed", map[string]any{"error": err.Error()})
	return &vulnhubSubmitError{Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR", Message: "VulnHub 请求失败: " + err.Error(), Submission: saved, Err: err}
}

func nonEmpty(s, def string) string {
	if strings.TrimSpace(s) != "" {
		return s
	}
	return def
}

func jsonRaw(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage("{}")
	}
	return b
}

// vulnhubKeyHash hashes the API key only to detect key rotation vs a stored
// halt; the plaintext never leaves config.
func vulnhubKeyHash(apiKey string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(apiKey)))
	return hex.EncodeToString(sum[:])
}

// --- FindingView builder (production) ---

// buildVulnhubView assembles the DB-free projection from the finding, its
// assets, traffic bindings (bodies read from the evidence store) and report
// screenshots (resolved by the same safe exporter used for downloads).
func (s *Server) buildVulnhubView(ctx context.Context, findingID int64) (*vulnhub.FindingView, error) {
	if s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	f, err := s.m.pg.GetFinding(findingID)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, errVulnhubFindingNotFound
	}
	view := &vulnhub.FindingView{
		ID: f.ID, Title: f.Name, VulnClass: f.VulnClass, Severity: f.Severity,
		Summary: f.Summary, Evidence: f.Evidence, Report: f.Report, Status: f.Status,
		CreatedAt: f.CreatedAt,
	}
	if f.TaskID != nil {
		view.TaskID = *f.TaskID
	}
	if cid, cerr := s.m.pg.FindingCaseID(f.ID); cerr == nil {
		view.CaseID = cid
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	for _, aid := range f.AssetIDs {
		a := assets[aid]
		if a == nil {
			continue
		}
		view.Assets = append(view.Assets, vulnhub.AssetView{Label: assetLabel(a), URL: a.URL})
	}
	traffic, terr := s.m.pg.GetFindingTraffic(ctx, f.ID)
	if terr != nil {
		return nil, fmt.Errorf("load traffic: %w", terr)
	}
	if traffic != nil {
		store := s.evidenceStore()
		for _, b := range traffic.Bindings {
			tv := vulnhub.TrafficView{
				Role: b.Role, Note: b.Note, Method: b.Snapshot.Method, URL: b.Snapshot.URL, Status: b.Snapshot.Status,
			}
			if req, warn := readVulnhubBody(store.OpenBody, b.Snapshot, "request"); warn != "" {
				view.Warnings = append(view.Warnings, warn)
				tv.Request = joinHTTPText(b.Snapshot.ReqHead, req)
			} else {
				tv.Request = joinHTTPText(b.Snapshot.ReqHead, req)
			}
			resp, warn := readVulnhubBody(store.OpenBody, b.Snapshot, "response")
			if warn != "" {
				view.Warnings = append(view.Warnings, warn)
			}
			tv.Response = joinHTTPText(b.Snapshot.RespHead, resp)
			view.Traffic = append(view.Traffic, tv)
		}
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		_, shots, perr := prepareFindingExportReport(rep, f.ID, s.m.dir)
		if perr != nil {
			view.Warnings = append(view.Warnings, "解析报告截图失败: "+perr.Error())
		} else {
			for _, sh := range shots {
				data, rerr := os.ReadFile(sh.SourcePath)
				if rerr != nil {
					view.Warnings = append(view.Warnings, "读取截图失败: "+filepath.Base(sh.SourcePath))
					continue
				}
				view.Screenshots = append(view.Screenshots, vulnhub.Screenshot{
					Filename: filepath.Base(sh.SourcePath),
					MIME:     mimeTypeByExtension(sh.SourcePath),
					Alt:      filepath.Base(sh.SourcePath),
					Content:  data,
				})
			}
		}
	}
	return view, nil
}

func readVulnhubBody(open func(db.TrafficEvidenceSnapshot, string) (*os.File, int64, error), snap db.TrafficEvidenceSnapshot, side string) (string, string) {
	f, _, err := open(snap, side)
	if err != nil {
		return "", fmt.Sprintf("读取 %s 证据正文失败: %v", side, err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxVulnhubTrafficBody+1))
	if err != nil {
		return "", fmt.Sprintf("读取 %s 证据正文失败: %v", side, err)
	}
	if len(raw) > maxVulnhubTrafficBody {
		return string(raw[:maxVulnhubTrafficBody]), fmt.Sprintf("%s 证据正文超过 %d 字节，提交内容已截断（原始证据未改动）", side, maxVulnhubTrafficBody)
	}
	return string(raw), ""
}

func joinHTTPText(head, body string) string {
	head = strings.TrimRight(head, "\r\n")
	if head == "" {
		return body
	}
	if body == "" {
		return head + "\r\n"
	}
	return head + "\r\n\r\n" + body
}

func mimeTypeByExtension(name string) string {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png":
		return "image/png"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".webp":
		return "image/webp"
	case ".gif":
		return "image/gif"
	default:
		return "application/octet-stream"
	}
}

// newVulnhubSubmitter loads configuration and builds a production submitter.
// The HTTP client is constructed per call; it is cheap and always reflects the
// latest config.json/env values.
func (s *Server) newVulnhubSubmitter() (*vulnhubSubmitter, error) {
	return s.newVulnhubSubmitterWithTimeout(0)
}

// newVulnhubSubmitterWithTimeout mirrors newVulnhubSubmitter but lets a
// per-project sync rule override the HTTP timeout (1..300s). A non-positive or
// out-of-range value keeps the configured global timeout.
func (s *Server) newVulnhubSubmitterWithTimeout(timeoutSeconds int) (*vulnhubSubmitter, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	cfg, err := config.LoadVulnhub()
	if err != nil {
		return nil, err
	}
	if !cfg.Configured() {
		return nil, errors.New("VulnHub 未配置：请设置 vulnhub.baseUrl 与 vulnhub.apiKey")
	}
	effectiveTimeout := cfg.TimeoutSeconds
	if timeoutSeconds >= 1 && timeoutSeconds <= 300 {
		effectiveTimeout = timeoutSeconds
		cfg.TimeoutSeconds = timeoutSeconds
	}
	timeout := time.Duration(effectiveTimeout) * time.Second
	cli, err := vulnhub.New(vulnhub.Options{
		BaseURL: cfg.BaseURL, APIKey: cfg.APIKey, AuthHeader: cfg.AuthHeader,
		Timeout: timeout, UserAgent: "artex/" + BuildVersion,
		Proxy: cfg.Proxy,
	})
	if err != nil {
		return nil, err
	}
	return &vulnhubSubmitter{
		cfg: cfg, api: cli, store: s.m.pg,
		build: func(ctx context.Context, findingID int64) (*vulnhub.FindingView, error) {
			return s.buildVulnhubView(ctx, findingID)
		},
		now: time.Now, keyHash: vulnhubKeyHash(cfg.APIKey), logf: log.Printf,
	}, nil
}
