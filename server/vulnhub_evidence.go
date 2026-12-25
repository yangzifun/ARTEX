package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// Evidence center limits. They mirror the TSF workbench evidence service
// (15 MiB decoded payload, list page size ≤100) and the platform's own limits
// (MAX_UPLOAD_MB default 20 MB, filename 255, caption 500). The signed-url /
// attach / caption-update write limits were removed in v19 together with the
// out-of-whitelist write routes.
const (
	maxVulnhubEvidenceDecodedBytes = 15 << 20 // 15 MiB decoded evidence payload
	maxVulnhubEvidenceRequestBody  = 24 << 20 // base64 + JSON envelope (15 MiB decodes to 20 MiB base64)
	maxVulnhubEvidenceListPageSize = 100
	maxVulnhubEvidenceFilenameLen  = 255
	maxVulnhubEvidenceMIMELen      = 255
	maxVulnhubEvidenceCaptionLen   = 500
	maxVulnhubEvidenceKindLen      = 64
	maxVulnhubEvidenceQueryLen     = 500
	maxVulnhubEvidenceIDLen        = 128
)

// vulnhubEvidenceError is the structured error surfaced by the evidence
// endpoints. Handlers serialize {error, code, missing?, details?, upstream_status?,
// halted?}, consistent with the retest/submission error bodies.
type vulnhubEvidenceError struct {
	Status         int
	Code           string
	Message        string
	Missing        []vulnhub.Missing
	Warnings       []string
	Details        string
	UpstreamStatus int
	Halted         bool
	Err            error
}

func (e *vulnhubEvidenceError) Error() string {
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

func (e *vulnhubEvidenceError) Unwrap() error { return e.Err }

func vulnhubEvidenceBadRequest(code, message string) *vulnhubEvidenceError {
	return &vulnhubEvidenceError{Status: http.StatusBadRequest, Code: code, Message: message}
}

// vulnhubEvidenceAPI is the evidence subset of *vulnhub.Client used by the
// service. It is separate from vulnhubAPI / vulnhubRetestAPI so existing
// submission fakes keep working unchanged; *vulnhub.Client satisfies all three.
type vulnhubEvidenceAPI interface {
	ListEvidences(ctx context.Context, projectID string, f vulnhub.ListEvidencesFilter) (*vulnhub.EvidenceList, error)
	GetEvidence(ctx context.Context, evidenceID string) (*vulnhub.EvidenceDetail, error)
	ListVulnEvidences(ctx context.Context, vulnID string) (*vulnhub.EvidenceList, error)
	GetEvidenceTarget(ctx context.Context, targetType, targetID string) (*vulnhub.EvidenceTarget, error)
	UploadEvidence(ctx context.Context, projectID string, in vulnhub.EvidenceUpload, opts ...vulnhub.CallOption) (*vulnhub.Evidence, error)
}

// Compile-time proof that the production SDK client satisfies the evidence surface.
var _ vulnhubEvidenceAPI = (*vulnhub.Client)(nil)

// vulnhubEvidenceLocalReader reads raw traffic bodies from ARTEX's local
// content-addressed evidence store for the evidenceRef=traffic:... upload
// source. It is an interface so tests do not need PostgreSQL or blobs on disk.
type vulnhubEvidenceLocalReader interface {
	TrafficBody(ctx context.Context, findingID, bindingID int64, side string) ([]byte, error)
}

var (
	errVulnhubEvidenceLocalNotFound = errors.New("vulnhub evidence: local evidence not found")
	errVulnhubEvidenceLocalTooLarge = errors.New("vulnhub evidence: local evidence exceeds size limit")
)

// serverVulnhubEvidenceLocal backs the traffic evidenceRef with the real
// evidence.Store (hash-verified blob open) and the finding's traffic bindings.
type serverVulnhubEvidenceLocal struct{ s *Server }

func (l *serverVulnhubEvidenceLocal) TrafficBody(ctx context.Context, findingID, bindingID int64, side string) ([]byte, error) {
	if l == nil || l.s == nil || l.s.m == nil || l.s.m.pg == nil {
		return nil, errors.New("database unavailable")
	}
	if findingID <= 0 || bindingID <= 0 {
		return nil, errVulnhubEvidenceLocalNotFound
	}
	tr, err := l.s.m.pg.GetFindingTraffic(ctx, findingID)
	if err != nil {
		return nil, err
	}
	if tr == nil {
		return nil, errVulnhubEvidenceLocalNotFound
	}
	var snap *db.TrafficEvidenceSnapshot
	for i := range tr.Bindings {
		if tr.Bindings[i].ID == bindingID {
			cp := tr.Bindings[i].Snapshot
			snap = &cp
			break
		}
	}
	if snap == nil {
		return nil, errVulnhubEvidenceLocalNotFound
	}
	store := l.s.evidenceStore()
	if store == nil {
		return nil, errors.New("evidence store unavailable")
	}
	f, length, err := store.OpenBody(*snap, side)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, errVulnhubEvidenceLocalNotFound
		}
		return nil, err
	}
	defer f.Close()
	if length > maxVulnhubEvidenceDecodedBytes {
		return nil, errVulnhubEvidenceLocalTooLarge
	}
	data, rerr := io.ReadAll(io.LimitReader(f, maxVulnhubEvidenceDecodedBytes+1))
	if rerr != nil {
		return nil, rerr
	}
	if len(data) > maxVulnhubEvidenceDecodedBytes {
		return nil, errVulnhubEvidenceLocalTooLarge
	}
	return data, nil
}

// vulnhubEvidenceUploadRequest is the POST /api/vulnhub/evidences body.
//
// Sources (exactly one):
//   - base64 / contentBase64 / data: inline file content (data URI prefix and
//     missing padding accepted);
//   - findingId (+ optional proofIndex): upload the local finding's proof(s)
//     built by vulnhub.BuildProofs (screenshots first, then evidence text,
//     report or HTTP traffic from the local evidence store);
//   - evidenceRef: "finding:<id>", "proof:<index>" (needs findingId),
//     "traffic:<findingId>:<bindingId>:<request|response>" or
//     "traffic:<bindingId>:<request|response>" (needs findingId). The traffic
//     form reads the hash-verified raw body from the local evidence store.
//
// filename/mime/kind/caption may override the selected local proof; when a
// finding yields several proofs and no proofIndex is given, all are uploaded
// and overrides are rejected.
type vulnhubEvidenceUploadRequest struct {
	ProjectID     string          `json:"projectId"`
	Filename      string          `json:"filename"`
	MIME          string          `json:"mime"`
	Kind          string          `json:"kind"`
	Caption       string          `json:"caption"`
	Base64        string          `json:"base64"`
	ContentBase64 string          `json:"contentBase64"`
	Data          string          `json:"data"`
	FindingID     json.RawMessage `json:"findingId"`
	ProofIndex    *int            `json:"proofIndex"`
	EvidenceRef   string          `json:"evidenceRef"`
}

type vulnhubEvidenceUploadOutcome struct {
	ProjectID  string
	Source     string // base64 | finding | traffic
	FindingID  int64
	ProofIndex *int
	Items      []*vulnhub.EvidenceDetail
}

// vulnhubEvidenceService implements the TSF-parity evidence center on top of
// the VulnHub SDK. Like the submitter/retester it is independent of Server so
// tests can drive it with a fake API/store/local reader and no PostgreSQL.
type vulnhubEvidenceService struct {
	cfg     config.Vulnhub
	api     vulnhubEvidenceAPI
	store   vulnhubStore // halt state only; *db.DB satisfies it
	build   func(ctx context.Context, findingID int64) (*vulnhub.FindingView, error)
	local   vulnhubEvidenceLocalReader
	now     func() time.Time
	keyHash string
	logf    func(format string, args ...any)
}

func (es *vulnhubEvidenceService) ensureConfigured() error {
	if es == nil || !es.cfg.Configured() || es.api == nil {
		return &vulnhubEvidenceError{
			Status: http.StatusServiceUnavailable, Code: "VULNHUB_NOT_CONFIGURED",
			Message: "VulnHub 未配置：请设置 vulnhub.baseUrl 与 vulnhub.apiKey",
		}
	}
	return nil
}

func (es *vulnhubEvidenceService) timeNow() time.Time {
	if es != nil && es.now != nil {
		return es.now()
	}
	return time.Now()
}

func (es *vulnhubEvidenceService) log(format string, args ...any) {
	if es != nil && es.logf != nil {
		es.logf(format, args...)
	}
}

// projectAllowed reports whether projectID is inside vulnhub.projectIds. An
// empty allowlist means "no local restriction", mirroring the submitter's
// resolveProject semantics.
func (es *vulnhubEvidenceService) projectAllowed(projectID string) bool {
	pid := strings.TrimSpace(projectID)
	if pid == "" {
		return false
	}
	if len(es.cfg.ProjectIDs) == 0 {
		return true
	}
	for _, id := range es.cfg.ProjectIDs {
		if strings.TrimSpace(id) == pid {
			return true
		}
	}
	return false
}

// resolveProject reuses the submitter's requested → default → single project
// resolution and allowlist check (vulnhub.projectIds).
func (es *vulnhubEvidenceService) resolveProject(requested string) (string, error) {
	p, err := (&vulnhubSubmitter{cfg: es.cfg}).resolveProject(requested)
	if err != nil {
		var se *vulnhubSubmitError
		if errors.As(err, &se) {
			return "", &vulnhubEvidenceError{Status: se.Status, Code: se.Code, Message: se.Message, Err: err}
		}
		return "", err
	}
	return p, nil
}

// assertProjectAllowed enforces the allowlist for a project id returned by the
// platform (evidence owner, target owner, upload path project).
func (es *vulnhubEvidenceService) assertProjectAllowed(projectID, what string) error {
	pid := strings.TrimSpace(projectID)
	if pid == "" {
		return &vulnhubEvidenceError{
			Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE",
			Message: "平台未返回" + what + "所属项目，无法校验项目归属",
		}
	}
	if !es.projectAllowed(pid) {
		return &vulnhubEvidenceError{
			Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED",
			Message: what + "所属项目不在 vulnhub.projectIds 授权列表中",
		}
	}
	return nil
}

// activeHalt returns the persisted halt unless it belongs to a rotated key
// (cleared best-effort, same as the submitter/retester).
func (es *vulnhubEvidenceService) activeHalt(ctx context.Context) (*db.VulnhubHalt, error) {
	if es.store == nil {
		return nil, nil
	}
	halt, err := es.store.GetVulnhubHalt(ctx)
	if err != nil {
		return nil, &vulnhubEvidenceError{Status: http.StatusInternalServerError, Code: "STORE_ERROR", Message: "读取提交熔断状态失败", Err: err}
	}
	if halt == nil {
		return nil, nil
	}
	if halt.KeyHash != "" && halt.KeyHash != es.keyHash {
		_ = es.store.ClearVulnhubHalt(ctx)
		return nil, nil
	}
	return halt, nil
}

// checkWritable blocks evidence writes (upload) while the 401 halt is active.
// Reads keep the submitter/retester convention and are not pre-blocked; a
// revoked key surfaces as the regular 502 + halted error.
func (es *vulnhubEvidenceService) checkWritable(ctx context.Context) error {
	halt, err := es.activeHalt(ctx)
	if err != nil {
		return err
	}
	if halt == nil {
		return nil
	}
	return &vulnhubEvidenceError{
		Status: http.StatusConflict, Code: "VULNHUB_HALTED", Halted: true,
		Message: "VulnHub 自动提交已熔断：" + halt.Code + "（" + halt.Message + "）；请轮换 API Key 或调用 POST /api/vulnhub/halt/clear 后重试",
	}
}

// remoteError maps an upstream/transport error to the evidence endpoint error
// shape. A 401 persists the global halt exactly like the submission flow and
// returns 502 + halted=true; 400/403/404/409/413/429 keep their meaning and
// platform code. notFoundCode overrides the fallback code for a bare 404.
func (es *vulnhubEvidenceService) remoteError(ctx context.Context, err error, notFoundCode string) *vulnhubEvidenceError {
	var ae *vulnhub.APIError
	if errors.As(err, &ae) {
		re := &vulnhubEvidenceError{
			Message: nonEmpty(ae.Message, http.StatusText(ae.Status)), Code: ae.Code,
			Missing: ae.Missing, Details: ae.Details, UpstreamStatus: ae.Status, Err: err,
		}
		if vulnhub.IsRevoked(err) {
			code := nonEmpty(ae.Code, "ARTEX_KEY_REVOKED")
			re.Status = http.StatusBadGateway
			re.Code = code
			re.Message = "VulnHub 密钥无效或已吊销，自动提交已熔断"
			re.Halted = true
			if es.store != nil {
				if herr := es.store.SetVulnhubHalt(ctx, db.VulnhubHalt{Code: code, Message: ae.Message, At: es.timeNow(), KeyHash: es.keyHash}); herr != nil {
					es.log("[vulnhub] persist halt after evidence request: %v", herr)
				}
			}
			return re
		}
		if vulnhub.IsProjectDenied(err) {
			re.Status = http.StatusForbidden
			re.Code = nonEmpty(ae.Code, "ARTEX_PROJECT_DENIED")
			return re
		}
		switch ae.Status {
		case http.StatusBadRequest:
			re.Status = http.StatusBadRequest
			re.Code = nonEmpty(ae.Code, "VULNHUB_BAD_REQUEST")
		case http.StatusNotFound:
			re.Status = http.StatusNotFound
			re.Code = nonEmpty(ae.Code, nonEmpty(notFoundCode, "VULNHUB_NOT_FOUND"))
		case http.StatusConflict:
			re.Status = http.StatusConflict
			re.Code = nonEmpty(ae.Code, "VULNHUB_CONFLICT")
		case http.StatusRequestEntityTooLarge:
			re.Status = http.StatusRequestEntityTooLarge
			re.Code = nonEmpty(ae.Code, "EVIDENCE_TOO_LARGE")
		case http.StatusTooManyRequests:
			re.Status = http.StatusTooManyRequests
			re.Code = nonEmpty(ae.Code, "VULNHUB_RATE_LIMITED")
		default:
			re.Status = http.StatusBadGateway
			re.Code = nonEmpty(ae.Code, "VULNHUB_UPSTREAM_ERROR")
		}
		return re
	}
	return &vulnhubEvidenceError{
		Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
		Message: "VulnHub 请求失败: " + err.Error(), Err: err,
	}
}

// --- list / detail / vuln-scoped list ---

type vulnhubEvidenceListQuery struct {
	ProjectID string
	Page      int
	PageSize  int
	Kind      string
	Q         string
}

// parseVulnhubEvidenceListQuery validates GET /api/vulnhub/evidences query
// parameters. page/pageSize must be positive integers; pageSize is clamped to
// 100 (TSF parity), kind/q are trimmed and length-capped.
func parseVulnhubEvidenceListQuery(v url.Values) (vulnhubEvidenceListQuery, error) {
	out := vulnhubEvidenceListQuery{ProjectID: strings.TrimSpace(v.Get("projectId"))}
	parsePositive := func(raw, field string) (int, error) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return 0, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			return 0, vulnhubEvidenceBadRequest("BAD_QUERY", field+" 必须是正整数")
		}
		return n, nil
	}
	page, err := parsePositive(v.Get("page"), "page")
	if err != nil {
		return out, err
	}
	size, err := parsePositive(v.Get("pageSize"), "pageSize")
	if err != nil {
		return out, err
	}
	if size > maxVulnhubEvidenceListPageSize {
		size = maxVulnhubEvidenceListPageSize
	}
	out.Page, out.PageSize = page, size
	out.Kind = strings.TrimSpace(v.Get("kind"))
	if utf8.RuneCountInString(out.Kind) > maxVulnhubEvidenceKindLen {
		return out, vulnhubEvidenceBadRequest("BAD_QUERY", fmt.Sprintf("筛选参数 kind 过长（最多 %d 字符）", maxVulnhubEvidenceKindLen))
	}
	out.Q = strings.TrimSpace(v.Get("q"))
	if utf8.RuneCountInString(out.Q) > maxVulnhubEvidenceQueryLen {
		return out, vulnhubEvidenceBadRequest("BAD_QUERY", fmt.Sprintf("筛选参数 q 过长（最多 %d 字符）", maxVulnhubEvidenceQueryLen))
	}
	return out, nil
}

// List returns one allowed project's evidence page. The project comes from the
// request or the configured default/single project; cross-project items
// returned by the platform are rejected rather than leaked.
func (es *vulnhubEvidenceService) List(ctx context.Context, q vulnhubEvidenceListQuery) (*vulnhub.EvidenceList, string, error) {
	if err := es.ensureConfigured(); err != nil {
		return nil, "", err
	}
	projectID, err := es.resolveProject(q.ProjectID)
	if err != nil {
		return nil, "", err
	}
	list, lerr := es.api.ListEvidences(ctx, projectID, vulnhub.ListEvidencesFilter{
		Page: q.Page, PageSize: q.PageSize, Kind: q.Kind, Q: q.Q,
	})
	if lerr != nil {
		return nil, "", es.remoteError(ctx, lerr, "PROJECT_NOT_FOUND")
	}
	if list == nil {
		list = &vulnhub.EvidenceList{}
	}
	if list.Items == nil {
		list.Items = []vulnhub.EvidenceDetail{}
	}
	for i := range list.Items {
		pid := strings.TrimSpace(list.Items[i].ProjectID)
		if pid == "" {
			// evidenceView always carries projectId; refuse to return items whose
			// ownership cannot be proven.
			return nil, "", &vulnhubEvidenceError{
				Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE",
				Message: "平台证据列表条目缺少 projectId，无法校验项目归属",
			}
		}
		if pid != projectID {
			return nil, "", &vulnhubEvidenceError{
				Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE",
				Message: "平台返回了不属于当前项目的证据，已拒绝",
			}
		}
	}
	if list.Page <= 0 {
		list.Page = q.Page
		if list.Page <= 0 {
			list.Page = 1
		}
	}
	if list.PageSize <= 0 {
		list.PageSize = q.PageSize
		if list.PageSize <= 0 {
			list.PageSize = 50
		}
	}
	return list, projectID, nil
}

// checkEvidenceOwnership verifies a platform evidence view carries an allowed
// owning project. It is applied to every by-id read.
func (es *vulnhubEvidenceService) checkEvidenceOwnership(ev *vulnhub.EvidenceDetail) error {
	if ev == nil || strings.TrimSpace(ev.ID) == "" {
		return &vulnhubEvidenceError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台返回了无法识别的证据详情"}
	}
	return es.assertProjectAllowed(ev.ProjectID, "证据")
}

// Get returns one evidence view after checking its owning project is allowed.
func (es *vulnhubEvidenceService) Get(ctx context.Context, evidenceID string) (*vulnhub.EvidenceDetail, error) {
	if err := es.ensureConfigured(); err != nil {
		return nil, err
	}
	id, ok := normalizeVulnhubEvidenceID(evidenceID)
	if !ok {
		return nil, vulnhubEvidenceBadRequest("EVIDENCE_ID_REQUIRED", "evidenceId is required")
	}
	ev, err := es.api.GetEvidence(ctx, id)
	if err != nil {
		return nil, es.remoteError(ctx, err, "EVIDENCE_NOT_FOUND")
	}
	if err := es.checkEvidenceOwnership(ev); err != nil {
		return nil, err
	}
	return ev, nil
}

// ListForVuln resolves the vulnerability's owning project first (via
// GET /vulns/:id), checks the allowlist, then lists its linked evidence. Every
// returned item must belong to that same project.
func (es *vulnhubEvidenceService) ListForVuln(ctx context.Context, vulnID string) (*vulnhub.EvidenceList, *vulnhub.EvidenceTarget, error) {
	if err := es.ensureConfigured(); err != nil {
		return nil, nil, err
	}
	id, ok := normalizeVulnhubEvidenceID(vulnID)
	if !ok {
		return nil, nil, vulnhubEvidenceBadRequest("VULN_ID_REQUIRED", "vulnId is required")
	}
	target, terr := es.api.GetEvidenceTarget(ctx, "vuln", id)
	if terr != nil {
		return nil, nil, es.remoteError(ctx, terr, "VULN_NOT_FOUND")
	}
	if target == nil {
		return nil, nil, &vulnhubEvidenceError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台未返回漏洞所属项目，无法校验项目归属"}
	}
	if err := es.assertProjectAllowed(target.ProjectID, "漏洞"); err != nil {
		return nil, nil, err
	}
	list, lerr := es.api.ListVulnEvidences(ctx, id)
	if lerr != nil {
		return nil, nil, es.remoteError(ctx, lerr, "VULN_NOT_FOUND")
	}
	if list == nil {
		list = &vulnhub.EvidenceList{}
	}
	if list.Items == nil {
		list.Items = []vulnhub.EvidenceDetail{}
	}
	owner := strings.TrimSpace(target.ProjectID)
	for i := range list.Items {
		pid := strings.TrimSpace(list.Items[i].ProjectID)
		if pid == "" {
			return nil, nil, &vulnhubEvidenceError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台证据列表条目缺少 projectId，无法校验项目归属"}
		}
		if pid != owner {
			return nil, nil, &vulnhubEvidenceError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台返回了不属于该漏洞项目的证据，已拒绝"}
		}
	}
	if list.Total <= 0 && len(list.Items) > 0 {
		list.Total = len(list.Items)
	}
	return list, target, nil
}

// --- upload ---

// Upload accepts inline base64 content or a local ARTEX evidence source and
// uploads it through the SDK's UploadEvidence.
func (es *vulnhubEvidenceService) Upload(ctx context.Context, req *vulnhubEvidenceUploadRequest) (*vulnhubEvidenceUploadOutcome, error) {
	if req == nil {
		return nil, vulnhubEvidenceBadRequest("BAD_JSON", "request body is required")
	}
	if err := es.ensureConfigured(); err != nil {
		return nil, err
	}
	projectID, err := es.resolveProject(req.ProjectID)
	if err != nil {
		return nil, err
	}

	b64 := strings.TrimSpace(req.Base64)
	if b64 == "" {
		b64 = strings.TrimSpace(req.ContentBase64)
	}
	if b64 == "" {
		b64 = strings.TrimSpace(req.Data)
	}
	ref := strings.TrimSpace(req.EvidenceRef)
	fid, ferr := parseVulnhubEvidenceFindingID(req.FindingID)
	if ferr != nil {
		return nil, ferr
	}
	if b64 != "" {
		if fid != nil || ref != "" || req.ProofIndex != nil {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_SOURCE_CONFLICT", "base64 与 findingId/evidenceRef/proofIndex 不能同时提供")
		}
		if err := es.checkWritable(ctx); err != nil {
			return nil, err
		}
		return es.uploadBase64(ctx, projectID, req, b64)
	}

	// evidenceRef=finding:<id> is an alias for findingId.
	if strings.HasPrefix(ref, "finding:") {
		rawID := strings.TrimSpace(strings.TrimPrefix(ref, "finding:"))
		parsed, perr := strconv.ParseInt(rawID, 10, 64)
		if perr != nil || parsed <= 0 {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "evidenceRef finding:<id> 中的 finding id 无效")
		}
		if fid != nil && *fid != parsed {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "findingId 与 evidenceRef 指向不同 finding")
		}
		fid = &parsed
		ref = ""
	}
	// A self-contained traffic ref (traffic:<findingId>:<bindingId>:<side>) can
	// supply the finding id; shorten it to traffic:<bindingId>:<side>.
	if fid == nil && strings.HasPrefix(ref, "traffic:") {
		parts := strings.Split(ref, ":")
		if len(parts) == 4 {
			parsed, perr := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
			if perr != nil || parsed <= 0 {
				return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "evidenceRef traffic:<findingId>:<bindingId>:<request|response> 中的 finding id 无效")
			}
			fid = &parsed
			ref = "traffic:" + parts[2] + ":" + parts[3]
		}
	}
	if fid == nil {
		if ref == "" {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_SOURCE_REQUIRED", "必须提供 base64、findingId 或 evidenceRef 之一")
		}
		return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "evidenceRef 无效或缺少 findingId：需为 finding:<id>、proof:<index> 或 traffic:<findingId>:<bindingId>:<request|response>")
	}
	if *fid <= 0 {
		return nil, vulnhubEvidenceBadRequest("BAD_FINDING_ID", "findingId 必须为正整数")
	}
	if err := es.checkWritable(ctx); err != nil {
		return nil, err
	}

	if ref == "" {
		return es.uploadFindingProofs(ctx, projectID, *fid, req)
	}
	if strings.HasPrefix(ref, "proof:") {
		rawIdx := strings.TrimSpace(strings.TrimPrefix(ref, "proof:"))
		idx, perr := strconv.Atoi(rawIdx)
		if perr != nil || idx < 0 {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "evidenceRef proof:<index> 中的 index 必须为非负整数")
		}
		if req.ProofIndex != nil && *req.ProofIndex != idx {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "proofIndex 与 evidenceRef 指向不同本地证明")
		}
		req.ProofIndex = &idx
		return es.uploadFindingProofs(ctx, projectID, *fid, req)
	}
	if strings.HasPrefix(ref, "traffic:") {
		parts := strings.Split(ref, ":")
		if len(parts) != 3 {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "evidenceRef traffic 格式应为 traffic:<findingId>:<bindingId>:<request|response>")
		}
		bindingID, perr := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64)
		if perr != nil || bindingID <= 0 {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "traffic evidenceRef 中的 bindingId 必须为正整数")
		}
		side := strings.ToLower(strings.TrimSpace(parts[2]))
		if side != "request" && side != "response" {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "traffic evidenceRef 的 side 只能为 request 或 response")
		}
		if req.ProofIndex != nil {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "traffic evidenceRef 不支持 proofIndex")
		}
		return es.uploadLocalTraffic(ctx, projectID, *fid, bindingID, side, req)
	}
	return nil, vulnhubEvidenceBadRequest("EVIDENCE_REF_INVALID", "evidenceRef 仅支持 finding:<id>、proof:<index> 或 traffic:<findingId>:<bindingId>:<request|response>")
}

func (es *vulnhubEvidenceService) uploadBase64(ctx context.Context, projectID string, req *vulnhubEvidenceUploadRequest, raw string) (*vulnhubEvidenceUploadOutcome, error) {
	content, dataURIMime, derr := decodeVulnhubEvidenceBase64(raw)
	if derr != nil {
		return nil, derr
	}
	filename := strings.TrimSpace(req.Filename)
	if utf8.RuneCountInString(filename) > maxVulnhubEvidenceFilenameLen {
		return nil, vulnhubEvidenceBadRequest("EVIDENCE_FILENAME_INVALID", fmt.Sprintf("filename 长度不能超过 %d", maxVulnhubEvidenceFilenameLen))
	}
	mimeType := strings.TrimSpace(req.MIME)
	if mimeType == "" {
		mimeType = strings.TrimSpace(dataURIMime)
	}
	if mimeType == "" {
		mimeType = inferVulnhubEvidenceMIME(filename)
	}
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	if utf8.RuneCountInString(mimeType) > maxVulnhubEvidenceMIMELen {
		return nil, vulnhubEvidenceBadRequest("EVIDENCE_MIME_INVALID", fmt.Sprintf("mime 长度不能超过 %d", maxVulnhubEvidenceMIMELen))
	}
	if filename == "" {
		filename = defaultVulnhubEvidenceFilename(content, mimeType)
	}
	kind, kerr := normalizeVulnhubEvidenceKind(req.Kind, mimeType)
	if kerr != nil {
		return nil, kerr
	}
	if utf8.RuneCountInString(req.Caption) > maxVulnhubEvidenceCaptionLen {
		return nil, vulnhubEvidenceBadRequest("EVIDENCE_CAPTION_INVALID", fmt.Sprintf("caption 长度不能超过 %d", maxVulnhubEvidenceCaptionLen))
	}
	detail, err := es.uploadOne(ctx, projectID, vulnhub.EvidenceUpload{
		Filename: filename, MIME: mimeType, Caption: req.Caption, Kind: kind, Content: content,
	})
	if err != nil {
		return nil, err
	}
	return &vulnhubEvidenceUploadOutcome{
		ProjectID: projectID, Source: "base64", Items: []*vulnhub.EvidenceDetail{detail},
	}, nil
}

func (es *vulnhubEvidenceService) uploadFindingProofs(ctx context.Context, projectID string, findingID int64, req *vulnhubEvidenceUploadRequest) (*vulnhubEvidenceUploadOutcome, error) {
	if es.build == nil {
		return nil, &vulnhubEvidenceError{Status: http.StatusServiceUnavailable, Code: "LOCAL_EVIDENCE_UNAVAILABLE", Message: "本地证据读取不可用"}
	}
	view, err := es.build(ctx, findingID)
	if err != nil {
		if errors.Is(err, errVulnhubFindingNotFound) {
			return nil, &vulnhubEvidenceError{Status: http.StatusNotFound, Code: "FINDING_NOT_FOUND", Message: "finding not found", Err: err}
		}
		return nil, &vulnhubEvidenceError{Status: http.StatusInternalServerError, Code: "BUILD_FINDING_VIEW_FAILED", Message: "构建本地 finding 证据失败: " + err.Error(), Err: err}
	}
	if view == nil {
		return nil, &vulnhubEvidenceError{Status: http.StatusNotFound, Code: "FINDING_NOT_FOUND", Message: "finding not found"}
	}
	proofs := vulnhub.BuildProofs(*view)
	if len(proofs) == 0 {
		return nil, &vulnhubEvidenceError{
			Status: http.StatusUnprocessableEntity, Code: "EVIDENCE_SOURCE_EMPTY",
			Message: "该 finding 没有可上传的本地证据（截图/证据文本/报告/HTTP 流量）",
		}
	}
	selected := -1
	if req.ProofIndex != nil {
		idx := *req.ProofIndex
		if idx < 0 || idx >= len(proofs) {
			return nil, vulnhubEvidenceBadRequest("EVIDENCE_PROOF_INDEX_INVALID", fmt.Sprintf("proofIndex 超出范围（共 %d 项本地证明）", len(proofs)))
		}
		selected = idx
	} else if len(proofs) == 1 {
		selected = 0
	} else if vulnhubEvidenceHasOverride(req) {
		return nil, vulnhubEvidenceBadRequest("EVIDENCE_PROOF_SELECTION_REQUIRED", fmt.Sprintf("该 finding 有 %d 项本地证明；覆盖 filename/mime/kind/caption 时必须指定 proofIndex", len(proofs)))
	}

	uploads := make([]vulnhub.EvidenceUpload, 0, len(proofs))
	if selected >= 0 {
		up := proofs[selected].EvidenceUpload
		if oerr := applyVulnhubEvidenceOverrides(&up, req); oerr != nil {
			return nil, oerr
		}
		uploads = append(uploads, up)
	} else {
		for _, p := range proofs {
			uploads = append(uploads, p.EvidenceUpload)
		}
	}
	return es.uploadPrepared(ctx, projectID, findingID, selected, "finding", uploads)
}

func (es *vulnhubEvidenceService) uploadLocalTraffic(ctx context.Context, projectID string, findingID, bindingID int64, side string, req *vulnhubEvidenceUploadRequest) (*vulnhubEvidenceUploadOutcome, error) {
	if es.local == nil {
		return nil, &vulnhubEvidenceError{Status: http.StatusServiceUnavailable, Code: "LOCAL_EVIDENCE_UNAVAILABLE", Message: "本地证据读取不可用"}
	}
	data, err := es.local.TrafficBody(ctx, findingID, bindingID, side)
	if err != nil {
		switch {
		case errors.Is(err, errVulnhubEvidenceLocalNotFound):
			return nil, &vulnhubEvidenceError{Status: http.StatusNotFound, Code: "LOCAL_EVIDENCE_NOT_FOUND", Message: "本地流量证据不存在（finding/binding 不匹配或正文已清理）", Err: err}
		case errors.Is(err, errVulnhubEvidenceLocalTooLarge):
			return nil, &vulnhubEvidenceError{Status: http.StatusRequestEntityTooLarge, Code: "EVIDENCE_TOO_LARGE", Message: "本地流量证据超过 15 MiB 上限", Err: err}
		default:
			return nil, &vulnhubEvidenceError{Status: http.StatusInternalServerError, Code: "LOCAL_EVIDENCE_READ_FAILED", Message: "读取本地流量证据失败: " + err.Error(), Err: err}
		}
	}
	if len(data) == 0 {
		return nil, &vulnhubEvidenceError{Status: http.StatusUnprocessableEntity, Code: "EVIDENCE_SOURCE_EMPTY", Message: "本地流量正文为空，无法作为证据上传"}
	}
	up := vulnhub.EvidenceUpload{
		Filename: fmt.Sprintf("traffic-finding-%d-binding-%d-%s.http", findingID, bindingID, side),
		MIME:     "text/plain; charset=utf-8",
		Caption:  fmt.Sprintf("proof · 本地流量 · finding#%d · binding#%d · %s", findingID, bindingID, side),
		Kind:     "http",
		Content:  data,
	}
	if oerr := applyVulnhubEvidenceOverrides(&up, req); oerr != nil {
		return nil, oerr
	}
	return es.uploadPrepared(ctx, projectID, findingID, -1, "traffic", []vulnhub.EvidenceUpload{up})
}

// uploadPrepared validates every proof (non-empty, ≤15 MiB) before the first
// remote write, then uploads sequentially and reads back full evidence views.
func (es *vulnhubEvidenceService) uploadPrepared(ctx context.Context, projectID string, findingID int64, selected int, source string, uploads []vulnhub.EvidenceUpload) (*vulnhubEvidenceUploadOutcome, error) {
	for i := range uploads {
		if len(uploads[i].Content) == 0 {
			return nil, &vulnhubEvidenceError{Status: http.StatusUnprocessableEntity, Code: "EVIDENCE_SOURCE_EMPTY", Message: "本地证据内容为空"}
		}
		if len(uploads[i].Content) > maxVulnhubEvidenceDecodedBytes {
			return nil, &vulnhubEvidenceError{
				Status: http.StatusRequestEntityTooLarge, Code: "EVIDENCE_TOO_LARGE",
				Message: fmt.Sprintf("本地证据 %q 超过上限 %d 字节（15 MiB）", uploads[i].Filename, maxVulnhubEvidenceDecodedBytes),
				Details: fmt.Sprintf(`{"maxBytes":%d,"actualBytes":%d}`, maxVulnhubEvidenceDecodedBytes, len(uploads[i].Content)),
			}
		}
	}
	items := make([]*vulnhub.EvidenceDetail, 0, len(uploads))
	for _, up := range uploads {
		detail, err := es.uploadOne(ctx, projectID, up)
		if err != nil {
			return nil, err
		}
		items = append(items, detail)
	}
	out := &vulnhubEvidenceUploadOutcome{ProjectID: projectID, Source: source, FindingID: findingID, Items: items}
	if selected >= 0 {
		idx := selected
		out.ProofIndex = &idx
	}
	return out, nil
}

// uploadOne calls the SDK UploadEvidence and then best-effort reads the full
// evidence view (the SDK's upload return type is the minimal Evidence subset).
func (es *vulnhubEvidenceService) uploadOne(ctx context.Context, projectID string, in vulnhub.EvidenceUpload) (*vulnhub.EvidenceDetail, error) {
	ev, err := es.api.UploadEvidence(ctx, projectID, in)
	if err != nil {
		return nil, es.remoteError(ctx, err, "")
	}
	if ev == nil || strings.TrimSpace(ev.ID) == "" {
		return nil, &vulnhubEvidenceError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台上传证据未返回 id"}
	}
	detail, derr := es.api.GetEvidence(ctx, ev.ID)
	if derr == nil && detail != nil {
		if strings.TrimSpace(detail.ID) == "" {
			detail.ID = ev.ID
		}
		pid := strings.TrimSpace(detail.ProjectID)
		if pid == "" {
			pid = nonEmpty(strings.TrimSpace(ev.ProjectID), projectID)
			detail.ProjectID = pid
		}
		if pid != projectID {
			return nil, &vulnhubEvidenceError{Status: http.StatusBadGateway, Code: "VULNHUB_INVALID_RESPONSE", Message: "平台返回的证据不属于本次上传项目"}
		}
		return detail, nil
	}
	if derr != nil {
		es.log("[vulnhub] evidence %s uploaded, full detail read failed: %v", ev.ID, derr)
	}
	// Fallback: the minimal upload response the SDK exposes. The evidence is
	// already persisted remotely; do not turn a successful upload into an error.
	return &vulnhub.EvidenceDetail{
		ID:        ev.ID,
		ProjectID: nonEmpty(strings.TrimSpace(ev.ProjectID), projectID),
		Kind:      ev.Kind,
		Filename:  nonEmpty(strings.TrimSpace(ev.Filename), in.Filename),
		SHA256:    ev.SHA256,
	}, nil
}

func vulnhubEvidenceHasOverride(req *vulnhubEvidenceUploadRequest) bool {
	return strings.TrimSpace(req.Filename) != "" || strings.TrimSpace(req.MIME) != "" ||
		strings.TrimSpace(req.Kind) != "" || req.Caption != ""
}

func applyVulnhubEvidenceOverrides(in *vulnhub.EvidenceUpload, req *vulnhubEvidenceUploadRequest) error {
	if v := strings.TrimSpace(req.Filename); v != "" {
		if utf8.RuneCountInString(v) > maxVulnhubEvidenceFilenameLen {
			return vulnhubEvidenceBadRequest("EVIDENCE_FILENAME_INVALID", fmt.Sprintf("filename 长度不能超过 %d", maxVulnhubEvidenceFilenameLen))
		}
		in.Filename = v
	}
	if v := strings.TrimSpace(req.MIME); v != "" {
		if utf8.RuneCountInString(v) > maxVulnhubEvidenceMIMELen {
			return vulnhubEvidenceBadRequest("EVIDENCE_MIME_INVALID", fmt.Sprintf("mime 长度不能超过 %d", maxVulnhubEvidenceMIMELen))
		}
		in.MIME = v
	}
	if v := strings.TrimSpace(req.Kind); v != "" {
		k, err := normalizeVulnhubEvidenceKind(v, in.MIME)
		if err != nil {
			return err
		}
		in.Kind = k
	}
	if v := req.Caption; v != "" {
		if utf8.RuneCountInString(v) > maxVulnhubEvidenceCaptionLen {
			return vulnhubEvidenceBadRequest("EVIDENCE_CAPTION_INVALID", fmt.Sprintf("caption 长度不能超过 %d", maxVulnhubEvidenceCaptionLen))
		}
		in.Caption = v
	}
	return nil
}

// normalizeVulnhubEvidenceKind validates an explicit kind against the platform
// EvidenceKind enum or infers one from the MIME type (image/* → screenshot,
// text-like → http, everything else → file), mirroring the platform default.
func normalizeVulnhubEvidenceKind(kind, mimeType string) (string, error) {
	k := strings.ToLower(strings.TrimSpace(kind))
	if k != "" {
		if utf8.RuneCountInString(k) > maxVulnhubEvidenceKindLen {
			return "", vulnhubEvidenceBadRequest("EVIDENCE_KIND_INVALID", fmt.Sprintf("kind 长度不能超过 %d", maxVulnhubEvidenceKindLen))
		}
		switch k {
		case "screenshot", "http", "file":
			return k, nil
		default:
			return "", vulnhubEvidenceBadRequest("EVIDENCE_KIND_INVALID", "kind 只能为 screenshot、http 或 file")
		}
	}
	m := strings.ToLower(strings.TrimSpace(strings.SplitN(mimeType, ";", 2)[0]))
	switch {
	case strings.HasPrefix(m, "image/"):
		return "screenshot", nil
	case m == "text/plain" || m == "application/json" || m == "text/markdown" || m == "text/csv":
		return "http", nil
	default:
		return "file", nil
	}
}

func inferVulnhubEvidenceMIME(filename string) string {
	name := strings.TrimSpace(filename)
	if name == "" {
		return ""
	}
	ext := strings.ToLower(filepath.Ext(name))
	if ext == "" {
		return ""
	}
	m := mime.TypeByExtension(ext)
	if i := strings.IndexByte(m, ';'); i >= 0 {
		m = m[:i]
	}
	return strings.TrimSpace(m)
}

func defaultVulnhubEvidenceFilename(content []byte, mimeType string) string {
	sum := sha256.Sum256(content)
	base := strings.ToLower(strings.TrimSpace(strings.SplitN(mimeType, ";", 2)[0]))
	ext := "bin"
	switch base {
	case "image/png":
		ext = "png"
	case "image/jpeg":
		ext = "jpg"
	case "image/webp":
		ext = "webp"
	case "image/gif":
		ext = "gif"
	case "text/plain":
		ext = "txt"
	case "text/markdown":
		ext = "md"
	case "application/json":
		ext = "json"
	case "text/csv":
		ext = "csv"
	case "application/pdf":
		ext = "pdf"
	case "application/zip":
		ext = "zip"
	}
	return "evidence-" + hex.EncodeToString(sum[:8]) + "." + ext
}

// decodeVulnhubEvidenceBase64 validates and decodes a JSON base64 payload. It
// accepts a `data:<mime>;base64,` prefix, whitespace inside the payload and
// missing padding, and caps the decoded size at 15 MiB before allocating it.
func decodeVulnhubEvidenceBase64(raw string) ([]byte, string, error) {
	s := strings.TrimSpace(raw)
	mimeFromURI := ""
	if len(s) >= 5 && strings.EqualFold(s[:5], "data:") {
		comma := strings.IndexByte(s, ',')
		if comma < 0 {
			return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "data URI 缺少逗号分隔的 base64 数据")
		}
		meta := s[5:comma]
		parts := strings.Split(meta, ";")
		mimeFromURI = strings.TrimSpace(parts[0])
		hasBase64 := false
		for _, p := range parts[1:] {
			if strings.EqualFold(strings.TrimSpace(p), "base64") {
				hasBase64 = true
			}
		}
		if !hasBase64 {
			return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "data URI 必须为 base64 编码（data:<mime>;base64,<data>）")
		}
		s = s[comma+1:]
	}
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	if cleaned == "" {
		return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "base64 内容为空")
	}
	unpadded := strings.TrimRight(cleaned, "=")
	if padding := len(cleaned) - len(unpadded); padding > 2 {
		return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "base64 非法：填充字符 '=' 过多")
	}
	if unpadded == "" {
		return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "base64 解码为空")
	}
	for i := 0; i < len(unpadded); i++ {
		c := unpadded[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/') {
			return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "base64 非法：需为合法的 base64 字符串")
		}
	}
	if len(unpadded)%4 == 1 {
		return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "base64 长度非法")
	}
	size := len(unpadded) / 4 * 3
	switch len(unpadded) % 4 {
	case 2:
		size++
	case 3:
		size += 2
	}
	if size <= 0 {
		return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "base64 解码为空")
	}
	if size > maxVulnhubEvidenceDecodedBytes {
		return nil, "", &vulnhubEvidenceError{
			Status: http.StatusRequestEntityTooLarge, Code: "EVIDENCE_TOO_LARGE",
			Message: fmt.Sprintf("证据文件过大：base64 解码后 %d 字节，超过上限 %d 字节（15 MiB）", size, maxVulnhubEvidenceDecodedBytes),
			Details: fmt.Sprintf(`{"maxBytes":%d,"actualBytes":%d}`, maxVulnhubEvidenceDecodedBytes, size),
		}
	}
	padded := unpadded + strings.Repeat("=", (4-len(unpadded)%4)%4)
	content, err := base64.StdEncoding.DecodeString(padded)
	if err != nil {
		return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "base64 内容解码失败")
	}
	if len(content) == 0 {
		return nil, "", vulnhubEvidenceBadRequest("EVIDENCE_BASE64_INVALID", "base64 解码为空")
	}
	if len(content) > maxVulnhubEvidenceDecodedBytes {
		return nil, "", &vulnhubEvidenceError{
			Status: http.StatusRequestEntityTooLarge, Code: "EVIDENCE_TOO_LARGE",
			Message: fmt.Sprintf("证据文件过大：base64 解码后 %d 字节，超过上限 %d 字节（15 MiB）", len(content), maxVulnhubEvidenceDecodedBytes),
			Details: fmt.Sprintf(`{"maxBytes":%d,"actualBytes":%d}`, maxVulnhubEvidenceDecodedBytes, len(content)),
		}
	}
	return content, mimeFromURI, nil
}

func parseVulnhubEvidenceFindingID(raw json.RawMessage) (*int64, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return nil, nil
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		if n <= 0 {
			return nil, vulnhubEvidenceBadRequest("BAD_FINDING_ID", "findingId 必须为正整数")
		}
		return &n, nil
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		str = strings.TrimSpace(str)
		if str == "" {
			return nil, nil
		}
		parsed, perr := strconv.ParseInt(str, 10, 64)
		if perr != nil || parsed <= 0 {
			return nil, vulnhubEvidenceBadRequest("BAD_FINDING_ID", "findingId 必须为正整数")
		}
		return &parsed, nil
	}
	return nil, vulnhubEvidenceBadRequest("BAD_FINDING_ID", "findingId 必须为正整数")
}

// --- small helpers ---

func normalizeVulnhubEvidenceID(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || utf8.RuneCountInString(s) > maxVulnhubEvidenceIDLen {
		return "", false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", false
		}
	}
	return s, true
}
