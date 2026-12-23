package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// --- fakes (no PostgreSQL, no network) ---

type fakeVulnhubAPI struct {
	mu         sync.Mutex
	calls      int
	project    *vulnhub.Project
	projectErr error
	uploadErr  error
	pushErr    error
	pushResult *vulnhub.Vuln
	uploads    []vulnhub.EvidenceUpload
	pushes     []vulnhub.PushVulnInput
}

func (f *fakeVulnhubAPI) GetProject(_ context.Context, _ string) (*vulnhub.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.projectErr != nil {
		return nil, f.projectErr
	}
	if f.project != nil {
		cp := *f.project
		return &cp, nil
	}
	return &vulnhub.Project{ID: "p1", Status: "first_test"}, nil
}

func (f *fakeVulnhubAPI) UploadEvidence(_ context.Context, _ string, in vulnhub.EvidenceUpload, _ ...vulnhub.CallOption) (*vulnhub.Evidence, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.uploadErr != nil {
		return nil, f.uploadErr
	}
	f.uploads = append(f.uploads, in)
	return &vulnhub.Evidence{ID: fmt.Sprintf("ev%d", len(f.uploads)), Kind: in.Kind}, nil
}

func (f *fakeVulnhubAPI) PushVuln(_ context.Context, _ string, in vulnhub.PushVulnInput, _ ...vulnhub.CallOption) (*vulnhub.Vuln, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.pushes = append(f.pushes, in)
	if f.pushErr != nil {
		return nil, f.pushErr
	}
	if f.pushResult != nil {
		cp := *f.pushResult
		return &cp, nil
	}
	return &vulnhub.Vuln{ID: "v1", Code: "R-01", ExternalID: in.ExternalID, Dedup: "created"}, nil
}

func (f *fakeVulnhubAPI) ValidateVuln(_ context.Context, _ string, _ vulnhub.PushVulnInput, _ ...vulnhub.CallOption) (*vulnhub.ValidationResult, error) {
	return &vulnhub.ValidationResult{}, nil
}

func (f *fakeVulnhubAPI) Status(_ context.Context) (*vulnhub.Actor, error) {
	return &vulnhub.Actor{Type: "token", Name: "fake"}, nil
}

type memVulnhubStore struct {
	mu     sync.Mutex
	nextID int64
	subs   map[string]*db.VulnhubSubmission
	events []*db.VulnhubEvent
	halt   *db.VulnhubHalt
}

func newMemVulnhubStore() *memVulnhubStore {
	return &memVulnhubStore{nextID: 1, subs: map[string]*db.VulnhubSubmission{}}
}

func memSubKey(findingID int64, projectID string) string {
	return fmt.Sprintf("%d/%s", findingID, projectID)
}

func cloneSub(s *db.VulnhubSubmission) *db.VulnhubSubmission {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func (m *memVulnhubStore) GetVulnhubSubmission(_ context.Context, findingID int64, projectID string) (*db.VulnhubSubmission, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return cloneSub(m.subs[memSubKey(findingID, projectID)]), nil
}

func (m *memVulnhubStore) UpsertVulnhubSubmission(_ context.Context, s *db.VulnhubSubmission) (*db.VulnhubSubmission, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *s
	if cp.ID == 0 {
		cp.ID = m.nextID
		m.nextID++
		cp.CreatedAt = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	}
	cp.UpdatedAt = time.Date(2026, 12, 23, 11, 0, 0, 0, time.UTC)
	m.subs[memSubKey(s.FindingID, s.ProjectID)] = &cp
	out := cp
	return &out, nil
}

func (m *memVulnhubStore) AppendVulnhubEvent(_ context.Context, submissionID, findingID int64, kind string, detail any) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, _ := json.Marshal(detail)
	m.events = append(m.events, &db.VulnhubEvent{ID: int64(len(m.events) + 1), SubmissionID: submissionID, FindingID: findingID, Kind: kind, Detail: raw})
	return nil
}

func (m *memVulnhubStore) SetVulnhubHalt(_ context.Context, halt db.VulnhubHalt) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := halt
	m.halt = &cp
	return nil
}

func (m *memVulnhubStore) GetVulnhubHalt(_ context.Context) (*db.VulnhubHalt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.halt == nil {
		return nil, nil
	}
	cp := *m.halt
	return &cp, nil
}

func (m *memVulnhubStore) ClearVulnhubHalt(_ context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.halt = nil
	return nil
}

func (m *memVulnhubStore) eventKinds() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.events))
	for _, e := range m.events {
		out = append(out, e.Kind)
	}
	return out
}

func serverTestView() *vulnhub.FindingView {
	return &vulnhub.FindingView{
		ID: 7, Title: "反射型 XSS", VulnClass: "XSS", Severity: "high", Status: db.FindingConfirmed,
		Summary:  "搜索页 q 参数未做 HTML 编码，恶意脚本可在受害者浏览器中直接执行。",
		Evidence: "<script>alert(1)</script> 在响应体中原样回显",
		Report: "## 概述\n\n搜索页对 q 参数未做 HTML 编码，用户输入被直接回显。\n\n" +
			"## 影响与危害\n\n攻击者可以构造链接窃取管理员会话，或在受害者浏览器执行任意脚本。\n\n" +
			"## 复现步骤\n\n1. 打开 /search?q=<script>alert(1)</script>\n2. 页面直接执行脚本并弹出 alert。\n\n" +
			"## 修复建议\n\n对输出做 HTML 实体编码，并启用 CSP 限制内联脚本。\n",
		Assets:      []vulnhub.AssetView{{Label: "GET https://target.example/search", URL: "https://target.example/search"}},
		Traffic:     []vulnhub.TrafficView{{Role: "proof", Method: "GET", URL: "https://target.example/search?q=1", Request: strings.Repeat("req ", 20), Response: strings.Repeat("resp ", 12)}},
		Screenshots: []vulnhub.Screenshot{{Filename: "finding-7-step-1.png", MIME: "image/png", Content: []byte("fake-png")}},
	}
}

func testVulnhubConfig() config.Vulnhub {
	block := true
	return config.Vulnhub{
		BaseURL: "https://vh.example/api/v1", APIKey: "vh_artex_test_key",
		ProjectIDs: []string{"p1"}, DefaultProjectID: "p1", InstanceID: "inst-1",
		TimeoutSeconds: 30, AuthHeader: "x-api-token", BlockNewInRetest: &block,
	}
}

func newTestSubmitter(api *fakeVulnhubAPI, store *memVulnhubStore, view *vulnhub.FindingView, cfg config.Vulnhub) *vulnhubSubmitter {
	return &vulnhubSubmitter{
		cfg: cfg, api: api, store: store,
		build:   func(context.Context, int64) (*vulnhub.FindingView, error) { return view, nil },
		now:     func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) },
		keyHash: vulnhubKeyHash(cfg.APIKey),
	}
}

func asSubmitError(t *testing.T, err error) *vulnhubSubmitError {
	t.Helper()
	var se *vulnhubSubmitError
	if !errors.As(err, &se) {
		t.Fatalf("error type = %T (%v), want *vulnhubSubmitError", err, err)
	}
	return se
}

func TestVulnhubSubmitGateBlockedNoRemoteCalls(t *testing.T) {
	api, store := &fakeVulnhubAPI{}, newMemVulnhubStore()
	view := serverTestView()
	view.Report, view.Summary, view.Evidence, view.Traffic, view.Screenshots = "", "", "", nil, nil
	sub := newTestSubmitter(api, store, view, testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if se.Status != 422 || se.Code != "LOCAL_GATE_FAILED" || len(se.Missing) == 0 {
		t.Fatalf("unexpected error: %+v", se)
	}
	if api.calls != 0 || len(api.uploads) != 0 || len(api.pushes) != 0 {
		t.Fatalf("gate-blocked path performed remote calls: calls=%d uploads=%d pushes=%d", api.calls, len(api.uploads), len(api.pushes))
	}
	saved, _ := store.GetVulnhubSubmission(context.Background(), 7, "p1")
	if saved == nil || saved.State != db.VulnhubStateBlocked {
		t.Fatalf("submission = %+v", saved)
	}
	if kinds := store.eventKinds(); len(kinds) == 0 || kinds[0] != "gate_failed" {
		t.Fatalf("events = %v", kinds)
	}
}

func TestVulnhubSubmitSuccessAndEvidenceAttach(t *testing.T) {
	api, store := &fakeVulnhubAPI{}, newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	out, err := sub.Submit(context.Background(), 7, "", false)
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if out.PlatformVulnID != "v1" || out.PlatformCode != "R-01" || out.Idempotent {
		t.Fatalf("outcome = %+v", out)
	}
	if out.Verification != vulnhub.VerificationReproduced {
		t.Fatalf("verification = %q", out.Verification)
	}
	if len(api.uploads) != 1 || api.uploads[0].Kind != "screenshot" || len(api.pushes) != 1 {
		t.Fatalf("uploads=%d pushes=%d", len(api.uploads), len(api.pushes))
	}
	push := api.pushes[0]
	if len(push.EvidenceIDs) != 1 || push.EvidenceIDs[0] != "ev1" {
		t.Fatalf("evidenceIds = %v", push.EvidenceIDs)
	}
	if push.ExternalID != "artex:inst-1:finding:7" || push.VulnType != "xss" {
		t.Fatalf("payload identity = %+v", push)
	}
	raw, _ := json.Marshal(push)
	if strings.Contains(string(raw), `"verification"`) {
		t.Fatal("verification must not be serialized into the vuln payload")
	}
	saved, _ := store.GetVulnhubSubmission(context.Background(), 7, "p1")
	if saved.State != db.VulnhubStateSubmitted || saved.PlatformVulnID != "v1" || saved.PlatformCode != "R-01" ||
		saved.Attempts != 1 || saved.SubmittedAt == nil || saved.PayloadHash == "" {
		t.Fatalf("saved = %+v", saved)
	}
	kinds := strings.Join(store.eventKinds(), ",")
	if !strings.Contains(kinds, "submitting") || !strings.Contains(kinds, "submitted") {
		t.Fatalf("events = %s", kinds)
	}
}

func TestVulnhubSubmitIdempotentReplayNoRemoteCalls(t *testing.T) {
	api, store := &fakeVulnhubAPI{}, newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	ctx := context.Background()
	first, err := sub.Submit(ctx, 7, "", false)
	if err != nil {
		t.Fatal(err)
	}
	beforeCalls, beforeUploads, beforePushes := api.calls, len(api.uploads), len(api.pushes)
	second, err := sub.Submit(ctx, 7, "", false)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if !second.Idempotent {
		t.Fatal("replay should be idempotent")
	}
	if second.PlatformVulnID != first.PlatformVulnID || second.Submission.PayloadHash != first.Submission.PayloadHash {
		t.Fatalf("replay outcome differs: %+v", second)
	}
	if api.calls != beforeCalls || len(api.uploads) != beforeUploads || len(api.pushes) != beforePushes {
		t.Fatalf("idempotent replay made remote calls: before=%d/%d/%d after=%d/%d/%d",
			beforeCalls, beforeUploads, beforePushes, api.calls, len(api.uploads), len(api.pushes))
	}
	// force re-pushes but never bypasses the local gate.
	if _, err := sub.Submit(ctx, 7, "", true); err != nil {
		t.Fatalf("force: %v", err)
	}
	if len(api.pushes) != beforePushes+1 {
		t.Fatalf("force did not push: pushes=%d", len(api.pushes))
	}
}

func TestVulnhubSubmitExternalIDConflict(t *testing.T) {
	api, store := &fakeVulnhubAPI{pushResult: &vulnhub.Vuln{ID: "vX", Code: "R-99", ExternalID: "artex:other:finding:7"}}, newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if se.Status != 409 || se.Code != "EXTERNAL_ID_CONFLICT" {
		t.Fatalf("error = %+v", se)
	}
	saved, _ := store.GetVulnhubSubmission(context.Background(), 7, "p1")
	if saved.State != db.VulnhubStateConflict || saved.LastErrorCode != "EXTERNAL_ID_CONFLICT" {
		t.Fatalf("saved = %+v", saved)
	}
	if !strings.Contains(strings.Join(store.eventKinds(), ","), "external_id_conflict") {
		t.Fatalf("events = %v", store.eventKinds())
	}
}

func TestVulnhubSubmit401HaltsAndBlocksNext(t *testing.T) {
	api, store := &fakeVulnhubAPI{pushErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}, newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if se.Status != 502 || se.Code != "ARTEX_KEY_REVOKED" || !se.Halted {
		t.Fatalf("error = %+v", se)
	}
	halt, _ := store.GetVulnhubHalt(context.Background())
	if halt == nil || halt.Code != "ARTEX_KEY_REVOKED" || halt.KeyHash != sub.keyHash {
		t.Fatalf("halt = %+v", halt)
	}
	saved, _ := store.GetVulnhubSubmission(context.Background(), 7, "p1")
	if saved.State != db.VulnhubStateHalted {
		t.Fatalf("state = %q", saved.State)
	}
	callsBefore := api.calls
	_, err = sub.Submit(context.Background(), 7, "", false)
	se2 := asSubmitError(t, err)
	if se2.Status != 409 || se2.Code != "VULNHUB_HALTED" || !se2.Halted {
		t.Fatalf("second error = %+v", se2)
	}
	if api.calls != callsBefore {
		t.Fatalf("halted submit made remote calls: %d -> %d", callsBefore, api.calls)
	}
	// A rotated key clears the stale halt automatically.
	cfg2 := testVulnhubConfig()
	cfg2.APIKey = "vh_artex_rotated_key"
	api2, store2 := &fakeVulnhubAPI{}, newMemVulnhubStore()
	store2.halt = halt
	sub2 := newTestSubmitter(api2, store2, serverTestView(), cfg2)
	if _, err := sub2.Submit(context.Background(), 7, "", false); err != nil {
		t.Fatalf("rotated key should clear halt: %v", err)
	}
	if store2.halt != nil {
		t.Fatal("halt not cleared after key rotation")
	}
}

func TestVulnhubSubmitRetestNewFindingBlockedButMappedAllowed(t *testing.T) {
	api, store := &fakeVulnhubAPI{project: &vulnhub.Project{ID: "p1", Status: "retest"}}, newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if se.Status != 409 || se.Code != "RETEST_NEW_VULN_FORBIDDEN" {
		t.Fatalf("error = %+v", se)
	}
	if len(api.uploads) != 0 || len(api.pushes) != 0 {
		t.Fatalf("D26 block made remote writes: uploads=%d pushes=%d", len(api.uploads), len(api.pushes))
	}
	// An already-mapped finding remains eligible for supplementation in retest.
	store.subs[memSubKey(7, "p1")] = &db.VulnhubSubmission{
		ID: 1, FindingID: 7, ProjectID: "p1", ExternalID: "artex:inst-1:finding:7",
		PlatformVulnID: "v1", PlatformCode: "R-01", State: db.VulnhubStateFailed,
	}
	changed := serverTestView()
	changed.Title = "反射型 XSS（补料）"
	api2 := &fakeVulnhubAPI{project: &vulnhub.Project{ID: "p1", Status: "retest"}}
	sub2 := newTestSubmitter(api2, store, changed, testVulnhubConfig())
	out, err := sub2.Submit(context.Background(), 7, "", false)
	if err != nil || out.PlatformVulnID != "v1" {
		t.Fatalf("mapped retest finding should be allowed: out=%+v err=%v", out, err)
	}
	if len(api2.pushes) != 1 || api2.pushes[0].ExternalID != "artex:inst-1:finding:7" {
		t.Fatalf("pushes = %+v", api2.pushes)
	}
}

func TestVulnhubSubmitProjectPhaseLocked(t *testing.T) {
	api, store := &fakeVulnhubAPI{project: &vulnhub.Project{ID: "p1", Status: "delivered"}}, newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if se.Status != 409 || se.Code != "PROJECT_TSF_LOCKED" {
		t.Fatalf("error = %+v", se)
	}
	if len(api.uploads) != 0 || len(api.pushes) != 0 {
		t.Fatalf("locked phase made writes: uploads=%d pushes=%d", len(api.uploads), len(api.pushes))
	}
}

func TestVulnhubSubmitTicketCallbackRequiredNoLoop(t *testing.T) {
	api := &fakeVulnhubAPI{pushErr: &vulnhub.APIError{
		Status: 409, Code: "TICKET_CALLBACK_REQUIRED", Message: "active ticket",
		TicketID: "t1", CallbackURL: "https://vh.example/api/v1/report-tickets/t1/callback",
	}}
	store := newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if se.Status != 409 || se.Code != "TICKET_CALLBACK_REQUIRED" || se.TicketID != "t1" || se.CallbackURL == "" {
		t.Fatalf("error = %+v", se)
	}
	if len(api.pushes) != 1 {
		t.Fatalf("must not loop push on active ticket: pushes=%d", len(api.pushes))
	}
	saved, _ := store.GetVulnhubSubmission(context.Background(), 7, "p1")
	if saved.State != db.VulnhubStateFailed || saved.LastErrorCode != "TICKET_CALLBACK_REQUIRED" {
		t.Fatalf("saved = %+v", saved)
	}
	if !strings.Contains(strings.Join(store.eventKinds(), ","), "ticket_callback_required") {
		t.Fatalf("events = %v", store.eventKinds())
	}
}

func TestVulnhubSubmitPlatform400MissingBecomes422(t *testing.T) {
	api := &fakeVulnhubAPI{pushErr: &vulnhub.APIError{
		Status: 400, Code: "VULN_ELEMENTS_MISSING", Message: "缺少要素",
		Missing: []vulnhub.Missing{{Key: "pocPackets", Label: "报文", Hint: "补报文"}},
	}}
	store := newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if se.Status != 422 || se.Code != "VULN_ELEMENTS_MISSING" || len(se.Missing) != 1 {
		t.Fatalf("error = %+v", se)
	}
	saved, _ := store.GetVulnhubSubmission(context.Background(), 7, "p1")
	if saved.State != db.VulnhubStateBlocked {
		t.Fatalf("state = %q", saved.State)
	}
}

func TestVulnhubSubmitUpload401Halts(t *testing.T) {
	api := &fakeVulnhubAPI{uploadErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	store := newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if !se.Halted || se.Status != 502 {
		t.Fatalf("error = %+v", se)
	}
	if store.halt == nil || store.halt.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("halt = %+v", store.halt)
	}
	if len(api.pushes) != 0 {
		t.Fatal("push must not run after evidence upload 401")
	}
}

func TestVulnhubSubmitProjectAllowList(t *testing.T) {
	api, store := &fakeVulnhubAPI{}, newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "p2", false)
	se := asSubmitError(t, err)
	if se.Status != 403 || se.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("error = %+v", se)
	}
	if api.calls != 0 {
		t.Fatalf("denied project made remote calls: %d", api.calls)
	}
}

func TestVulnhubSubmitNotConfiguredAndNotFound(t *testing.T) {
	api, store := &fakeVulnhubAPI{}, newMemVulnhubStore()
	cfg := testVulnhubConfig()
	cfg.BaseURL, cfg.APIKey = "", ""
	sub := newTestSubmitter(api, store, serverTestView(), cfg)
	if _, err := sub.Submit(context.Background(), 7, "", false); asSubmitError(t, err).Code != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("err = %v", err)
	}
	sub2 := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	sub2.build = func(context.Context, int64) (*vulnhub.FindingView, error) { return nil, errVulnhubFindingNotFound }
	if se := asSubmitError(t, func() error { _, e := sub2.Submit(context.Background(), 99, "", false); return e }()); se.Status != 404 {
		t.Fatalf("err = %+v", se)
	}
}

func TestVulnhubSubmitNonSubmittableStatus(t *testing.T) {
	api, store := &fakeVulnhubAPI{}, newMemVulnhubStore()
	view := serverTestView()
	view.Status = db.FindingFalsePositive
	sub := newTestSubmitter(api, store, view, testVulnhubConfig())
	_, err := sub.Submit(context.Background(), 7, "", false)
	se := asSubmitError(t, err)
	if se.Status != 409 || se.Code != "FINDING_NOT_SUBMITTABLE" || api.calls != 0 {
		t.Fatalf("error = %+v calls=%d", se, api.calls)
	}
}
