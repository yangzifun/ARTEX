package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// --- fakes (no PostgreSQL, no network) ---

type retestPushCall struct {
	vulnID string
	input  vulnhub.PushRetestInput
}

type ticketCallbackCall struct {
	ticketID string
	input    vulnhub.TicketCallbackInput
}

// fakeVulnhubRetestAPI implements vulnhubRetestAPI. The existing submission
// fakes in vulnhub_test.go stay untouched because the retest interface is
// separate.
type fakeVulnhubRetestAPI struct {
	mu    sync.Mutex
	calls int

	pending        *vulnhub.VulnList
	pendingErr     error
	pendingProject string

	snapshot       json.RawMessage
	snapshotErr    error
	snapshotVulnID string

	retests       []vulnhub.Retest
	retestsErr    error
	retestsVulnID string

	retestPushes []retestPushCall

	callbackResult json.RawMessage
	callbackErr    error
	callbacks      []ticketCallbackCall

	// Ticket-resolution surface (v19, P3-7: retest rides the ticket callback).
	ticketList      *vulnhub.TicketList
	ticketListErr   error
	ticketDetails   map[string]*vulnhub.TicketDetail
	ticketDetailErr error
	ticketProjectID string // default p1
	ticketTargetID  string // default v1
	noTicket        bool
}

func (f *fakeVulnhubRetestAPI) ListRetestPending(_ context.Context, projectID string) (*vulnhub.VulnList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.pendingProject = projectID
	if f.pendingErr != nil {
		return nil, f.pendingErr
	}
	if f.pending != nil {
		return f.pending, nil
	}
	return &vulnhub.VulnList{}, nil
}

func (f *fakeVulnhubRetestAPI) GetInitialSnapshot(_ context.Context, vulnID string) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.snapshotVulnID = vulnID
	if f.snapshotErr != nil {
		return nil, f.snapshotErr
	}
	if len(f.snapshot) == 0 {
		return json.RawMessage(`{}`), nil
	}
	out := make(json.RawMessage, len(f.snapshot))
	copy(out, f.snapshot)
	return out, nil
}

func (f *fakeVulnhubRetestAPI) ListRetests(_ context.Context, vulnID string) ([]vulnhub.Retest, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.retestsVulnID = vulnID
	if f.retestsErr != nil {
		return nil, f.retestsErr
	}
	if f.retests == nil {
		return []vulnhub.Retest{}, nil
	}
	return f.retests, nil
}

func (f *fakeVulnhubRetestAPI) CallbackTicket(_ context.Context, ticketID string, in vulnhub.TicketCallbackInput) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.callbacks = append(f.callbacks, ticketCallbackCall{ticketID: ticketID, input: in})
	// Record the retest payload carried by the callback so the existing
	// payload assertions keep working after the P3-7 rerouting.
	if len(in.Retest) > 0 {
		var p vulnhub.PushRetestInput
		if json.Unmarshal(in.Retest, &p) == nil {
			target := f.ticketTargetID
			if target == "" {
				target = "v1"
			}
			f.retestPushes = append(f.retestPushes, retestPushCall{vulnID: target, input: p})
		}
	}
	if f.callbackErr != nil {
		return nil, f.callbackErr
	}
	if len(f.callbackResult) > 0 {
		out := make(json.RawMessage, len(f.callbackResult))
		copy(out, f.callbackResult)
		return out, nil
	}
	return json.RawMessage(`{"ok":true}`), nil
}

func (f *fakeVulnhubRetestAPI) ListTicketsFiltered(_ context.Context, filter vulnhub.TicketListFilter) (*vulnhub.TicketList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.ticketListErr != nil {
		return nil, f.ticketListErr
	}
	if f.ticketList != nil {
		return f.ticketList, nil
	}
	if f.noTicket {
		return &vulnhub.TicketList{}, nil
	}
	project := f.ticketProjectID
	if project == "" {
		project = "p1"
	}
	target := f.ticketTargetID
	if target == "" {
		target = "v1"
	}
	return &vulnhub.TicketList{Items: []vulnhub.Ticket{{
		ID: "t-1", ProjectID: project, TargetType: "vuln", TargetID: target, Status: "open",
	}}, Total: 1}, nil
}

func (f *fakeVulnhubRetestAPI) GetTicketDetail(_ context.Context, ticketID string) (*vulnhub.TicketDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.ticketDetailErr != nil {
		return nil, f.ticketDetailErr
	}
	if d, ok := f.ticketDetails[ticketID]; ok {
		return d, nil
	}
	project := f.ticketProjectID
	if project == "" {
		project = "p1"
	}
	target := f.ticketTargetID
	if target == "" {
		target = "v1"
	}
	return &vulnhub.TicketDetail{
		Ticket:         vulnhub.Ticket{ID: ticketID, ProjectID: project, TargetType: "vuln", TargetID: target, Status: "open"},
		IsRetestTicket: true,
	}, nil
}

// --- helpers ---

func newTestRetester(api *fakeVulnhubRetestAPI, store *memVulnhubStore, view *vulnhub.FindingView, cfg config.Vulnhub) *vulnhubRetester {
	return &vulnhubRetester{
		cfg: cfg, api: api, store: store,
		build: func(context.Context, int64) (*vulnhub.FindingView, error) {
			if view == nil {
				return nil, errVulnhubFindingNotFound
			}
			return view, nil
		},
		now:     func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) },
		keyHash: vulnhubKeyHash(cfg.APIKey),
	}
}

func seedMappedFinding(store *memVulnhubStore, findingID int64, projectID, vulnID string) {
	store.subs[memSubKey(findingID, projectID)] = &db.VulnhubSubmission{
		ID: 42, FindingID: findingID, ProjectID: projectID,
		ExternalID:     fmt.Sprintf("artex:inst-1:finding:%d", findingID),
		PlatformVulnID: vulnID, PlatformCode: "R-01", State: db.VulnhubStateSubmitted,
	}
}

func retestStrPtr(s string) *string { return &s }
func retestBoolPtr(b bool) *bool    { return &b }

func retestPairedCase() vulnhub.VulnTestCase {
	return vulnhub.VulnTestCase{
		Order: 1, Name: "修复后重放",
		Request:  "POST /search HTTP/1.1\r\nHost: target.example\r\n\r\nq=<script>alert(1)</script>",
		Response: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>search</h1><p>no reflection</p>",
	}
}

func validFixedRetestRequest() *vulnhubRetestRequest {
	return &vulnhubRetestRequest{
		VulnID: "v1", Result: "fixed",
		Summary:    "已修复：重放原 payload 不再触发脚本执行",
		Notes:      "复测请求与响应均为本轮抓取",
		Method:     "manual",
		Evidences:  []vulnhub.RetestEvidence{{EvidenceID: "ev-fix", Role: "fix"}},
		TestCases:  []vulnhub.VulnTestCase{retestPairedCase()},
		RetestDate: "2026-12-23T10:00:00+08:00",
		RetesterID: "u-1",
	}
}

func asRetestError(t *testing.T, err error) *vulnhubRetestError {
	t.Helper()
	var re *vulnhubRetestError
	if !errors.As(err, &re) {
		t.Fatalf("error type = %T (%v), want *vulnhubRetestError", err, err)
	}
	return re
}

func retestFactoryFor(rt *vulnhubRetester) vulnhubRetesterFactory {
	return func() (*vulnhubRetester, error) { return rt, nil }
}

// findStoreEvent returns the most recent event of one kind in the memory store.
func findStoreEvent(store *memVulnhubStore, kind string) *db.VulnhubEvent {
	store.mu.Lock()
	defer store.mu.Unlock()
	var found *db.VulnhubEvent
	for _, e := range store.events {
		if e.Kind == kind {
			found = e
		}
	}
	return found
}

func doRetestHTTP(t *testing.T, rt *vulnhubRetester, findingID, body string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/"+findingID+"/vulnhub/retest", strings.NewReader(body))
	req.SetPathValue("id", findingID)
	rec := httptest.NewRecorder()
	s.handleVulnhubRetestFinding(rec, req, retestFactoryFor(rt))
	return rec
}

func doTicketCallbackHTTP(t *testing.T, rt *vulnhubRetester, findingID, body string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/"+findingID+"/vulnhub/ticket-callback", strings.NewReader(body))
	req.SetPathValue("id", findingID)
	rec := httptest.NewRecorder()
	s.handleVulnhubTicketCallback(rec, req, retestFactoryFor(rt))
	return rec
}

func decodeRetestJSON(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
}

// --- pending ---

func TestVulnhubRetestPendingProjectResolution(t *testing.T) {
	api := &fakeVulnhubRetestAPI{pending: &vulnhub.VulnList{
		Items: []vulnhub.Vuln{{ID: "v1", FlowState: "retest_pending"}, {ID: "v2", FlowState: "retest_pending"}},
		Total: 2, Page: 1, PageSize: 200,
	}}
	rt := newTestRetester(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	ctx := context.Background()

	list, projectID, err := rt.Pending(ctx, "")
	if err != nil {
		t.Fatalf("Pending: %v", err)
	}
	if projectID != "p1" || api.pendingProject != "p1" {
		t.Fatalf("project = %q / api saw %q, want p1 default", projectID, api.pendingProject)
	}
	if len(list.Items) != 2 || list.Total != 2 || list.Items[0].FlowState != "retest_pending" {
		t.Fatalf("list = %+v", list)
	}

	// Explicit project that is in the allowlist is fine.
	if _, pid, err := rt.Pending(ctx, "p1"); err != nil || pid != "p1" {
		t.Fatalf("explicit project: pid=%q err=%v", pid, err)
	}

	// A project outside vulnhub.projectIds is rejected with zero remote calls.
	before := api.calls
	_, _, err = rt.Pending(ctx, "p2")
	if re := asRetestError(t, err); re.Status != http.StatusForbidden || re.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("denied project error = %+v", re)
	}
	if api.calls != before {
		t.Fatalf("denied project reached the platform: calls %d -> %d", before, api.calls)
	}

	// Multiple allowed projects with no default => the caller must pick one.
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = []string{"p1", "p3"}
	cfg.DefaultProjectID = ""
	rt2 := newTestRetester(&fakeVulnhubRetestAPI{}, newMemVulnhubStore(), serverTestView(), cfg)
	if _, _, err := rt2.Pending(ctx, ""); asRetestError(t, err).Code != "PROJECT_REQUIRED" {
		t.Fatalf("missing default should be PROJECT_REQUIRED: %v", err)
	}

	// Not configured => 503 with the stable code.
	cfg3 := testVulnhubConfig()
	cfg3.BaseURL, cfg3.APIKey = "", ""
	rt3 := newTestRetester(api, newMemVulnhubStore(), serverTestView(), cfg3)
	if re := asRetestError(t, func() error { _, _, e := rt3.Pending(ctx, ""); return e }()); re.Status != http.StatusServiceUnavailable || re.Code != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("unconfigured error = %+v", re)
	}
}

func TestVulnhubRetestPendingHandler(t *testing.T) {
	api := &fakeVulnhubRetestAPI{pending: &vulnhub.VulnList{
		Items: []vulnhub.Vuln{{ID: "v1", Title: "SQL 注入", FlowState: "retest_pending"}},
		Total: 1, Page: 1, PageSize: 200,
	}}
	rt := newTestRetester(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	s := &Server{}

	req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/retest/pending?projectId=p1", nil)
	rec := httptest.NewRecorder()
	s.handleVulnhubRetestPending(rec, req, retestFactoryFor(rt))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK        bool           `json:"ok"`
		ProjectID string         `json:"project_id"`
		Items     []vulnhub.Vuln `json:"items"`
		Total     int            `json:"total"`
		Page      int            `json:"page"`
		PageSize  int            `json:"page_size"`
	}
	decodeRetestJSON(t, rec, &body)
	if !body.OK || body.ProjectID != "p1" || len(body.Items) != 1 || body.Items[0].ID != "v1" ||
		body.Total != 1 || body.Page != 1 || body.PageSize != 200 {
		t.Fatalf("body = %+v", body)
	}

	// Factory failure (config/DB unavailable) => 503 with a stable code.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/vulnhub/retest/pending", nil)
	s.handleVulnhubRetestPending(rec, req, func() (*vulnhubRetester, error) { return nil, errors.New("VulnHub 未配置") })
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable status=%d body=%s", rec.Code, rec.Body.String())
	}
	var errBody map[string]any
	decodeRetestJSON(t, rec, &errBody)
	if errBody["code"] != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("unavailable body = %v", errBody)
	}
}

// --- snapshot / history ---

func TestVulnhubRetestSnapshotAndHistory(t *testing.T) {
	snapshot := json.RawMessage(`{"id":"v1","title":"初测快照","testCases":[{"request":"req","response":"resp"}]}`)
	api := &fakeVulnhubRetestAPI{
		snapshot: snapshot,
		retests: []vulnhub.Retest{{
			ID: "r1", VulnID: "v1", Round: 1, Result: "unfixed", VulnStatus: "unfixed",
			Summary: "仍存在", CreatedAt: "2026-12-20T10:00:00Z",
		}},
	}
	rt := newTestRetester(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	ctx := context.Background()

	raw, err := rt.Snapshot(ctx, "v1")
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if string(raw) != string(snapshot) || api.snapshotVulnID != "v1" {
		t.Fatalf("snapshot=%s api saw %q", raw, api.snapshotVulnID)
	}

	items, err := rt.History(ctx, "v1")
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if len(items) != 1 || items[0].ID != "r1" || items[0].Round != 1 || api.retestsVulnID != "v1" {
		t.Fatalf("items=%+v api saw %q", items, api.retestsVulnID)
	}

	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/retest/v1/snapshot", nil)
	req.SetPathValue("vulnId", "v1")
	rec := httptest.NewRecorder()
	s.handleVulnhubRetestSnapshot(rec, req, retestFactoryFor(rt))
	if rec.Code != http.StatusOK {
		t.Fatalf("snapshot status=%d body=%s", rec.Code, rec.Body.String())
	}
	var snapBody struct {
		OK       bool           `json:"ok"`
		VulnID   string         `json:"vuln_id"`
		Snapshot map[string]any `json:"snapshot"`
	}
	decodeRetestJSON(t, rec, &snapBody)
	if !snapBody.OK || snapBody.VulnID != "v1" || snapBody.Snapshot["title"] != "初测快照" {
		t.Fatalf("snapshot body = %+v", snapBody)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/vulnhub/retest/v1/history", nil)
	req.SetPathValue("vulnId", "v1")
	rec = httptest.NewRecorder()
	s.handleVulnhubRetestHistory(rec, req, retestFactoryFor(rt))
	if rec.Code != http.StatusOK {
		t.Fatalf("history status=%d body=%s", rec.Code, rec.Body.String())
	}
	var histBody struct {
		OK     bool             `json:"ok"`
		VulnID string           `json:"vuln_id"`
		Items  []vulnhub.Retest `json:"items"`
		Total  int              `json:"total"`
	}
	decodeRetestJSON(t, rec, &histBody)
	if !histBody.OK || histBody.VulnID != "v1" || len(histBody.Items) != 1 || histBody.Total != 1 || histBody.Items[0].Result != "unfixed" {
		t.Fatalf("history body = %+v", histBody)
	}
}

func TestVulnhubRetestSnapshotNotFoundAndReadErrors(t *testing.T) {
	ctx := context.Background()
	s := &Server{}

	api := &fakeVulnhubRetestAPI{snapshotErr: vulnhub.ErrNotFound}
	rt := newTestRetester(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	_, err := rt.Snapshot(ctx, "missing")
	re := asRetestError(t, err)
	if re.Status != http.StatusNotFound || re.Code != "RETEST_SNAPSHOT_NOT_FOUND" {
		t.Fatalf("snapshot 404 error = %+v", re)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/retest/missing/snapshot", nil)
	req.SetPathValue("vulnId", "missing")
	rec := httptest.NewRecorder()
	s.handleVulnhubRetestSnapshot(rec, req, retestFactoryFor(rt))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("snapshot handler status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	decodeRetestJSON(t, rec, &body)
	if body["code"] != "RETEST_SNAPSHOT_NOT_FOUND" {
		t.Fatalf("snapshot 404 body = %v", body)
	}

	// A non-JSON snapshot is rejected instead of being embedded in our response.
	apiBad := &fakeVulnhubRetestAPI{snapshot: json.RawMessage(`not-json`)}
	rtBad := newTestRetester(apiBad, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	if re := asRetestError(t, func() error { _, e := rtBad.Snapshot(ctx, "v1"); return e }()); re.Status != http.StatusBadGateway || re.Code != "VULNHUB_BAD_SNAPSHOT" {
		t.Fatalf("bad snapshot error = %+v", re)
	}

	// History preserves a platform 404 code and message.
	api404 := &fakeVulnhubRetestAPI{retestsErr: &vulnhub.APIError{Status: 404, Code: "VULN_NOT_FOUND", Message: "vuln not found"}}
	rt404 := newTestRetester(api404, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	if re := asRetestError(t, func() error { _, e := rt404.History(ctx, "v1"); return e }()); re.Status != http.StatusNotFound || re.Code != "VULN_NOT_FOUND" {
		t.Fatalf("history 404 error = %+v", re)
	}

	// Empty vuln id is a local 400 and never calls the platform.
	before := api.calls
	if _, err := rt.Snapshot(ctx, "  "); asRetestError(t, err).Code != "VULN_ID_REQUIRED" {
		t.Fatalf("empty snapshot id error = %v", err)
	}
	if _, err := rt.History(ctx, "  "); asRetestError(t, err).Code != "VULN_ID_REQUIRED" {
		t.Fatalf("empty history id error = %v", err)
	}
	if api.calls != before {
		t.Fatalf("empty vuln id made a remote call: %d -> %d", before, api.calls)
	}
}

// --- retest: success / mapping ---

func TestVulnhubRetestSuccess(t *testing.T) {
	api := &fakeVulnhubRetestAPI{callbackResult: json.RawMessage(`{"ok":true,"retestId":"rt-2","round":2,"vulnStatus":"fixed","isFixed":true}`)}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())

	out, err := rt.Retest(context.Background(), 7, validFixedRetestRequest())
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if out.FindingID != 7 || out.ProjectID != "p1" || out.VulnID != "v1" || out.Result != "fixed" {
		t.Fatalf("outcome identity = %+v", out)
	}
	if out.Retest == nil || out.Retest.RetestID != "rt-2" || out.Retest.Round != 2 {
		t.Fatalf("outcome receipt = %+v", out.Retest)
	}
	if out.VulnStatus == nil || *out.VulnStatus != "fixed" || out.IsFixed == nil || !*out.IsFixed {
		t.Fatalf("outcome D100 = %v / %v", out.VulnStatus, out.IsFixed)
	}
	if !out.Gate.OK {
		t.Fatalf("gate = %+v", out.Gate)
	}
	// v19 (P3-7): list tickets + probe detail + one callback carrying retest.
	if api.calls != 3 || len(api.retestPushes) != 1 || len(api.callbacks) != 1 {
		t.Fatalf("expected exactly one callback retest: calls=%d pushes=%d callbacks=%d", api.calls, len(api.retestPushes), len(api.callbacks))
	}
	call := api.retestPushes[0]
	if call.vulnID != "v1" {
		t.Fatalf("callback retest vuln = %q", call.vulnID)
	}
	if api.callbacks[0].ticketID != "t-1" {
		t.Fatalf("callback ticket = %q", api.callbacks[0].ticketID)
	}
	if len(api.callbacks[0].input.Fields) != 0 || len(api.callbacks[0].input.TestCases) != 0 || len(api.callbacks[0].input.EvidenceIDs) != 0 {
		t.Fatalf("retest callback must carry only the retest member: %+v", api.callbacks[0].input)
	}
	p := call.input
	if p.Result != "fixed" || p.VulnStatus == nil || *p.VulnStatus != "fixed" || p.IsFixed == nil || !*p.IsFixed {
		t.Fatalf("payload D100 = %+v", p)
	}
	if len(p.Evidences) != 1 || p.Evidences[0].EvidenceID != "ev-fix" || p.Evidences[0].Role != "fix" {
		t.Fatalf("payload evidences = %+v", p.Evidences)
	}
	if len(p.TestCases) != 1 || !strings.Contains(p.TestCases[0].Request, "POST /search") {
		t.Fatalf("payload testCases = %+v", p.TestCases)
	}
	if p.Summary == "" || p.Notes == "" || p.Method != "manual" || p.RetesterID != "u-1" || p.RetestDate == "" {
		t.Fatalf("payload metadata = %+v", p)
	}

	kinds := strings.Join(store.eventKinds(), ",")
	if !strings.Contains(kinds, "retest_submitting") || !strings.Contains(kinds, "retest_submitted") {
		t.Fatalf("events = %s", kinds)
	}
	if strings.Contains(kinds, "retest_gate_failed") || strings.Contains(kinds, "retest_failed") {
		t.Fatalf("unexpected failure events: %s", kinds)
	}
	subEv := findStoreEvent(store, "retest_submitted")
	if subEv == nil || subEv.SubmissionID != 42 || subEv.FindingID != 7 {
		t.Fatalf("retest_submitted event = %+v", subEv)
	}
	var detail map[string]any
	if err := json.Unmarshal(subEv.Detail, &detail); err != nil {
		t.Fatalf("event detail: %v", err)
	}
	if detail["retest_id"] != "rt-2" || detail["round"].(float64) != 2 || detail["vuln_id"] != "v1" || detail["result"] != "fixed" {
		t.Fatalf("retest_submitted detail = %v", detail)
	}
	if detail["retester_id"] != "u-1" || detail["retest_date"] != "2026-12-23T10:00:00+08:00" {
		t.Fatalf("retest_submitted metadata = %v", detail)
	}
}

func TestVulnhubRetestHandlerSuccess(t *testing.T) {
	api := &fakeVulnhubRetestAPI{callbackResult: json.RawMessage(`{"ok":true,"retestId":"rt-2","round":2,"vulnStatus":"fixed","isFixed":true}`)}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())

	body, err := json.Marshal(validFixedRetestRequest())
	if err != nil {
		t.Fatal(err)
	}
	rec := doRetestHTTP(t, rt, "7", string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		OK         bool                      `json:"ok"`
		FindingID  int64                     `json:"finding_id"`
		ProjectID  string                    `json:"project_id"`
		VulnID     string                    `json:"vuln_id"`
		Result     string                    `json:"result"`
		RetestID   string                    `json:"retest_id"`
		Round      int                       `json:"round"`
		VulnStatus *string                   `json:"vuln_status"`
		IsFixed    *bool                     `json:"is_fixed"`
		Retest     *vulnhub.PushRetestResult `json:"retest"`
		Gate       vulnhub.GateResult        `json:"gate"`
	}
	decodeRetestJSON(t, rec, &got)
	if !got.OK || got.FindingID != 7 || got.ProjectID != "p1" || got.VulnID != "v1" || got.Result != "fixed" {
		t.Fatalf("response identity = %+v", got)
	}
	if got.RetestID != "rt-2" || got.Round != 2 || got.VulnStatus == nil || *got.VulnStatus != "fixed" ||
		got.IsFixed == nil || !*got.IsFixed || got.Retest == nil || got.Retest.Round != 2 || !got.Gate.OK {
		t.Fatalf("response receipt = %+v", got)
	}
}

func TestVulnhubRetestRequiresMappedSubmission(t *testing.T) {
	ctx := context.Background()
	req := validFixedRetestRequest()

	// 1) No submission row at all.
	api := &fakeVulnhubRetestAPI{}
	store := newMemVulnhubStore()
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
	_, err := rt.Retest(ctx, 7, req)
	re := asRetestError(t, err)
	if re.Status != http.StatusConflict || re.Code != "RETEST_REQUIRES_SUBMISSION" {
		t.Fatalf("unmapped error = %+v", re)
	}
	if api.calls != 0 {
		t.Fatalf("unmapped finding made remote calls: %d", api.calls)
	}
	if ev := findStoreEvent(store, "retest_requires_submission"); ev == nil || ev.FindingID != 7 {
		t.Fatalf("missing retest_requires_submission event: %+v", ev)
	}

	// 2) A row that never produced a platform vuln id is not a mapping.
	store2 := newMemVulnhubStore()
	store2.subs[memSubKey(7, "p1")] = &db.VulnhubSubmission{
		ID: 5, FindingID: 7, ProjectID: "p1", ExternalID: "artex:inst-1:finding:7",
		State: db.VulnhubStateBlocked,
	}
	api2 := &fakeVulnhubRetestAPI{}
	rt2 := newTestRetester(api2, store2, serverTestView(), testVulnhubConfig())
	if _, err := rt2.Retest(ctx, 7, req); asRetestError(t, err).Code != "RETEST_REQUIRES_SUBMISSION" {
		t.Fatalf("unsubmitted mapping error = %v", err)
	}
	if api2.calls != 0 {
		t.Fatalf("unsubmitted mapping made remote calls: %d", api2.calls)
	}

	// 3) A mapping in another project does not authorize the default project...
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = []string{"p1", "p2"}
	cfg.DefaultProjectID = "p1"
	store3 := newMemVulnhubStore()
	seedMappedFinding(store3, 7, "p2", "v1")
	api3 := &fakeVulnhubRetestAPI{}
	rt3 := newTestRetester(api3, store3, serverTestView(), cfg)
	if _, err := rt3.Retest(ctx, 7, req); asRetestError(t, err).Code != "RETEST_REQUIRES_SUBMISSION" {
		t.Fatalf("cross-project mapping should not authorize p1: %v", err)
	}
	if api3.calls != 0 {
		t.Fatalf("cross-project mapping made remote calls: %d", api3.calls)
	}

	// ...but naming the project of the mapping allows it.
	req2 := validFixedRetestRequest()
	req2.ProjectID = "p2"
	api3.ticketProjectID = "p2"
	api3.callbackResult = json.RawMessage(`{"ok":true,"retestId":"rt-p2","round":1,"vulnStatus":"fixed","isFixed":true}`)
	out, err := rt3.Retest(ctx, 7, req2)
	if err != nil {
		t.Fatalf("mapped project retest: %v", err)
	}
	if out.ProjectID != "p2" || out.Retest == nil || out.Retest.RetestID != "rt-p2" {
		t.Fatalf("outcome = %+v", out)
	}
	if api3.calls != 3 || len(api3.retestPushes) != 1 {
		t.Fatalf("expected one callback retest: calls=%d pushes=%d", api3.calls, len(api3.retestPushes))
	}
}

func TestVulnhubRetestVulnIDMustMatchMapping(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubRetestAPI{}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())

	req := validFixedRetestRequest()
	req.VulnID = "v-other"
	_, err := rt.Retest(ctx, 7, req)
	re := asRetestError(t, err)
	if re.Status != http.StatusConflict || re.Code != "RETEST_VULN_MISMATCH" {
		t.Fatalf("mismatch error = %+v", re)
	}
	if api.calls != 0 {
		t.Fatalf("vuln mismatch made remote calls: %d", api.calls)
	}
	if ev := findStoreEvent(store, "retest_vuln_mismatch"); ev == nil {
		t.Fatal("missing retest_vuln_mismatch event")
	}

	req = validFixedRetestRequest()
	req.VulnID = "   "
	_, err = rt.Retest(ctx, 7, req)
	if re := asRetestError(t, err); re.Status != http.StatusBadRequest || re.Code != "VULN_ID_REQUIRED" {
		t.Fatalf("empty vulnId error = %+v", re)
	}
	if api.calls != 0 {
		t.Fatalf("empty vulnId made remote calls: %d", api.calls)
	}
}

// --- retest: local gate, D100, evidence rules ---

func TestVulnhubRetestLocalGateBlocksWithZeroRemoteCalls(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name    string
		mutate  func(*vulnhubRetestRequest)
		wantKey string
	}{
		{"fixed without this-round proof", func(r *vulnhubRetestRequest) { r.TestCases = nil; r.POC = "" }, "retestPackets"},
		{"fixed with only existence evidence", func(r *vulnhubRetestRequest) {
			r.Evidences = []vulnhub.RetestEvidence{{EvidenceID: "ev1", Role: "existence"}}
		}, "retestEvidence"},
		{"unfixed without evidence", func(r *vulnhubRetestRequest) { r.Result = "unfixed"; r.Evidences = nil; r.EvidenceIDs = nil }, "retestEvidence"},
		{"unverifiable short summary", func(r *vulnhubRetestRequest) {
			r.Result = "unverifiable"
			r.Evidences = nil
			r.TestCases = nil
			r.Summary = "太短"
		}, "summary"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubRetestAPI{}
			store := newMemVulnhubStore()
			seedMappedFinding(store, 7, "p1", "v1")
			rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
			req := validFixedRetestRequest()
			tc.mutate(req)
			_, err := rt.Retest(ctx, 7, req)
			re := asRetestError(t, err)
			if re.Status != http.StatusUnprocessableEntity || re.Code != "LOCAL_RETEST_GATE_FAILED" {
				t.Fatalf("gate error = %+v", re)
			}
			found := false
			for _, m := range re.Missing {
				if m.Key == tc.wantKey {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %q in %+v", tc.wantKey, re.Missing)
			}
			if api.calls != 0 || len(api.retestPushes) != 0 {
				t.Fatalf("gate-blocked retest performed remote calls: calls=%d pushes=%d", api.calls, len(api.retestPushes))
			}
			if findStoreEvent(store, "retest_submitting") != nil {
				t.Fatal("gate-blocked retest recorded retest_submitting")
			}
			ev := findStoreEvent(store, "retest_gate_failed")
			if ev == nil || ev.SubmissionID != 42 {
				t.Fatalf("gate_failed event = %+v", ev)
			}
			var detail map[string]any
			if err := json.Unmarshal(ev.Detail, &detail); err != nil {
				t.Fatalf("gate_failed detail: %v", err)
			}
			if _, ok := detail["missing"]; !ok {
				t.Fatalf("gate_failed detail has no missing: %v", detail)
			}
		})
	}
}

func TestVulnhubRetestD100StatusOverrides(t *testing.T) {
	ctx := context.Background()
	longSummary := strings.Repeat("目标环境已下线，无法验证。", 3)

	mismatch := []struct {
		name   string
		mutate func(*vulnhubRetestRequest)
	}{
		{"fixed with partial status", func(r *vulnhubRetestRequest) { r.VulnStatus = json.RawMessage(`"partial"`) }},
		{"fixed with isFixed=false", func(r *vulnhubRetestRequest) { r.IsFixed = json.RawMessage(`false`) }},
		{"fixed with explicit null status", func(r *vulnhubRetestRequest) { r.VulnStatus = json.RawMessage(`null`) }},
		{"unfixed with isFixed=true", func(r *vulnhubRetestRequest) {
			r.Result = "unfixed"
			r.Evidences = []vulnhub.RetestEvidence{{EvidenceID: "ev-e", Role: "existence"}}
			r.IsFixed = json.RawMessage(`true`)
		}},
		{"unfixed with fixed status", func(r *vulnhubRetestRequest) {
			r.Result = "unfixed"
			r.Evidences = []vulnhub.RetestEvidence{{EvidenceID: "ev-e", Role: "existence"}}
			r.VulnStatus = json.RawMessage(`"fixed"`)
		}},
		{"partial with closed status", func(r *vulnhubRetestRequest) {
			r.Result = "partial"
			r.Evidences = []vulnhub.RetestEvidence{{EvidenceID: "ev-e", Role: "existence"}}
			r.VulnStatus = json.RawMessage(`"closed"`)
		}},
		{"unverifiable with fixed status", func(r *vulnhubRetestRequest) {
			r.Result = "unverifiable"
			r.Evidences = nil
			r.TestCases = nil
			r.Summary = longSummary
			r.VulnStatus = json.RawMessage(`"fixed"`)
		}},
		{"unverifiable with isFixed=false", func(r *vulnhubRetestRequest) {
			r.Result = "unverifiable"
			r.Evidences = nil
			r.TestCases = nil
			r.Summary = longSummary
			r.IsFixed = json.RawMessage(`false`)
		}},
	}
	for _, tc := range mismatch {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubRetestAPI{}
			store := newMemVulnhubStore()
			seedMappedFinding(store, 7, "p1", "v1")
			rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
			req := validFixedRetestRequest()
			tc.mutate(req)
			_, err := rt.Retest(ctx, 7, req)
			re := asRetestError(t, err)
			if re.Status != http.StatusBadRequest || re.Code != "RETEST_STATUS_MISMATCH" {
				t.Fatalf("D100 error = %+v", re)
			}
			if api.calls != 0 || len(api.retestPushes) != 0 {
				t.Fatalf("D100 mismatch reached the platform: calls=%d", api.calls)
			}
			if findStoreEvent(store, "retest_status_mismatch") == nil {
				t.Fatal("missing retest_status_mismatch event")
			}
			if findStoreEvent(store, "retest_submitting") != nil {
				t.Fatal("D100 mismatch recorded retest_submitting")
			}
		})
	}

	consistent := []struct {
		name       string
		mutate     func(*vulnhubRetestRequest)
		wantStatus *string
		wantFixed  *bool
	}{
		{"unfixed with closed status", func(r *vulnhubRetestRequest) {
			r.Result = "unfixed"
			r.Evidences = []vulnhub.RetestEvidence{{EvidenceID: "ev-e", Role: "existence"}}
			r.VulnStatus = json.RawMessage(`"closed"`)
			r.IsFixed = json.RawMessage(`false`)
		}, retestStrPtr("closed"), retestBoolPtr(false)},
		{"unfixed default derivation", func(r *vulnhubRetestRequest) {
			r.Result = "unfixed"
			r.Evidences = []vulnhub.RetestEvidence{{EvidenceID: "ev-e", Role: "existence"}}
		}, retestStrPtr("unfixed"), retestBoolPtr(false)},
		{"partial default derivation", func(r *vulnhubRetestRequest) {
			r.Result = "partial"
			r.Evidences = []vulnhub.RetestEvidence{{EvidenceID: "ev-e", Role: "existence"}}
		}, retestStrPtr("partial"), retestBoolPtr(false)},
		{"unverifiable explicit nulls", func(r *vulnhubRetestRequest) {
			r.Result = "unverifiable"
			r.Evidences = nil
			r.TestCases = nil
			r.Summary = longSummary
			r.VulnStatus = json.RawMessage(`null`)
			r.IsFixed = json.RawMessage(`null`)
		}, nil, nil},
		{"unverifiable omitted statuses", func(r *vulnhubRetestRequest) {
			r.Result = "unverifiable"
			r.Evidences = nil
			r.TestCases = nil
			r.Summary = longSummary
		}, nil, nil},
		{"fixed uppercase status normalized", func(r *vulnhubRetestRequest) {
			r.VulnStatus = json.RawMessage(`"FIXED"`)
			r.IsFixed = json.RawMessage(`true`)
		}, retestStrPtr("fixed"), retestBoolPtr(true)},
	}
	for _, tc := range consistent {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubRetestAPI{}
			store := newMemVulnhubStore()
			seedMappedFinding(store, 7, "p1", "v1")
			rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
			req := validFixedRetestRequest()
			tc.mutate(req)
			out, err := rt.Retest(ctx, 7, req)
			if err != nil {
				t.Fatalf("Retest: %v", err)
			}
			if !sameOptString(out.Payload.VulnStatus, tc.wantStatus) || !sameOptBool(out.Payload.IsFixed, tc.wantFixed) {
				t.Fatalf("payload D100 = status %v fixed %v, want %v/%v", out.Payload.VulnStatus, out.Payload.IsFixed, tc.wantStatus, tc.wantFixed)
			}
			if !sameOptString(out.VulnStatus, tc.wantStatus) || !sameOptBool(out.IsFixed, tc.wantFixed) {
				t.Fatalf("outcome D100 = status %v fixed %v, want %v/%v", out.VulnStatus, out.IsFixed, tc.wantStatus, tc.wantFixed)
			}
			if api.calls != 3 || len(api.retestPushes) != 1 {
				t.Fatalf("expected one callback retest: calls=%d pushes=%d", api.calls, len(api.retestPushes))
			}
			if tc.wantStatus == nil || tc.wantFixed == nil {
				// D100 unverifiable: nulls must be explicit on the wire.
				raw, _ := json.Marshal(out.Payload)
				if !strings.Contains(string(raw), `"vulnStatus":null`) || !strings.Contains(string(raw), `"isFixed":null`) {
					t.Fatalf("unverifiable payload lost explicit nulls: %s", raw)
				}
			}
		})
	}
}

func sameOptString(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func sameOptBool(a, b *bool) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func TestVulnhubRetestEvidenceRolesAndPOC(t *testing.T) {
	ctx := context.Background()

	// Roleless evidenceIds use the result-derived role (fixed → fix) and a
	// ≥10-rune POC alone satisfies the this-round proof rule.
	api := &fakeVulnhubRetestAPI{}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
	req := validFixedRetestRequest()
	req.Evidences = nil
	req.EvidenceIDs = []string{"ev-1", "ev-2", "ev-1"}
	req.POC = "curl -s 'https://target.example/search?q=<script>alert(1)</script>'"
	req.TestCases = nil
	out, err := rt.Retest(ctx, 7, req)
	if err != nil {
		t.Fatalf("Retest with POC only: %v", err)
	}
	if len(out.Payload.Evidences) != 2 {
		t.Fatalf("deduped evidenceIds = %+v", out.Payload.Evidences)
	}
	for _, e := range out.Payload.Evidences {
		if e.Role != "fix" {
			t.Fatalf("derived role = %q, want fix", e.Role)
		}
	}
	if len(api.retestPushes) != 1 || api.retestPushes[0].input.POC != req.POC {
		t.Fatalf("POC not forwarded: %+v", api.retestPushes)
	}

	// Explicit role-bearing evidences come first, win over evidenceIds, and
	// duplicate evidence ids collapse.
	api2 := &fakeVulnhubRetestAPI{}
	store2 := newMemVulnhubStore()
	seedMappedFinding(store2, 7, "p1", "v1")
	rt2 := newTestRetester(api2, store2, serverTestView(), testVulnhubConfig())
	req2 := validFixedRetestRequest()
	req2.Evidences = []vulnhub.RetestEvidence{
		{EvidenceID: "ev-fix", Role: "fix"},
		{EvidenceID: "ev-fix-2", Role: "other"},
		{EvidenceID: "ev-same", Role: "fix"},
	}
	req2.EvidenceIDs = []string{"ev-same", "ev-extra"}
	out2, err := rt2.Retest(ctx, 7, req2)
	if err != nil {
		t.Fatalf("Retest with mixed evidences: %v", err)
	}
	want := []vulnhub.RetestEvidence{
		{EvidenceID: "ev-fix", Role: "fix"},
		{EvidenceID: "ev-fix-2", Role: "other"},
		{EvidenceID: "ev-same", Role: "fix"},
		{EvidenceID: "ev-extra", Role: "fix"},
	}
	if len(out2.Payload.Evidences) != len(want) {
		t.Fatalf("merged evidences = %+v, want %+v", out2.Payload.Evidences, want)
	}
	for i := range want {
		if out2.Payload.Evidences[i] != want[i] {
			t.Fatalf("merged evidences[%d] = %+v, want %+v (all %+v)", i, out2.Payload.Evidences[i], want[i], out2.Payload.Evidences)
		}
	}

	// Invalid shapes are local 400s with zero remote writes.
	tooManyIDs := make([]string, 21)
	for i := range tooManyIDs {
		tooManyIDs[i] = fmt.Sprintf("ev-%d", i)
	}
	tooManyEvidences := make([]vulnhub.RetestEvidence, 21)
	for i := range tooManyEvidences {
		tooManyEvidences[i] = vulnhub.RetestEvidence{EvidenceID: fmt.Sprintf("ev-%d", i), Role: "fix"}
	}
	bad := []struct {
		name        string
		evidences   []vulnhub.RetestEvidence
		evidenceIDs []string
		wantCode    string
	}{
		{"invalid role", []vulnhub.RetestEvidence{{EvidenceID: "e1", Role: "bogus"}}, nil, "RETEST_EVIDENCE_ROLE_INVALID"},
		{"empty evidence id", []vulnhub.RetestEvidence{{EvidenceID: "  ", Role: "fix"}}, nil, "RETEST_EVIDENCE_INVALID"},
		{"too many explicit evidences", tooManyEvidences, nil, "RETEST_EVIDENCES_TOO_MANY"},
		{"too many derived evidences", nil, tooManyIDs, "RETEST_EVIDENCES_TOO_MANY"},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubRetestAPI{}
			store := newMemVulnhubStore()
			seedMappedFinding(store, 7, "p1", "v1")
			rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
			r := validFixedRetestRequest()
			r.Evidences = tc.evidences
			r.EvidenceIDs = tc.evidenceIDs
			_, err := rt.Retest(ctx, 7, r)
			re := asRetestError(t, err)
			if re.Status != http.StatusBadRequest || re.Code != tc.wantCode {
				t.Fatalf("error = %+v, want 400 %s", re, tc.wantCode)
			}
			if api.calls != 0 {
				t.Fatalf("invalid evidence reached the platform: %d calls", api.calls)
			}
		})
	}
}

// --- retest: platform error mapping / halt ---

func TestVulnhubRetestPlatformErrorMapping(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name       string
		apiErr     *vulnhub.APIError
		wantStatus int
		wantCode   string
		wantHalted bool
		wantEvent  string
	}{
		{
			"platform 400 evidence required",
			&vulnhub.APIError{Status: 400, Code: "RETEST_EVIDENCE_REQUIRED", Message: "复测证据缺失", Details: `{"key":"retest_fix_evidence_missing","hint":"补 fix 证据"}`},
			400, "RETEST_EVIDENCE_REQUIRED", false, "retest_rejected",
		},
		{
			"platform 400 default code",
			&vulnhub.APIError{Status: 400, Message: "bad request"},
			400, "VULNHUB_BAD_REQUEST", false, "retest_rejected",
		},
		{
			"project denied 403",
			&vulnhub.APIError{Status: 403, Message: "project denied"},
			403, "ARTEX_PROJECT_DENIED", false, "retest_failed",
		},
		{
			"404 vuln not found",
			&vulnhub.APIError{Status: 404, Code: "VULN_NOT_FOUND", Message: "not found"},
			404, "VULN_NOT_FOUND", false, "retest_failed",
		},
		{
			"409 round conflict",
			&vulnhub.APIError{Status: 409, Code: "RETEST_ROUND_CONFLICT", Message: "同时提交"},
			409, "RETEST_ROUND_CONFLICT", false, "retest_failed",
		},
		{
			"429 rate limited",
			&vulnhub.APIError{Status: 429, Message: "slow down"},
			429, "VULNHUB_RATE_LIMITED", false, "retest_failed",
		},
		{
			"500 upstream failure",
			&vulnhub.APIError{Status: 500, Code: "INTERNAL", Message: "boom"},
			502, "INTERNAL", false, "retest_failed",
		},
		{
			"401 revoked key",
			&vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"},
			502, "ARTEX_KEY_REVOKED", true, "retest_halted",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubRetestAPI{callbackErr: tc.apiErr}
			store := newMemVulnhubStore()
			seedMappedFinding(store, 7, "p1", "v1")
			rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
			_, err := rt.Retest(ctx, 7, validFixedRetestRequest())
			re := asRetestError(t, err)
			if re.Status != tc.wantStatus || re.Code != tc.wantCode || re.Halted != tc.wantHalted {
				t.Fatalf("error = status=%d code=%q halted=%v, want %d/%q/%v (%+v)", re.Status, re.Code, re.Halted, tc.wantStatus, tc.wantCode, tc.wantHalted, re)
			}
			if api.calls != 3 || len(api.retestPushes) != 1 {
				t.Fatalf("callback retest must be attempted exactly once: calls=%d pushes=%d", api.calls, len(api.retestPushes))
			}
			if ev := findStoreEvent(store, tc.wantEvent); ev == nil {
				t.Fatalf("missing %q event; events=%v", tc.wantEvent, store.eventKinds())
			}
			if tc.wantHalted && store.halt == nil {
				t.Fatal("401 did not persist halt")
			}
			if !tc.wantHalted && store.halt != nil {
				t.Fatalf("unexpected halt persisted: %+v", store.halt)
			}
		})
	}

	// TICKET_CALLBACK_REQUIRED keeps the ticket hints so the caller can call
	// the ticket-callback endpoint.
	api := &fakeVulnhubRetestAPI{callbackErr: &vulnhub.APIError{
		Status: 409, Code: "TICKET_CALLBACK_REQUIRED", Message: "active ticket",
		TicketID: "t-1", CallbackURL: "https://vh.example/api/v1/report-tickets/t-1/callback",
	}}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
	_, err := rt.Retest(ctx, 7, validFixedRetestRequest())
	re := asRetestError(t, err)
	if re.Status != http.StatusConflict || re.Code != "TICKET_CALLBACK_REQUIRED" || re.TicketID != "t-1" || re.CallbackURL == "" {
		t.Fatalf("ticket callback required error = %+v", re)
	}
}

func TestVulnhubRetestHandlerErrorBody(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubRetestAPI{callbackErr: &vulnhub.APIError{
		Status: 400, Code: "RETEST_EVIDENCE_REQUIRED", Message: "复测证据缺失",
		Missing: []vulnhub.Missing{{Key: "retestEvidence", Label: "复测证据", Hint: "fixed 需 fix 证据"}},
		Details: `{"key":"retest_fix_evidence_missing","hint":"补 fix 证据"}`,
	}}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
	body, _ := json.Marshal(validFixedRetestRequest())
	rec := doRetestHTTP(t, rt, "7", string(body))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		Error          string            `json:"error"`
		Code           string            `json:"code"`
		UpstreamStatus int               `json:"upstream_status"`
		Missing        []vulnhub.Missing `json:"missing"`
		Details        map[string]any    `json:"details"`
	}
	decodeRetestJSON(t, rec, &got)
	if got.Code != "RETEST_EVIDENCE_REQUIRED" || got.UpstreamStatus != 400 || len(got.Missing) != 1 || got.Missing[0].Key != "retestEvidence" {
		t.Fatalf("error body = %+v", got)
	}
	if got.Details["key"] != "retest_fix_evidence_missing" {
		t.Fatalf("details = %v", got.Details)
	}

	// 409 TICKET_CALLBACK_REQUIRED surfaces ticket_id / callback_url.
	api2 := &fakeVulnhubRetestAPI{callbackErr: &vulnhub.APIError{
		Status: 409, Code: "TICKET_CALLBACK_REQUIRED", Message: "active ticket",
		TicketID: "t-9", CallbackURL: "https://vh.example/api/v1/report-tickets/t-9/callback",
	}}
	rt2 := newTestRetester(api2, store, serverTestView(), testVulnhubConfig())
	rec = doRetestHTTP(t, rt2, "7", string(body))
	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got2 struct {
		Code        string `json:"code"`
		TicketID    string `json:"ticket_id"`
		CallbackURL string `json:"callback_url"`
		Upstream    int    `json:"upstream_status"`
	}
	decodeRetestJSON(t, rec, &got2)
	if got2.Code != "TICKET_CALLBACK_REQUIRED" || got2.TicketID != "t-9" || got2.CallbackURL == "" || got2.Upstream != 409 {
		t.Fatalf("ticket hint body = %+v", got2)
	}

	// A read 401 also persists the halt and returns 502/halted.
	api3 := &fakeVulnhubRetestAPI{pendingErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	store3 := newMemVulnhubStore()
	rt3 := newTestRetester(api3, store3, serverTestView(), testVulnhubConfig())
	_, _, err := rt3.Pending(ctx, "")
	re := asRetestError(t, err)
	if re.Status != http.StatusBadGateway || !re.Halted || re.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("pending 401 error = %+v", re)
	}
	if store3.halt == nil {
		t.Fatal("pending 401 did not persist halt")
	}
}

func TestVulnhubRetest401PersistsHaltAndBlocksNext(t *testing.T) {
	ctx := context.Background()
	cfg := testVulnhubConfig()
	api := &fakeVulnhubRetestAPI{callbackErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), cfg)

	_, err := rt.Retest(ctx, 7, validFixedRetestRequest())
	re := asRetestError(t, err)
	if re.Status != http.StatusBadGateway || re.Code != "ARTEX_KEY_REVOKED" || !re.Halted {
		t.Fatalf("401 error = %+v", re)
	}
	halt, _ := store.GetVulnhubHalt(ctx)
	if halt == nil || halt.Code != "ARTEX_KEY_REVOKED" || halt.KeyHash != vulnhubKeyHash(cfg.APIKey) {
		t.Fatalf("halt = %+v", halt)
	}
	if findStoreEvent(store, "retest_halted") == nil {
		t.Fatal("missing retest_halted event")
	}

	// The next retest is blocked locally with no remote call.
	callsAfter := api.calls
	api.callbackErr = nil
	_, err = rt.Retest(ctx, 7, validFixedRetestRequest())
	if re2 := asRetestError(t, err); re2.Status != http.StatusConflict || re2.Code != "VULNHUB_HALTED" || !re2.Halted {
		t.Fatalf("halted retest error = %+v", re2)
	}
	if api.calls != callsAfter {
		t.Fatalf("halted retest reached the platform: calls %d -> %d", callsAfter, api.calls)
	}
	// Halt is checked before the mapping lookup.
	if _, err = rt.Retest(ctx, 999, validFixedRetestRequest()); asRetestError(t, err).Code != "VULNHUB_HALTED" {
		t.Fatalf("halt should dominate mapping errors: %v", err)
	}

	// A rotated API key clears the stale halt automatically.
	cfg2 := testVulnhubConfig()
	cfg2.APIKey = "vh_artex_rotated_key"
	api2 := &fakeVulnhubRetestAPI{}
	rt2 := newTestRetester(api2, store, serverTestView(), cfg2)
	out, err := rt2.Retest(ctx, 7, validFixedRetestRequest())
	if err != nil {
		t.Fatalf("rotated key should clear halt: %v", err)
	}
	if out.Retest == nil || len(api2.retestPushes) != 1 {
		t.Fatalf("rotated-key retest outcome = %+v", out)
	}
	if halt, _ := store.GetVulnhubHalt(ctx); halt != nil {
		t.Fatalf("stale halt not cleared after key rotation: %+v", halt)
	}
}

// --- retest: handler validation ---

func TestVulnhubRetestHandlerBadRequests(t *testing.T) {
	api := &fakeVulnhubRetestAPI{}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
	s := &Server{}

	// Bad path id.
	req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/x/vulnhub/retest", strings.NewReader(`{}`))
	req.SetPathValue("id", "x")
	rec := httptest.NewRecorder()
	s.handleVulnhubRetestFinding(rec, req, retestFactoryFor(rt))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad id status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Malformed JSON / empty body / trailing data.
	for _, body := range []string{`{not-json`, ``, `{"vulnId":"v1"} {"x":1}`} {
		rec = doRetestHTTP(t, rt, "7", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("body %q: status=%d body=%s", body, rec.Code, rec.Body.String())
		}
		var errBody map[string]any
		decodeRetestJSON(t, rec, &errBody)
		if errBody["code"] != "BAD_JSON" {
			t.Fatalf("body %q: code=%v body=%v", body, errBody["code"], errBody)
		}
	}

	// Hard body cap (helper level with a tiny cap to avoid an 8 MiB test).
	bigReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"vulnId":"`+strings.Repeat("a", 64)+`"}`))
	bigRec := httptest.NewRecorder()
	var dst vulnhubRetestRequest
	err := decodeVulnhubRetestBody(bigRec, bigReq, &dst, 16)
	if re := asRetestError(t, err); re.Status != http.StatusRequestEntityTooLarge || re.Code != "BODY_TOO_LARGE" {
		t.Fatalf("body cap error = %+v", re)
	}

	// Missing / invalid result.
	raw, _ := json.Marshal(map[string]any{"vulnId": "v1"})
	rec = doRetestHTTP(t, rt, "7", string(raw))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "RESULT_REQUIRED") {
		t.Fatalf("missing result: status=%d body=%s", rec.Code, rec.Body.String())
	}
	raw, _ = json.Marshal(map[string]any{"vulnId": "v1", "result": "nope"})
	rec = doRetestHTTP(t, rt, "7", string(raw))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "RETEST_RESULT_INVALID") {
		t.Fatalf("invalid result: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Unavailable factory => 503 stable code.
	body, _ := json.Marshal(validFixedRetestRequest())
	req = httptest.NewRequest(http.MethodPost, "/api/exploration/findings/7/vulnhub/retest", strings.NewReader(string(body)))
	req.SetPathValue("id", "7")
	rec = httptest.NewRecorder()
	s.handleVulnhubRetestFinding(rec, req, func() (*vulnhubRetester, error) { return nil, errors.New("VulnHub 未配置") })
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "VULNHUB_NOT_CONFIGURED") {
		t.Fatalf("unavailable: status=%d body=%s", rec.Code, rec.Body.String())
	}

	if api.calls != 0 {
		t.Fatalf("bad requests should never reach the platform: calls=%d", api.calls)
	}
}

// --- ticket callback ---

func TestVulnhubTicketCallbackInitialSuccess(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubRetestAPI{callbackResult: json.RawMessage(`{"ok":true,"cycle":2,"cycleOpened":true,"callbackTicketId":"cb-1","auditStatus":"pending","applied":{"fields":["description"],"testCases":{"added":1}}}`)}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())

	extra := vulnhub.VulnTestCase{
		Order: 9, Name: "回调补充报文",
		Request:  "GET /admin HTTP/1.1\r\nHost: target.example\r\n\r\n",
		Response: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>admin</h1>",
	}
	req := &vulnhubTicketCallbackRequest{
		TicketID:            "t-1",
		VerificationSummary: "已补充完整验证结论与证据",
		Fields: map[string]any{
			"description":  "补充后的漏洞描述：搜索页 q 参数仍存在回显。",
			"reproduction": "补充复现步骤",
		},
		TestCases:   []vulnhub.VulnTestCase{extra},
		EvidenceIDs: []string{"ev-1", "ev-2"},
	}
	out, err := rt.TicketCallback(ctx, 7, req)
	if err != nil {
		t.Fatalf("TicketCallback: %v", err)
	}
	if out.TicketID != "t-1" || out.ProjectID != "p1" || out.FindingID != 7 {
		t.Fatalf("outcome identity = %+v", out)
	}
	if api.calls != 1 || len(api.callbacks) != 1 {
		t.Fatalf("expected one CallbackTicket: calls=%d callbacks=%d", api.calls, len(api.callbacks))
	}
	call := api.callbacks[0]
	if call.ticketID != "t-1" {
		t.Fatalf("callback ticket = %q", call.ticketID)
	}
	cb := call.input
	if len(cb.Retest) != 0 {
		t.Fatalf("initial callback must not carry retest: %s", cb.Retest)
	}
	if cb.Fields["title"] != "反射型 XSS" || cb.Fields["severity"] != "high" {
		t.Fatalf("derived finding fields missing: title=%v severity=%v", cb.Fields["title"], cb.Fields["severity"])
	}
	if cb.Fields["description"] != "补充后的漏洞描述：搜索页 q 参数仍存在回显。" || cb.Fields["reproduction"] != "补充复现步骤" {
		t.Fatalf("body fields did not override derived fields: %+v", cb.Fields)
	}
	if cb.VerificationSummary != "已补充完整验证结论与证据" {
		t.Fatalf("verificationSummary = %q", cb.VerificationSummary)
	}
	if len(cb.EvidenceIDs) != 2 || cb.EvidenceIDs[0] != "ev-1" || cb.EvidenceIDs[1] != "ev-2" {
		t.Fatalf("evidenceIds = %v", cb.EvidenceIDs)
	}
	// Finding-derived testCases (from Traffic) are kept; body cases are appended.
	if len(cb.TestCases) != 2 || cb.TestCases[1].Name != "回调补充报文" {
		t.Fatalf("testCases = %+v", cb.TestCases)
	}
	wire, err := json.Marshal(cb)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), `"retest"`) {
		t.Fatalf("initial callback wire body must not carry retest: %s", wire)
	}

	if findStoreEvent(store, "ticket_callback_submitting") == nil {
		t.Fatal("missing ticket_callback_submitting event")
	}
	ev := findStoreEvent(store, "ticket_callback_submitted")
	if ev == nil || ev.SubmissionID != 42 || ev.FindingID != 7 {
		t.Fatalf("ticket_callback_submitted event = %+v", ev)
	}
	var detail map[string]any
	if err := json.Unmarshal(ev.Detail, &detail); err != nil {
		t.Fatalf("event detail: %v", err)
	}
	if detail["ticket_id"] != "t-1" || detail["cycle"].(float64) != 2 || detail["callbackTicketId"] != "cb-1" || detail["has_retest"] != false {
		t.Fatalf("ticket_callback_submitted detail = %v", detail)
	}

	// HTTP round-trip: body + verbatim callback response.
	bodyMap := map[string]any{
		"ticketId":            "t-1",
		"verificationSummary": "已补充",
		"fields":              map[string]any{"description": "覆盖描述"},
		"testCases":           []vulnhub.VulnTestCase{extra},
		"evidenceIds":         []string{"ev-1"},
	}
	rawBody, _ := json.Marshal(bodyMap)
	rec := doTicketCallbackHTTP(t, rt, "7", string(rawBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		OK       bool           `json:"ok"`
		Finding  int64          `json:"finding_id"`
		Project  string         `json:"project_id"`
		TicketID string         `json:"ticket_id"`
		Callback map[string]any `json:"callback"`
	}
	decodeRetestJSON(t, rec, &got)
	if !got.OK || got.Finding != 7 || got.Project != "p1" || got.TicketID != "t-1" || got.Callback["ok"] != true || got.Callback["cycle"].(float64) != 2 {
		t.Fatalf("callback response = %+v", got)
	}
	if len(api.callbacks) != 2 {
		t.Fatalf("handler did not call the API: callbacks=%d", len(api.callbacks))
	}
	last := api.callbacks[1].input
	if last.Fields["description"] != "覆盖描述" || last.Fields["title"] != "反射型 XSS" {
		t.Fatalf("handler callback fields = %+v", last.Fields)
	}
	if len(last.Retest) != 0 {
		t.Fatalf("initial handler callback gained retest: %s", last.Retest)
	}
}

// TestVulnhubTicketCallbackRetestTicketOnly guards the retest-ticket callback
// contract: the platform accepts only the `retest` object there and rejects
// mixed fields/testCases/evidenceIds with TICKET_RETEST_ONLY, so the server
// must not inject finding-derived initial-ticket content into that body.
func TestVulnhubTicketCallbackRetestTicketOnly(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubRetestAPI{callbackResult: json.RawMessage(`{"ok":true,"cycle":2,"cycleOpened":true,"callbackTicketId":"cb-1","auditStatus":"pending","applied":{"retest":{"round":2,"mode":"edit"}}}`)}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())

	retestRaw := json.RawMessage(`{"summary":"仅更新本轮复测说明","evidences":[{"evidenceId":"ev-9","role":"fix"}]}`)
	req := &vulnhubTicketCallbackRequest{TicketID: "t-1", VerificationSummary: "已补充复测说明", Retest: retestRaw}
	out, err := rt.TicketCallback(ctx, 7, req)
	if err != nil {
		t.Fatalf("TicketCallback: %v", err)
	}
	if out.TicketID != "t-1" || out.ProjectID != "p1" || out.FindingID != 7 {
		t.Fatalf("outcome identity = %+v", out)
	}
	if api.calls != 1 || len(api.callbacks) != 1 {
		t.Fatalf("expected one CallbackTicket: calls=%d callbacks=%d", api.calls, len(api.callbacks))
	}
	cb := api.callbacks[0].input
	if len(cb.Fields) != 0 || len(cb.TestCases) != 0 || len(cb.EvidenceIDs) != 0 {
		t.Fatalf("retest ticket callback injected finding-derived content: fields=%v testCases=%v evidenceIds=%v", cb.Fields, cb.TestCases, cb.EvidenceIDs)
	}
	if cb.VerificationSummary != "已补充复测说明" {
		t.Fatalf("verificationSummary = %q", cb.VerificationSummary)
	}
	var rtObj map[string]any
	if err := json.Unmarshal(cb.Retest, &rtObj); err != nil {
		t.Fatalf("callback retest = %s: %v", cb.Retest, err)
	}
	if rtObj["summary"] != "仅更新本轮复测说明" {
		t.Fatalf("callback retest summary = %v", rtObj["summary"])
	}
	for _, k := range []string{"result", "vulnStatus", "isFixed"} {
		if _, ok := rtObj[k]; ok {
			t.Fatalf("partial callback retest gained %q: %s", k, cb.Retest)
		}
	}
	wire, err := json.Marshal(cb)
	if err != nil {
		t.Fatal(err)
	}
	var wireObj map[string]json.RawMessage
	if err := json.Unmarshal(wire, &wireObj); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"fields", "testCases", "evidenceIds"} {
		if _, ok := wireObj[k]; ok {
			t.Fatalf("retest ticket callback wire body must not contain %q: %s", k, wire)
		}
	}
	var nested map[string]any
	if err := json.Unmarshal(wireObj["retest"], &nested); err != nil {
		t.Fatalf("wire retest = %s: %v", wireObj["retest"], err)
	}
	for _, k := range []string{"result", "vulnStatus", "isFixed"} {
		if _, ok := nested[k]; ok {
			t.Fatalf("wire partial retest gained %q: %s", k, wireObj["retest"])
		}
	}

	if findStoreEvent(store, "ticket_callback_submitting") == nil {
		t.Fatal("missing ticket_callback_submitting event")
	}
	ev := findStoreEvent(store, "ticket_callback_submitted")
	if ev == nil || ev.SubmissionID != 42 || ev.FindingID != 7 {
		t.Fatalf("ticket_callback_submitted event = %+v", ev)
	}
	var detail map[string]any
	if err := json.Unmarshal(ev.Detail, &detail); err != nil {
		t.Fatalf("event detail: %v", err)
	}
	if detail["ticket_id"] != "t-1" || detail["cycle"].(float64) != 2 || detail["callbackTicketId"] != "cb-1" || detail["has_retest"] != true {
		t.Fatalf("ticket_callback_submitted detail = %v", detail)
	}

	// HTTP round-trip: a retest-only body reaches CallbackTicket unchanged.
	rawBody, _ := json.Marshal(map[string]any{
		"ticketId": "t-1", "verificationSummary": "已补充", "retest": json.RawMessage(`{"summary":"仅更新本轮复测说明"}`),
	})
	rec := doTicketCallbackHTTP(t, rt, "7", string(rawBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(api.callbacks) != 2 {
		t.Fatalf("handler did not call the API: callbacks=%d", len(api.callbacks))
	}
	last := api.callbacks[1].input
	if len(last.Fields) != 0 || len(last.TestCases) != 0 || len(last.EvidenceIDs) != 0 {
		t.Fatalf("handler retest callback injected content: fields=%v testCases=%v evidenceIds=%v", last.Fields, last.TestCases, last.EvidenceIDs)
	}
	if len(last.Retest) == 0 {
		t.Fatal("handler dropped the callback retest object")
	}
	var lastRT map[string]any
	if err := json.Unmarshal(last.Retest, &lastRT); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"result", "vulnStatus", "isFixed"} {
		if _, ok := lastRT[k]; ok {
			t.Fatalf("handler partial retest gained %q: %s", k, last.Retest)
		}
	}

	// Top-level members the caller explicitly supplies alongside retest are
	// passed through verbatim (the platform decides whether that is valid for
	// the ticket); nothing is derived from the finding.
	api.callbacks = nil
	explicit := &vulnhubTicketCallbackRequest{
		TicketID: "t-1",
		Fields:   map[string]any{"description": "caller supplied"},
		Retest:   json.RawMessage(`{"result":"fixed","vulnStatus":"fixed","isFixed":true,"summary":"本轮已修复","evidences":[{"evidenceId":"ev-fix","role":"fix"}],"pocCode":"curl -s https://target.example/search?q=1"}`),
	}
	if _, err := rt.TicketCallback(ctx, 7, explicit); err != nil {
		t.Fatalf("explicit mixed callback: %v", err)
	}
	mixed := api.callbacks[0].input
	if mixed.Fields["description"] != "caller supplied" || mixed.Fields["title"] != nil {
		t.Fatalf("explicit fields must pass through without derived fields: %+v", mixed.Fields)
	}
}

func TestVulnhubTicketCallbackValidationAndErrors(t *testing.T) {
	ctx := context.Background()

	api := &fakeVulnhubRetestAPI{}
	rt := newTestRetester(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())

	// ticketId is required.
	_, err := rt.TicketCallback(ctx, 7, &vulnhubTicketCallbackRequest{VerificationSummary: "x"})
	if re := asRetestError(t, err); re.Status != http.StatusBadRequest || re.Code != "TICKET_ID_REQUIRED" {
		t.Fatalf("missing ticketId error = %+v", re)
	}
	if api.calls != 0 {
		t.Fatalf("missing ticketId made a remote call: %d", api.calls)
	}

	// retest must be an object.
	_, err = rt.TicketCallback(ctx, 7, &vulnhubTicketCallbackRequest{TicketID: "t-1", Retest: json.RawMessage(`["bad"]`)})
	if re := asRetestError(t, err); re.Status != http.StatusBadRequest || re.Code != "INVALID_RETEST" {
		t.Fatalf("invalid retest error = %+v", re)
	}
	if api.calls != 0 {
		t.Fatalf("invalid retest made a remote call: %d", api.calls)
	}

	// Project allowlist is enforced before any work.
	_, err = rt.TicketCallback(ctx, 7, &vulnhubTicketCallbackRequest{TicketID: "t-1", ProjectID: "p2"})
	if re := asRetestError(t, err); re.Status != http.StatusForbidden || re.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("denied project error = %+v", re)
	}
	if api.calls != 0 {
		t.Fatalf("denied project made a remote call: %d", api.calls)
	}

	// Unknown finding => 404.
	rtMissing := newTestRetester(&fakeVulnhubRetestAPI{}, newMemVulnhubStore(), nil, testVulnhubConfig())
	_, err = rtMissing.TicketCallback(ctx, 404, &vulnhubTicketCallbackRequest{TicketID: "t-1"})
	if re := asRetestError(t, err); re.Status != http.StatusNotFound || re.Code != "FINDING_NOT_FOUND" {
		t.Fatalf("finding not found error = %+v", re)
	}

	// Platform 400 TICKET_CALLBACK_MISSING keeps code + missing + details.
	missing := []vulnhub.Missing{{Key: "retestEvidence", Label: "复测证据", Hint: "fixed 需 fix 证据"}}
	api4 := &fakeVulnhubRetestAPI{callbackErr: &vulnhub.APIError{
		Status: 400, Code: "TICKET_CALLBACK_MISSING", Message: "回调验证门缺少必填项",
		Missing: missing, Details: `{"missing":[{"key":"retestEvidence","label":"复测证据","hint":"fixed 需 fix 证据"}]}`,
	}}
	store4 := newMemVulnhubStore()
	seedMappedFinding(store4, 7, "p1", "v1")
	rt4 := newTestRetester(api4, store4, serverTestView(), testVulnhubConfig())
	_, err = rt4.TicketCallback(ctx, 7, &vulnhubTicketCallbackRequest{TicketID: "t-1", VerificationSummary: "x"})
	re := asRetestError(t, err)
	if re.Status != http.StatusBadRequest || re.Code != "TICKET_CALLBACK_MISSING" || len(re.Missing) != 1 || re.Details == "" {
		t.Fatalf("callback missing error = %+v", re)
	}
	if findStoreEvent(store4, "ticket_callback_rejected") == nil {
		t.Fatal("missing ticket_callback_rejected event")
	}

	// Handler error body carries code/missing/details/upstream_status.
	rawBody, _ := json.Marshal(map[string]any{"ticketId": "t-1"})
	rec := doTicketCallbackHTTP(t, rt4, "7", string(rawBody))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var errBody struct {
		Code           string            `json:"code"`
		Missing        []vulnhub.Missing `json:"missing"`
		UpstreamStatus int               `json:"upstream_status"`
		Details        struct {
			Missing []vulnhub.Missing `json:"missing"`
		} `json:"details"`
	}
	decodeRetestJSON(t, rec, &errBody)
	if errBody.Code != "TICKET_CALLBACK_MISSING" || len(errBody.Missing) != 1 || len(errBody.Details.Missing) != 1 || errBody.UpstreamStatus != 400 {
		t.Fatalf("callback error body = %+v", errBody)
	}

	// 404 / 409 ticket errors keep their platform codes.
	for _, tc := range []struct {
		apiErr     *vulnhub.APIError
		wantStatus int
		wantCode   string
		wantEvent  string
	}{
		{&vulnhub.APIError{Status: 404, Code: "REPORT_TICKET_NOT_FOUND", Message: "ticket not found"}, 404, "REPORT_TICKET_NOT_FOUND", "ticket_callback_failed"},
		{&vulnhub.APIError{Status: 409, Code: "REPORT_TICKET_INVALID_TRANSITION", Message: "ticket closed"}, 409, "REPORT_TICKET_INVALID_TRANSITION", "ticket_callback_failed"},
	} {
		api := &fakeVulnhubRetestAPI{callbackErr: tc.apiErr}
		store := newMemVulnhubStore()
		seedMappedFinding(store, 7, "p1", "v1")
		rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
		_, err := rt.TicketCallback(ctx, 7, &vulnhubTicketCallbackRequest{TicketID: "t-1"})
		re := asRetestError(t, err)
		if re.Status != tc.wantStatus || re.Code != tc.wantCode {
			t.Fatalf("callback error = %+v, want %d/%s", re, tc.wantStatus, tc.wantCode)
		}
		if findStoreEvent(store, tc.wantEvent) == nil {
			t.Fatalf("missing %q event", tc.wantEvent)
		}
	}
}

func TestVulnhubTicketCallback401HaltsAndBlocksNext(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubRetestAPI{callbackErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())

	_, err := rt.TicketCallback(ctx, 7, &vulnhubTicketCallbackRequest{TicketID: "t-1"})
	re := asRetestError(t, err)
	if re.Status != http.StatusBadGateway || re.Code != "ARTEX_KEY_REVOKED" || !re.Halted {
		t.Fatalf("401 callback error = %+v", re)
	}
	if store.halt == nil {
		t.Fatal("callback 401 did not persist halt")
	}
	if findStoreEvent(store, "ticket_callback_halted") == nil {
		t.Fatal("missing ticket_callback_halted event")
	}

	calls := api.calls
	api.callbackErr = nil
	_, err = rt.TicketCallback(ctx, 7, &vulnhubTicketCallbackRequest{TicketID: "t-1", Retest: json.RawMessage(`{"summary":"x"}`)})
	if re2 := asRetestError(t, err); re2.Status != http.StatusConflict || re2.Code != "VULNHUB_HALTED" || !re2.Halted {
		t.Fatalf("halted callback error = %+v", re2)
	}
	if api.calls != calls {
		t.Fatalf("halted callback reached the platform: calls %d -> %d", calls, api.calls)
	}
}

// --- routing ---

func TestVulnhubRetestRoutesRegistered(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	s.registerVulnhub(mux)

	cases := []struct{ method, path, want string }{
		{http.MethodGet, "/api/vulnhub/retest/pending", "GET /api/vulnhub/retest/pending"},
		{http.MethodGet, "/api/vulnhub/retest/v1/snapshot", "GET /api/vulnhub/retest/{vulnId}/snapshot"},
		{http.MethodGet, "/api/vulnhub/retest/v1/history", "GET /api/vulnhub/retest/{vulnId}/history"},
		{http.MethodPost, "/api/exploration/findings/7/vulnhub/retest", "POST /api/exploration/findings/{id}/vulnhub/retest"},
		{http.MethodPost, "/api/exploration/findings/7/vulnhub/ticket-callback", "POST /api/exploration/findings/{id}/vulnhub/ticket-callback"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		_, pattern := mux.Handler(req)
		if pattern != tc.want {
			t.Errorf("%s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}

	// Wrong method must not resolve to a handler.
	req := httptest.NewRequest(http.MethodGet, "/api/exploration/findings/7/vulnhub/retest", nil)
	if _, pattern := mux.Handler(req); pattern != "" {
		t.Fatalf("GET on a POST-only route matched %q", pattern)
	}
	// The pre-existing routes stay registered.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/exploration/findings/7/vulnhub/submit"},
		{http.MethodGet, "/api/exploration/findings/7/vulnhub"},
		{http.MethodGet, "/api/vulnhub/status"},
		{http.MethodPost, "/api/vulnhub/test"},
		{http.MethodPost, "/api/vulnhub/halt/clear"},
		{http.MethodPost, "/api/vulnhub/heartbeat/retry"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern == "" {
			t.Errorf("%s %s is no longer registered", tc.method, tc.path)
		}
	}
}

// --- v19 (P3-7): retest rides the ticket callback retest passthrough ---

func TestVulnhubRetestExplicitTicketCallback(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubRetestAPI{callbackResult: json.RawMessage(
		`{"ok":true,"retest":{"retestId":"rt-9","round":3,"vulnStatus":"fixed","isFixed":true}}`)}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())

	req := validFixedRetestRequest()
	req.TicketID = "t-explicit"
	out, err := rt.Retest(ctx, 7, req)
	if err != nil {
		t.Fatalf("Retest with explicit ticket: %v", err)
	}
	if out.TicketID != "t-explicit" || len(out.Callback) == 0 {
		t.Fatalf("outcome delivery = %+v", out)
	}
	if out.Retest == nil || out.Retest.RetestID != "rt-9" || out.Retest.Round != 3 {
		t.Fatalf("nested receipt = %+v", out.Retest)
	}
	// Explicit ticket: detail probe + callback, no list scan.
	if api.calls != 2 || len(api.callbacks) != 1 || api.callbacks[0].ticketID != "t-explicit" {
		t.Fatalf("calls=%d callbacks=%+v", api.calls, api.callbacks)
	}
	cb := api.callbacks[0].input
	if len(cb.Fields) != 0 || len(cb.TestCases) != 0 || len(cb.EvidenceIDs) != 0 || len(cb.Retest) == 0 {
		t.Fatalf("retest callback must carry only the retest member: %+v", cb)
	}
	var wire map[string]any
	if err := json.Unmarshal(cb.Retest, &wire); err != nil {
		t.Fatalf("wire retest: %v", err)
	}
	if wire["result"] != "fixed" || wire["vulnStatus"] != "fixed" || wire["isFixed"] != true {
		t.Fatalf("wire D100 = %v", wire)
	}
	if ev := findStoreEvent(store, "retest_submitted"); ev == nil {
		t.Fatal("missing retest_submitted event")
	} else {
		var detail map[string]any
		_ = json.Unmarshal(ev.Detail, &detail)
		if detail["ticket_id"] != "t-explicit" || detail["via"] != "ticket_callback" {
			t.Fatalf("retest_submitted delivery detail = %v", detail)
		}
	}
}

func TestVulnhubRetestTicketResolutionErrors(t *testing.T) {
	ctx := context.Background()

	// No active ticket for the vuln → 409 RETEST_TICKET_REQUIRED, zero writes.
	api := &fakeVulnhubRetestAPI{noTicket: true}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	rt := newTestRetester(api, store, serverTestView(), testVulnhubConfig())
	_, err := rt.Retest(ctx, 7, validFixedRetestRequest())
	re := asRetestError(t, err)
	if re.Status != http.StatusConflict || re.Code != "RETEST_TICKET_REQUIRED" {
		t.Fatalf("no-ticket error = %+v", re)
	}
	if len(api.callbacks) != 0 {
		t.Fatalf("no-ticket retest wrote a callback: %+v", api.callbacks)
	}

	// Explicit ticket targeting another vuln → 409 RETEST_TICKET_MISMATCH.
	api2 := &fakeVulnhubRetestAPI{ticketTargetID: "v-other"}
	rt2 := newTestRetester(api2, store, serverTestView(), testVulnhubConfig())
	req2 := validFixedRetestRequest()
	req2.TicketID = "t-x"
	if _, err := rt2.Retest(ctx, 7, req2); asRetestError(t, err).Code != "RETEST_TICKET_MISMATCH" {
		t.Fatalf("target mismatch error = %v", err)
	}
	if len(api2.callbacks) != 0 {
		t.Fatal("mismatched ticket wrote a callback")
	}

	// Explicit ticket in another project → mismatch, zero writes.
	api3 := &fakeVulnhubRetestAPI{ticketProjectID: "p2"}
	rt3 := newTestRetester(api3, store, serverTestView(), testVulnhubConfig())
	req3 := validFixedRetestRequest()
	req3.TicketID = "t-x"
	if _, err := rt3.Retest(ctx, 7, req3); asRetestError(t, err).Code != "RETEST_TICKET_MISMATCH" {
		t.Fatalf("project mismatch error = %v", err)
	}
	if len(api3.callbacks) != 0 {
		t.Fatal("cross-project ticket wrote a callback")
	}
}
