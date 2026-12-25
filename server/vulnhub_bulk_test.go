package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// fakeVulnhubBulkAPI implements vulnhubBulkAPI (and the optional detail API).
type fakeVulnhubBulkAPI struct {
	mu    sync.Mutex
	calls int

	project      *vulnhub.Project
	projectErr   error
	projectCalls int

	uploads     []vulnhub.EvidenceUpload
	uploadErr   error
	uploadIndex map[string]string // content hash -> evidence id (platform dedup semantics)

	listFilters    []vulnhub.ListVulnsFilter
	listProjectIDs []string
	listResult     *vulnhub.VulnList
	listErr        error

	getVulnIDs    []string
	getVulnResult *vulnhub.Vuln
	getVulnErr    error

	detailCalls  []string
	detailResult *vulnhub.VulnDetail
	detailErr    error

	bulkProjectIDs []string
	bulkInputs     []vulnhub.BulkAsyncInput
	bulkJob        *vulnhub.Job
	bulkErr        error
	bulkOpts       []int // number of CallOptions per bulk push (v19 verification header)

	getJobProjectIDs []string
	getJobIDs        []string
	getJobResult     *vulnhub.Job
	getJobErr        error

	retryProjectIDs []string
	retryIDs        []string
	retryResult     *vulnhub.Job
	retryErr        error
}

func (f *fakeVulnhubBulkAPI) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeVulnhubBulkAPI) GetProject(_ context.Context, projectID string) (*vulnhub.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.projectCalls++
	if f.projectErr != nil {
		return nil, f.projectErr
	}
	if f.project != nil {
		cp := *f.project
		return &cp, nil
	}
	return &vulnhub.Project{ID: projectID, Status: "first_test"}, nil
}

func (f *fakeVulnhubBulkAPI) UploadEvidence(_ context.Context, _ string, in vulnhub.EvidenceUpload, _ ...vulnhub.CallOption) (*vulnhub.Evidence, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.uploadErr != nil {
		return nil, f.uploadErr
	}
	f.uploads = append(f.uploads, in)
	if f.uploadIndex == nil {
		f.uploadIndex = map[string]string{}
	}
	// The real platform deduplicates evidence by (projectId, sha256): the same
	// content returns the same evidence id. Reproduce that so an unchanged
	// finding re-submission yields the same payload / content batchKey.
	key := fmt.Sprintf("%x", sha256.Sum256(in.Content))
	id, ok := f.uploadIndex[key]
	if !ok {
		id = fmt.Sprintf("ev%d", len(f.uploadIndex)+1)
		f.uploadIndex[key] = id
	}
	return &vulnhub.Evidence{ID: id, Kind: in.Kind}, nil
}

func (f *fakeVulnhubBulkAPI) ListVulns(_ context.Context, projectID string, filter vulnhub.ListVulnsFilter) (*vulnhub.VulnList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.listProjectIDs = append(f.listProjectIDs, projectID)
	f.listFilters = append(f.listFilters, filter)
	if f.listErr != nil {
		return nil, f.listErr
	}
	if f.listResult != nil {
		return f.listResult, nil
	}
	return &vulnhub.VulnList{Items: []vulnhub.Vuln{}, Page: filter.Page, PageSize: filter.PageSize}, nil
}

func (f *fakeVulnhubBulkAPI) GetVuln(_ context.Context, vulnID string) (*vulnhub.Vuln, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.getVulnIDs = append(f.getVulnIDs, vulnID)
	if f.getVulnErr != nil {
		return nil, f.getVulnErr
	}
	if f.getVulnResult != nil {
		cp := *f.getVulnResult
		return &cp, nil
	}
	return &vulnhub.Vuln{ID: vulnID}, nil
}

func (f *fakeVulnhubBulkAPI) GetVulnDetail(_ context.Context, vulnID string) (*vulnhub.VulnDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.detailCalls = append(f.detailCalls, vulnID)
	if f.detailErr != nil {
		return nil, f.detailErr
	}
	if f.detailResult != nil {
		cp := *f.detailResult
		return &cp, nil
	}
	return &vulnhub.VulnDetail{Vuln: vulnhub.Vuln{ID: vulnID}, ProjectID: "p1"}, nil
}

func (f *fakeVulnhubBulkAPI) PushVulnBulkAsync(_ context.Context, projectID string, in vulnhub.BulkAsyncInput, opts ...vulnhub.CallOption) (*vulnhub.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.bulkProjectIDs = append(f.bulkProjectIDs, projectID)
	f.bulkInputs = append(f.bulkInputs, in)
	f.bulkOpts = append(f.bulkOpts, len(opts))
	if f.bulkErr != nil {
		return nil, f.bulkErr
	}
	if f.bulkJob != nil {
		cp := *f.bulkJob
		return &cp, nil
	}
	return &vulnhub.Job{JobID: "j1", Status: "pending", BatchKey: in.BatchKey, Received: len(in.Vulns)}, nil
}

func (f *fakeVulnhubBulkAPI) GetJob(_ context.Context, projectID, jobID string) (*vulnhub.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.getJobProjectIDs = append(f.getJobProjectIDs, projectID)
	f.getJobIDs = append(f.getJobIDs, jobID)
	if f.getJobErr != nil {
		return nil, f.getJobErr
	}
	if f.getJobResult != nil {
		cp := *f.getJobResult
		return &cp, nil
	}
	return &vulnhub.Job{JobID: jobID, Status: "running"}, nil
}

func (f *fakeVulnhubBulkAPI) RetryJob(_ context.Context, projectID, jobID string) (*vulnhub.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.retryProjectIDs = append(f.retryProjectIDs, projectID)
	f.retryIDs = append(f.retryIDs, jobID)
	if f.retryErr != nil {
		return nil, f.retryErr
	}
	if f.retryResult != nil {
		cp := *f.retryResult
		return &cp, nil
	}
	return &vulnhub.Job{JobID: jobID, Status: "pending"}, nil
}

// fakeVulnhubBulkNoDetailAPI implements vulnhubBulkAPI but deliberately not
// vulnhubBulkVulnDetailAPI, to exercise the GetVuln fallback path.
type fakeVulnhubBulkNoDetailAPI struct{ inner *fakeVulnhubBulkAPI }

func (f *fakeVulnhubBulkNoDetailAPI) GetProject(ctx context.Context, projectID string) (*vulnhub.Project, error) {
	return f.inner.GetProject(ctx, projectID)
}
func (f *fakeVulnhubBulkNoDetailAPI) UploadEvidence(ctx context.Context, projectID string, in vulnhub.EvidenceUpload, opts ...vulnhub.CallOption) (*vulnhub.Evidence, error) {
	return f.inner.UploadEvidence(ctx, projectID, in, opts...)
}
func (f *fakeVulnhubBulkNoDetailAPI) ListVulns(ctx context.Context, projectID string, filter vulnhub.ListVulnsFilter) (*vulnhub.VulnList, error) {
	return f.inner.ListVulns(ctx, projectID, filter)
}
func (f *fakeVulnhubBulkNoDetailAPI) GetVuln(ctx context.Context, vulnID string) (*vulnhub.Vuln, error) {
	return f.inner.GetVuln(ctx, vulnID)
}
func (f *fakeVulnhubBulkNoDetailAPI) PushVulnBulkAsync(ctx context.Context, projectID string, in vulnhub.BulkAsyncInput, opts ...vulnhub.CallOption) (*vulnhub.Job, error) {
	return f.inner.PushVulnBulkAsync(ctx, projectID, in, opts...)
}
func (f *fakeVulnhubBulkNoDetailAPI) GetJob(ctx context.Context, projectID, jobID string) (*vulnhub.Job, error) {
	return f.inner.GetJob(ctx, projectID, jobID)
}
func (f *fakeVulnhubBulkNoDetailAPI) RetryJob(ctx context.Context, projectID, jobID string) (*vulnhub.Job, error) {
	return f.inner.RetryJob(ctx, projectID, jobID)
}

// --- helpers ---

func newBulkTestService(api vulnhubBulkAPI, store *memVulnhubStore, cfg config.Vulnhub, views map[int64]*vulnhub.FindingView) *vulnhubBulkService {
	return &vulnhubBulkService{
		cfg: cfg, api: api, store: store,
		build: func(_ context.Context, findingID int64) (*vulnhub.FindingView, error) {
			v, ok := views[findingID]
			if !ok || v == nil {
				return nil, errVulnhubFindingNotFound
			}
			cp := *v
			return &cp, nil
		},
		now:     func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) },
		keyHash: vulnhubKeyHash(cfg.APIKey),
		logf:    func(string, ...any) {},
	}
}

func bulkTestView(id int64) *vulnhub.FindingView {
	v := serverTestView()
	v.ID = id
	v.Title = fmt.Sprintf("反射型 XSS #%d", id)
	return v
}

// bulkGatedView is a finding that cannot pass the local gate: no description,
// reproduction, remediation, evidence, traffic or screenshots.
func bulkGatedView(id int64) *vulnhub.FindingView {
	v := bulkTestView(id)
	v.Report, v.Summary, v.Evidence, v.Traffic, v.Screenshots = "", "", "", nil, nil
	return v
}

// bulkValidPayload returns a payload that passes GateForPayload once it has an
// evidence ID. It is derived from the same fixture the single-submit tests use.
func bulkValidPayload() vulnhub.PushVulnInput {
	p := vulnhub.BuildVulnSubmission(*serverTestView(), vulnhub.SubmissionOptions{InstanceID: "inst-1"}).Payload
	p.ExternalID = "artex:inst-1:explicit:1"
	p.EvidenceIDs = []string{"ev-1"}
	return p
}

// bulkTestMux wires the handler cores with an injected service factory. It
// mirrors registerVulnhubBulk (which is covered separately) but lets tests
// avoid PostgreSQL/config.
func bulkTestMux(svc *vulnhubBulkService) *http.ServeMux {
	s := &Server{}
	factory := func() (*vulnhubBulkService, error) { return svc, nil }
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/vulnhub/vulns", func(w http.ResponseWriter, r *http.Request) { s.handleVulnhubBulkList(w, r, factory) })
	mux.HandleFunc("GET /api/vulnhub/vulns/{vulnId}", func(w http.ResponseWriter, r *http.Request) { s.handleVulnhubBulkGetVuln(w, r, factory) })
	mux.HandleFunc("POST /api/vulnhub/vulns/bulk-async", func(w http.ResponseWriter, r *http.Request) { s.handleVulnhubBulkSubmit(w, r, factory) })
	mux.HandleFunc("GET /api/vulnhub/jobs/{jobId}", func(w http.ResponseWriter, r *http.Request) { s.handleVulnhubBulkGetJob(w, r, factory) })
	mux.HandleFunc("POST /api/vulnhub/jobs/{jobId}/retry", func(w http.ResponseWriter, r *http.Request) { s.handleVulnhubBulkRetryJob(w, r, factory) })
	return mux
}

func bulkRequest(t *testing.T, handler http.Handler, method, target string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	case string:
		rd = strings.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, target, rd)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

type bulkTestResponse struct {
	OK              bool                `json:"ok"`
	Code            string              `json:"code"`
	Error           string              `json:"error"`
	ProjectID       string              `json:"project_id"`
	Mode            string              `json:"mode"`
	ProjectVerified *bool               `json:"project_verified"`
	BatchKey        string              `json:"batch_key"`
	BatchKeyAuto    bool                `json:"batch_key_auto"`
	Job             *vulnhub.Job        `json:"job"`
	JobID           string              `json:"job_id"`
	Status          string              `json:"status"`
	Total           int                 `json:"total"`
	Sent            int                 `json:"sent"`
	Skipped         int                 `json:"skipped"`
	Items           []vulnhubBulkItem   `json:"items"`
	Vuln            *vulnhub.VulnDetail `json:"vuln"`
	Halted          bool                `json:"halted"`
	UpstreamStatus  int                 `json:"upstream_status"`
	Missing         []vulnhub.Missing   `json:"missing"`
	Warnings        []string            `json:"warnings"`
	Page            int                 `json:"page"`
	PageSize        int                 `json:"page_size"`
	Retried         bool                `json:"retried"`
	Details         json.RawMessage     `json:"details"`
}

func bulkDecodeResponse(t *testing.T, rec *httptest.ResponseRecorder) bulkTestResponse {
	t.Helper()
	var out bulkTestResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return out
}

// bulkListResponse is the GET /api/vulnhub/vulns envelope (items are platform
// Vuln rows, not bulk submit item summaries).
type bulkListResponse struct {
	OK        bool           `json:"ok"`
	ProjectID string         `json:"project_id"`
	Items     []vulnhub.Vuln `json:"items"`
	Total     int            `json:"total"`
	Page      int            `json:"page"`
	PageSize  int            `json:"page_size"`
}

func bulkDecodeList(t *testing.T, rec *httptest.ResponseRecorder) bulkListResponse {
	t.Helper()
	var out bulkListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode list response %q: %v", rec.Body.String(), err)
	}
	return out
}

func bulkEventKinds(store *memVulnhubStore) string {
	return strings.Join(store.eventKinds(), ",")
}

func bulkHasEvent(store *memVulnhubStore, kind string) bool {
	return strings.Contains(","+bulkEventKinds(store)+",", ","+kind+",")
}

func bulkHasFindingEvent(store *memVulnhubStore, kind string, findingID int64) bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	for _, ev := range store.events {
		if ev.Kind == kind && ev.FindingID == findingID {
			return true
		}
	}
	return false
}

// --- routing ---

func TestVulnhubBulkRoutesRegistered(t *testing.T) {
	cases := []struct{ method, path, want string }{
		{http.MethodGet, "/api/vulnhub/vulns", "GET /api/vulnhub/vulns"},
		{http.MethodGet, "/api/vulnhub/vulns/v1", "GET /api/vulnhub/vulns/{vulnId}"},
		{http.MethodPost, "/api/vulnhub/vulns/bulk-async", "POST /api/vulnhub/vulns/bulk-async"},
		{http.MethodGet, "/api/vulnhub/jobs/j1", "GET /api/vulnhub/jobs/{jobId}"},
		{http.MethodPost, "/api/vulnhub/jobs/j1/retry", "POST /api/vulnhub/jobs/{jobId}/retry"},
	}

	// The hook alone registers the five routes (so it can be wired elsewhere).
	hookMux := http.NewServeMux()
	(&Server{}).registerVulnhubBulk(hookMux)
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := hookMux.Handler(req); pattern != tc.want {
			t.Errorf("hook %s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}

	// The shared registerVulnhub entry point (server/vulnhub_api.go) calls the
	// hook, so the routes are present on the production mux as well. Do NOT
	// call registerVulnhubBulk separately on the same mux: double registration
	// panics by design.
	mux := http.NewServeMux()
	(&Server{}).registerVulnhub(mux)
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern != tc.want {
			t.Errorf("registerVulnhub %s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}

	// Wrong method must not resolve to a handler.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/vulnhub/vulns"},
		{http.MethodDelete, "/api/vulnhub/vulns/v1"},
		{http.MethodGet, "/api/vulnhub/jobs/j1/retry"},
		{http.MethodPost, "/api/vulnhub/jobs/j1"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern != "" {
			t.Errorf("%s %s unexpectedly matched %q", tc.method, tc.path, pattern)
		}
	}

	// The pre-existing VulnHub routes stay registered after all hooks run.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/vulnhub/status"},
		{http.MethodPost, "/api/vulnhub/test"},
		{http.MethodPost, "/api/vulnhub/halt/clear"},
		{http.MethodGet, "/api/vulnhub/retest/pending"},
		{http.MethodGet, "/api/vulnhub/retest/v1/snapshot"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern == "" {
			t.Errorf("%s %s is no longer registered", tc.method, tc.path)
		}
	}

	// Peer parity clusters' routes (wired alongside this hook) still resolve
	// and do not conflict with the bulk/pull paths.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/vulnhub/tickets"},
		{http.MethodGet, "/api/vulnhub/chains"},
		{http.MethodGet, "/api/vulnhub/evidences"},
		{http.MethodGet, "/api/vulnhub/vulns/v1/evidences"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern == "" {
			t.Errorf("%s %s is not registered", tc.method, tc.path)
		}
	}
}

func TestVulnhubBulkHandlerNotConfigured(t *testing.T) {
	// Factory error -> 503 VULNHUB_NOT_CONFIGURED (same shape as retest).
	s := &Server{}
	factory := func() (*vulnhubBulkService, error) { return nil, errors.New("VulnHub 未配置") }
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/vulnhub/vulns", func(w http.ResponseWriter, r *http.Request) {
		s.handleVulnhubBulkList(w, r, factory)
	})
	rec := bulkRequest(t, mux, http.MethodGet, "/api/vulnhub/vulns", nil)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if resp.Code != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("code = %q", resp.Code)
	}

	// A service built from an unconfigured config also answers 503.
	cfg := testVulnhubConfig()
	cfg.BaseURL, cfg.APIKey = "", ""
	api := &fakeVulnhubBulkAPI{}
	svc := newBulkTestService(api, newMemVulnhubStore(), cfg, nil)
	rec = bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns", nil)
	if rec.Code != http.StatusServiceUnavailable || bulkDecodeResponse(t, rec).Code != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("unconfigured list: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if api.count() != 0 {
		t.Fatalf("unconfigured service made remote calls: %d", api.count())
	}
}

// --- pull/list ---

func TestVulnhubBulkListFiltersAndPaging(t *testing.T) {
	api := &fakeVulnhubBulkAPI{listResult: &vulnhub.VulnList{
		Items: []vulnhub.Vuln{{ID: "v1", Code: "R-01", Title: "反射型 XSS", Severity: "high", Status: "open", FlowState: "discovered", ExternalID: "artex:inst-1:finding:7"}},
		Total: 1, Page: 2, PageSize: 50,
	}}
	svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet,
		"/api/vulnhub/vulns?projectId=p1&page=2&pageSize=500&severity=high,critical&status=open,confirmed&flowState=retest_pending&q=%20xss%20", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeList(t, rec)
	if !resp.OK || resp.ProjectID != "p1" || resp.Total != 1 || resp.Page != 2 || resp.PageSize != 50 {
		t.Fatalf("response = %+v", resp)
	}
	if len(resp.Items) != 1 || resp.Items[0].ID != "v1" || resp.Items[0].ExternalID != "artex:inst-1:finding:7" {
		t.Fatalf("items = %+v", resp.Items)
	}
	if len(api.listProjectIDs) != 1 || api.listProjectIDs[0] != "p1" {
		t.Fatalf("list projects = %v", api.listProjectIDs)
	}
	got := api.listFilters[0]
	want := vulnhub.ListVulnsFilter{Page: 2, PageSize: 50, FlowState: "retest_pending", Severity: "high,critical", Status: "open,confirmed", Q: "xss"}
	if got != want {
		t.Fatalf("filter = %+v, want %+v", got, want)
	}
}

func TestVulnhubBulkListDefaultsAndProjectFallback(t *testing.T) {
	// Default project + default page/pageSize.
	api := &fakeVulnhubBulkAPI{}
	svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if resp.ProjectID != "p1" || resp.Page != 1 || resp.PageSize != 20 {
		t.Fatalf("response = %+v", resp)
	}
	if api.listProjectIDs[0] != "p1" {
		t.Fatalf("list project = %q", api.listProjectIDs[0])
	}
	if got := api.listFilters[0]; got.Page != 1 || got.PageSize != 20 || got.Severity != "" || got.Status != "" || got.FlowState != "" || got.Q != "" {
		t.Fatalf("default filter = %+v", got)
	}

	// One configured project with no explicit default still resolves.
	cfg := testVulnhubConfig()
	cfg.DefaultProjectID = ""
	cfg.ProjectIDs = []string{"p9"}
	api2 := &fakeVulnhubBulkAPI{}
	svc2 := newBulkTestService(api2, newMemVulnhubStore(), cfg, nil)
	rec = bulkRequest(t, bulkTestMux(svc2), http.MethodGet, "/api/vulnhub/vulns", nil)
	if rec.Code != http.StatusOK || bulkDecodeResponse(t, rec).ProjectID != "p9" {
		t.Fatalf("single-project fallback: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if api2.listProjectIDs[0] != "p9" {
		t.Fatalf("list project = %q", api2.listProjectIDs[0])
	}

	// No project can be resolved -> 400 PROJECT_REQUIRED, no remote call.
	cfg3 := testVulnhubConfig()
	cfg3.DefaultProjectID = ""
	cfg3.ProjectIDs = nil
	api3 := &fakeVulnhubBulkAPI{}
	svc3 := newBulkTestService(api3, newMemVulnhubStore(), cfg3, nil)
	rec = bulkRequest(t, bulkTestMux(svc3), http.MethodGet, "/api/vulnhub/vulns", nil)
	resp = bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusBadRequest || resp.Code != "PROJECT_REQUIRED" || api3.count() != 0 {
		t.Fatalf("missing project: status=%d body=%s calls=%d", rec.Code, rec.Body.String(), api3.count())
	}
}

func TestVulnhubBulkListRejectsBadQuery(t *testing.T) {
	longQ := strings.Repeat("x", vulnhubBulkMaxQLen+1)
	cases := []string{
		"/api/vulnhub/vulns?page=0",
		"/api/vulnhub/vulns?page=abc",
		"/api/vulnhub/vulns?pageSize=-1",
		"/api/vulnhub/vulns?pageSize=abc",
		"/api/vulnhub/vulns?severity=urgent",
		"/api/vulnhub/vulns?status=archived",
		"/api/vulnhub/vulns?flowState=whatever",
		"/api/vulnhub/vulns?flowState=discovered,bogus",
		"/api/vulnhub/vulns?q=" + longQ,
	}
	for _, target := range cases {
		api := &fakeVulnhubBulkAPI{}
		svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
		rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, target, nil)
		resp := bulkDecodeResponse(t, rec)
		if rec.Code != http.StatusBadRequest || resp.Code != "BAD_QUERY" {
			t.Errorf("%s: status=%d body=%s", target, rec.Code, rec.Body.String())
		}
		if api.count() != 0 {
			t.Errorf("%s: bad query reached the platform (%d calls)", target, api.count())
		}
	}
}

func TestVulnhubBulkListErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
		wantCode   string
		wantRetry  string
	}{
		{"400", &vulnhub.APIError{Status: 400, Code: "FILTER_INVALID", Message: "bad filter"}, 400, "FILTER_INVALID", ""},
		{"403", &vulnhub.APIError{Status: 403, Code: "ARTEX_PROJECT_DENIED", Message: "denied"}, 403, "ARTEX_PROJECT_DENIED", ""},
		{"404", &vulnhub.APIError{Status: 404, Code: "PROJECT_NOT_FOUND", Message: "missing"}, 404, "PROJECT_NOT_FOUND", ""},
		{"409", &vulnhub.APIError{Status: 409, Code: "VULNHUB_BUSY", Message: "busy"}, 409, "VULNHUB_BUSY", ""},
		{"429", &vulnhub.APIError{Status: 429, Code: "RATE_LIMITED", Message: "slow down", RetryAfter: 7 * time.Second}, 429, "RATE_LIMITED", "7"},
		{"500", &vulnhub.APIError{Status: 500, Message: "upstream broke"}, 502, "VULNHUB_UPSTREAM_ERROR", ""},
		{"plain", errors.New("boom"), 502, "VULNHUB_UPSTREAM_ERROR", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubBulkAPI{listErr: tc.apiErr}
			svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
			rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns", nil)
			resp := bulkDecodeResponse(t, rec)
			if rec.Code != tc.wantStatus || resp.Code != tc.wantCode {
				t.Fatalf("status=%d body=%s, want %d/%s", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantCode)
			}
			if got := rec.Header().Get("Retry-After"); got != tc.wantRetry {
				t.Fatalf("Retry-After = %q, want %q", got, tc.wantRetry)
			}
		})
	}
}

func TestVulnhubBulkList401PersistsHalt(t *testing.T) {
	store := newMemVulnhubStore()
	api := &fakeVulnhubBulkAPI{listErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	cfg := testVulnhubConfig()
	svc := newBulkTestService(api, store, cfg, nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns", nil)
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusBadGateway || resp.Code != "ARTEX_KEY_REVOKED" || !resp.Halted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.halt == nil || store.halt.Code != "ARTEX_KEY_REVOKED" || store.halt.KeyHash != vulnhubKeyHash(cfg.APIKey) {
		t.Fatalf("halt = %+v", store.halt)
	}
	if !bulkHasEvent(store, vulnhubBulkEventHalted) {
		t.Fatalf("events = %s", bulkEventKinds(store))
	}
}

// --- pull/get ---

func TestVulnhubBulkGetVulnOwnership(t *testing.T) {
	detail := &vulnhub.VulnDetail{
		Vuln:      vulnhub.Vuln{ID: "v1", Code: "R-01", Title: "反射型 XSS", Severity: "high", Status: "open", ExternalID: "artex:inst-1:finding:7"},
		ProjectID: "p1",
	}
	api := &fakeVulnhubBulkAPI{detailResult: detail}
	svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)

	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns/v1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if !resp.OK || resp.ProjectID != "p1" || resp.Vuln == nil || resp.Vuln.ID != "v1" || resp.Vuln.Title != "反射型 XSS" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.ProjectVerified == nil || !*resp.ProjectVerified {
		t.Fatalf("project_verified = %v", resp.ProjectVerified)
	}
	if len(api.detailCalls) != 1 || api.detailCalls[0] != "v1" {
		t.Fatalf("detail calls = %v", api.detailCalls)
	}
	if len(api.getVulnIDs) != 0 {
		t.Fatalf("GetVuln fallback used for a detail-capable API: %v", api.getVulnIDs)
	}

	// Explicit matching projectId is accepted.
	rec = bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns/v1?projectId=p1", nil)
	if rec.Code != http.StatusOK || bulkDecodeResponse(t, rec).ProjectID != "p1" {
		t.Fatalf("explicit match: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// The embedded project.id is used when projectId is absent.
	embedded := &vulnhub.VulnDetail{Vuln: vulnhub.Vuln{ID: "v2"}, Project: &vulnhub.VulnProjectRef{ID: "p1"}}
	api2 := &fakeVulnhubBulkAPI{detailResult: embedded}
	svc2 := newBulkTestService(api2, newMemVulnhubStore(), testVulnhubConfig(), nil)
	rec = bulkRequest(t, bulkTestMux(svc2), http.MethodGet, "/api/vulnhub/vulns/v2", nil)
	if rec.Code != http.StatusOK || bulkDecodeResponse(t, rec).ProjectID != "p1" {
		t.Fatalf("embedded owner: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestVulnhubBulkGetVulnOwnershipDenied(t *testing.T) {
	// Owner project outside the allowlist -> 403.
	api := &fakeVulnhubBulkAPI{detailResult: &vulnhub.VulnDetail{Vuln: vulnhub.Vuln{ID: "v1"}, ProjectID: "p2"}}
	svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns/v1", nil)
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusForbidden || resp.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Explicit projectId p1 while the record belongs to p2 (both allowlisted)
	// is a cross-project probe -> 404.
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = []string{"p1", "p2"}
	api2 := &fakeVulnhubBulkAPI{detailResult: &vulnhub.VulnDetail{Vuln: vulnhub.Vuln{ID: "v1"}, ProjectID: "p2"}}
	svc2 := newBulkTestService(api2, newMemVulnhubStore(), cfg, nil)
	rec = bulkRequest(t, bulkTestMux(svc2), http.MethodGet, "/api/vulnhub/vulns/v1?projectId=p1", nil)
	resp = bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusNotFound || resp.Code != "VULN_NOT_FOUND" {
		t.Fatalf("mismatch: status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Without the explicit filter the same record is readable from an allowed project.
	rec = bulkRequest(t, bulkTestMux(svc2), http.MethodGet, "/api/vulnhub/vulns/v1", nil)
	if rec.Code != http.StatusOK || bulkDecodeResponse(t, rec).ProjectID != "p2" {
		t.Fatalf("allowed owner: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// A detail without an owner fails closed.
	api3 := &fakeVulnhubBulkAPI{detailResult: &vulnhub.VulnDetail{Vuln: vulnhub.Vuln{ID: "v1"}}}
	svc3 := newBulkTestService(api3, newMemVulnhubStore(), testVulnhubConfig(), nil)
	rec = bulkRequest(t, bulkTestMux(svc3), http.MethodGet, "/api/vulnhub/vulns/v1", nil)
	resp = bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusForbidden || resp.Code != "VULN_PROJECT_UNVERIFIED" {
		t.Fatalf("unverified owner: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestVulnhubBulkGetVulnFallbackWithoutDetailAPI(t *testing.T) {
	inner := &fakeVulnhubBulkAPI{getVulnResult: &vulnhub.Vuln{ID: "v1", Title: "fallback", Status: "open"}}
	api := &fakeVulnhubBulkNoDetailAPI{inner: inner}
	svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns/v1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if resp.Vuln == nil || resp.Vuln.ID != "v1" || resp.Vuln.Title != "fallback" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.ProjectVerified == nil || *resp.ProjectVerified {
		t.Fatalf("fallback must report project_verified=false, got %v", resp.ProjectVerified)
	}
	if len(inner.getVulnIDs) != 1 || inner.getVulnIDs[0] != "v1" {
		t.Fatalf("GetVuln calls = %v", inner.getVulnIDs)
	}
}

func TestVulnhubBulkGetVulnErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
		wantCode   string
	}{
		{"404", &vulnhub.APIError{Status: 404, Code: "VULN_NOT_FOUND", Message: "missing"}, 404, "VULN_NOT_FOUND"},
		{"429", &vulnhub.APIError{Status: 429, Code: "RATE_LIMITED", Message: "slow"}, 429, "RATE_LIMITED"},
		{"500", &vulnhub.APIError{Status: 500, Message: "broke"}, 502, "VULNHUB_UPSTREAM_ERROR"},
		{"plain", errors.New("boom"), 502, "VULNHUB_UPSTREAM_ERROR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubBulkAPI{detailErr: tc.apiErr}
			svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
			rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns/v1", nil)
			resp := bulkDecodeResponse(t, rec)
			if rec.Code != tc.wantStatus || resp.Code != tc.wantCode {
				t.Fatalf("status=%d body=%s, want %d/%s", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantCode)
			}
		})
	}
}

func TestVulnhubBulkGetVuln401PersistsHalt(t *testing.T) {
	store := newMemVulnhubStore()
	api := &fakeVulnhubBulkAPI{detailErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	svc := newBulkTestService(api, store, testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/vulns/v1", nil)
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusBadGateway || !resp.Halted || resp.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.halt == nil || store.halt.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("halt = %+v", store.halt)
	}
}

// --- project allowlist across all five endpoints ---

func TestVulnhubBulkProjectAllowlistEnforced(t *testing.T) {
	validPayload := bulkValidPayload()
	cases := []struct {
		name   string
		method string
		target string
		body   any
	}{
		{"list", http.MethodGet, "/api/vulnhub/vulns?projectId=p2", nil},
		{"get", http.MethodGet, "/api/vulnhub/vulns/v1?projectId=p2", nil},
		{"submit", http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"projectId": "p2", "vulns": []vulnhub.PushVulnInput{validPayload}}},
		{"job-get", http.MethodGet, "/api/vulnhub/jobs/j1?projectId=p2", nil},
		{"job-retry", http.MethodPost, "/api/vulnhub/jobs/j1/retry?projectId=p2", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubBulkAPI{}
			svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
			rec := bulkRequest(t, bulkTestMux(svc), tc.method, tc.target, tc.body)
			resp := bulkDecodeResponse(t, rec)
			if rec.Code != http.StatusForbidden || resp.Code != "ARTEX_PROJECT_DENIED" {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if api.count() != 0 {
				t.Fatalf("denied project reached the platform: %d calls", api.count())
			}
		})
	}
}

// --- bulk-async: local gate ---

func TestVulnhubBulkSubmitAllGateFailNoRemote(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	views := map[int64]*vulnhub.FindingView{8: bulkGatedView(8), 9: bulkGatedView(9)}
	svc := newBulkTestService(api, store, testVulnhubConfig(), views)

	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"findingIds": []int64{8, 9}})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if resp.OK || resp.Code != "LOCAL_GATE_FAILED" || resp.Total != 2 || resp.Sent != 0 || resp.Skipped != 2 {
		t.Fatalf("response = %+v", resp)
	}
	if len(resp.Items) != 2 {
		t.Fatalf("items = %+v", resp.Items)
	}
	for i, it := range resp.Items {
		if it.Status != "skipped" || it.Code != "LOCAL_GATE_FAILED" || it.Kind != "finding" || len(it.Missing) == 0 {
			t.Fatalf("item[%d] = %+v", i, it)
		}
	}
	if resp.Items[0].FindingID != 8 || resp.Items[1].FindingID != 9 {
		t.Fatalf("finding ids = %+v", resp.Items)
	}
	if api.count() != 0 {
		t.Fatalf("all-gate-failed batch performed remote calls: %d", api.count())
	}
	if len(api.uploads) != 0 || len(api.bulkInputs) != 0 {
		t.Fatalf("uploads=%d bulk=%d", len(api.uploads), len(api.bulkInputs))
	}
	if !bulkHasEvent(store, vulnhubBulkEventGateBlocked) {
		t.Fatalf("missing gate-blocked event: %s", bulkEventKinds(store))
	}
	for _, fid := range []int64{8, 9} {
		if !bulkHasFindingEvent(store, vulnhubBulkEventSkipped, fid) {
			t.Fatalf("missing skipped event for finding %d: %s", fid, bulkEventKinds(store))
		}
	}
}

func TestVulnhubBulkSubmitExplicitAllGateFailNoRemote(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"vulns": []vulnhub.PushVulnInput{{Title: "x"}}})
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusUnprocessableEntity || resp.Code != "LOCAL_GATE_FAILED" || resp.Sent != 0 || resp.Skipped != 1 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(resp.Items) != 1 || resp.Items[0].Kind != "vuln" || resp.Items[0].Status != "skipped" || len(resp.Items[0].Missing) == 0 {
		t.Fatalf("items = %+v", resp.Items)
	}
	if api.count() != 0 {
		t.Fatalf("all-gate-failed explicit batch performed %d remote calls", api.count())
	}
	if !bulkHasEvent(store, vulnhubBulkEventGateBlocked) {
		t.Fatalf("events = %s", bulkEventKinds(store))
	}
}

func TestVulnhubBulkSubmitPartialGateSendsOnlyValid(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	views := map[int64]*vulnhub.FindingView{7: bulkTestView(7), 8: bulkGatedView(8)}
	svc := newBulkTestService(api, store, testVulnhubConfig(), views)

	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"findingIds": []int64{7, 8}, "batchKey": "batch-partial", "options": map[string]any{"forceNew": true}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if !resp.OK || resp.Total != 2 || resp.Sent != 1 || resp.Skipped != 1 || resp.Mode != "findings" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.BatchKey != "batch-partial" || resp.BatchKeyAuto || resp.JobID != "j1" {
		t.Fatalf("batch/job = %+v", resp)
	}
	if len(resp.Items) != 2 {
		t.Fatalf("items = %+v", resp.Items)
	}
	if it := resp.Items[0]; it.Status != "queued" || it.Code != "" || it.FindingID != 7 ||
		it.ExternalID != "artex:inst-1:finding:7" || it.EvidenceCount != 1 || it.Title == "" {
		t.Fatalf("queued item = %+v", it)
	}
	if it := resp.Items[1]; it.Status != "skipped" || it.Code != "LOCAL_GATE_FAILED" || it.FindingID != 8 || len(it.Missing) == 0 {
		t.Fatalf("skipped item = %+v", it)
	}

	// Only the gate-passing item was sent; its proof was uploaded first.
	if len(api.uploads) != 1 || api.uploads[0].Kind != "screenshot" {
		t.Fatalf("uploads = %+v", api.uploads)
	}
	if len(api.bulkInputs) != 1 || api.bulkProjectIDs[0] != "p1" {
		t.Fatalf("bulk inputs = %+v projects = %v", api.bulkInputs, api.bulkProjectIDs)
	}
	in := api.bulkInputs[0]
	if in.BatchKey != "batch-partial" || len(in.Vulns) != 1 {
		t.Fatalf("bulk input = %+v", in)
	}
	if in.Options["forceNew"] != true {
		t.Fatalf("options passthrough = %+v", in.Options)
	}
	sent := in.Vulns[0]
	if sent.ExternalID != "artex:inst-1:finding:7" || len(sent.EvidenceIDs) != 1 || sent.EvidenceIDs[0] != "ev1" {
		t.Fatalf("sent payload = %+v", sent)
	}
	if len(sent.TestCases) == 0 {
		t.Fatalf("sent payload lost traffic test cases: %+v", sent)
	}
	if !bulkHasFindingEvent(store, vulnhubBulkEventQueued, 7) || !bulkHasFindingEvent(store, vulnhubBulkEventSkipped, 8) {
		t.Fatalf("events = %s", bulkEventKinds(store))
	}
	if !bulkHasEvent(store, vulnhubBulkEventSubmitted) {
		t.Fatalf("missing submitted event: %s", bulkEventKinds(store))
	}
}

func TestVulnhubBulkSubmitExplicitVulnsPartialGate(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), nil)
	bad := vulnhub.PushVulnInput{Title: "x"}
	good := bulkValidPayload()
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"vulns": []vulnhub.PushVulnInput{bad, good}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if !resp.OK || resp.Mode != "vulns" || resp.Total != 2 || resp.Sent != 1 || resp.Skipped != 1 {
		t.Fatalf("response = %+v", resp)
	}
	if resp.Items[0].Status != "skipped" || resp.Items[0].Code != "LOCAL_GATE_FAILED" || len(resp.Items[0].Missing) == 0 {
		t.Fatalf("bad item = %+v", resp.Items[0])
	}
	if resp.Items[1].Status != "queued" || resp.Items[1].Kind != "vuln" || resp.Items[1].ExternalID != good.ExternalID ||
		resp.Items[1].EvidenceCount != 1 {
		t.Fatalf("good item = %+v", resp.Items[1])
	}
	// Explicit payloads need no evidence upload; only the valid payload is sent.
	if len(api.uploads) != 0 {
		t.Fatalf("explicit mode uploaded evidence: %d", len(api.uploads))
	}
	if len(api.bulkInputs) != 1 || len(api.bulkInputs[0].Vulns) != 1 {
		t.Fatalf("bulk inputs = %+v", api.bulkInputs)
	}
	sent := api.bulkInputs[0].Vulns[0]
	if sent.ExternalID != good.ExternalID || sent.Title != good.Title || len(sent.EvidenceIDs) != 1 || sent.EvidenceIDs[0] != "ev-1" {
		t.Fatalf("sent payload = %+v", sent)
	}
	if len(api.bulkInputs[0].Vulns[0].TestCases) != len(good.TestCases) {
		t.Fatalf("test cases changed: %+v", api.bulkInputs[0].Vulns[0].TestCases)
	}
}

func TestVulnhubBulkSubmitMixedFindingAndExplicitVulns(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
	explicit := bulkValidPayload()
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"findingIds": []int64{7}, "vulns": []vulnhub.PushVulnInput{explicit}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if !resp.OK || resp.Mode != "mixed" || resp.Total != 2 || resp.Sent != 2 || resp.Skipped != 0 {
		t.Fatalf("response = %+v", resp)
	}
	if len(resp.Items) != 2 || resp.Items[0].Kind != "finding" || resp.Items[0].FindingID != 7 ||
		resp.Items[1].Kind != "vuln" || resp.Items[1].ExternalID != explicit.ExternalID {
		t.Fatalf("items = %+v", resp.Items)
	}
	if len(api.bulkInputs) != 1 || len(api.bulkInputs[0].Vulns) != 2 {
		t.Fatalf("bulk inputs = %+v", api.bulkInputs)
	}
	// Findings are built first, then explicit payloads; evidence is uploaded
	// only for the local finding.
	if got := api.bulkInputs[0].Vulns[0].ExternalID; got != "artex:inst-1:finding:7" {
		t.Fatalf("first payload externalId = %q", got)
	}
	if got := api.bulkInputs[0].Vulns[1].ExternalID; got != explicit.ExternalID {
		t.Fatalf("second payload externalId = %q", got)
	}
	if len(api.uploads) != 1 {
		t.Fatalf("uploads = %d, want 1 (finding only)", len(api.uploads))
	}
}

// --- bulk-async: success, batchKey, dedupe ---

func TestVulnhubBulkSubmitFindingSuccessAutoBatchKey(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"findingIds": []int64{7}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if !resp.OK || resp.Mode != "findings" || resp.Total != 1 || resp.Sent != 1 || resp.Skipped != 0 || !resp.BatchKeyAuto {
		t.Fatalf("response = %+v", resp)
	}
	if resp.BatchKey == "" || len(resp.BatchKey) > vulnhubBulkMaxBatchKeyLen {
		t.Fatalf("batch key length = %d", len(resp.BatchKey))
	}
	if len(api.bulkInputs) != 1 || api.bulkInputs[0].BatchKey != resp.BatchKey {
		t.Fatalf("batch key not passed through: %+v", api.bulkInputs)
	}
	wantKey := vulnhubBulkContentBatchKey("p1", api.bulkInputs[0].Vulns)
	if resp.BatchKey != wantKey {
		t.Fatalf("batch key = %q, want content key %q", resp.BatchKey, wantKey)
	}
	if api.projectCalls != 1 || len(api.uploads) != 1 || len(api.bulkProjectIDs) != 1 || api.bulkProjectIDs[0] != "p1" {
		t.Fatalf("calls: project=%d uploads=%d bulk=%v", api.projectCalls, len(api.uploads), api.bulkProjectIDs)
	}
	if api.bulkInputs[0].Options != nil {
		t.Fatalf("options = %+v, want nil", api.bulkInputs[0].Options)
	}
	if len(api.bulkInputs[0].Vulns) != 1 || api.bulkInputs[0].Vulns[0].ExternalID != "artex:inst-1:finding:7" ||
		api.bulkInputs[0].Vulns[0].EvidenceIDs[0] != "ev1" {
		t.Fatalf("payload = %+v", api.bulkInputs[0].Vulns[0])
	}

	// Same content again derives the same content key (platform batchKey dedup).
	rec = bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"findingIds": []int64{7}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("second status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp2 := bulkDecodeResponse(t, rec)
	if resp2.BatchKey != resp.BatchKey {
		t.Fatalf("auto batch key not deterministic: %q vs %q", resp2.BatchKey, resp.BatchKey)
	}
}

func TestVulnhubBulkSubmitExplicitSuccessAndBatchKey(t *testing.T) {
	api := &fakeVulnhubBulkAPI{bulkJob: &vulnhub.Job{JobID: "job-42", Status: "pending", BatchKey: "explicit-key", DedupHit: true, Received: 1}}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), nil)
	payload := bulkValidPayload()
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"vulns": []vulnhub.PushVulnInput{payload}, "batchKey": "explicit-key"})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if !resp.OK || resp.JobID != "job-42" || resp.Status != "pending" || resp.BatchKey != "explicit-key" || resp.BatchKeyAuto {
		t.Fatalf("response = %+v", resp)
	}
	if !resp.Job.DedupHit || resp.Job.Received != 1 {
		t.Fatalf("job = %+v", resp.Job)
	}
	if len(api.bulkInputs) != 1 || api.bulkInputs[0].BatchKey != "explicit-key" || len(api.bulkInputs[0].Vulns) != 1 {
		t.Fatalf("bulk inputs = %+v", api.bulkInputs)
	}
	if !bulkHasEvent(store, vulnhubBulkEventSubmitted) {
		t.Fatalf("events = %s", bulkEventKinds(store))
	}
}

func TestVulnhubBulkSubmitDeduplicatesFindingIDs(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"findingIds": []int64{7, 7, 7}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if resp.Total != 1 || resp.Sent != 1 || len(resp.Items) != 1 {
		t.Fatalf("response = %+v", resp)
	}
	if len(resp.Warnings) == 0 || !strings.Contains(strings.Join(resp.Warnings, ","), "重复") {
		t.Fatalf("warnings = %v", resp.Warnings)
	}
	if len(api.bulkInputs) != 1 || len(api.bulkInputs[0].Vulns) != 1 || len(api.uploads) != 1 {
		t.Fatalf("uploads=%d bulk=%+v", len(api.uploads), api.bulkInputs)
	}
}

// --- bulk-async: request validation ---

func TestVulnhubBulkSubmitRejectsBadRequests(t *testing.T) {
	valid := bulkValidPayload()
	largeIDs := make([]int64, vulnhubBulkMaxItems+1)
	for i := range largeIDs {
		largeIDs[i] = int64(i + 1)
	}
	cases := []struct {
		name       string
		body       any
		wantStatus int
		wantCode   string
	}{
		{"empty", map[string]any{}, 400, "BULK_EMPTY"},
		{"zero finding id", map[string]any{"findingIds": []int64{0}}, 400, "BAD_FINDING_ID"},
		{"negative finding id", map[string]any{"findingIds": []int64{-3}}, 400, "BAD_FINDING_ID"},
		{"batch key too long", map[string]any{"findingIds": []int64{7}, "batchKey": strings.Repeat("k", vulnhubBulkMaxBatchKeyLen+1)}, 400, "BATCH_KEY_TOO_LONG"},
		{"too many items", map[string]any{"findingIds": largeIDs}, 400, "BULK_TOO_LARGE"},
		{"malformed json", []byte(`{"findingIds":[`), 400, "BAD_JSON"},
		{"trailing data", []byte(`{"findingIds":[7]} {}`), 400, "BAD_JSON"},
		{"empty body", nil, 400, "BAD_JSON"},
		{"wrong type", []byte(`{"findingIds":"seven"}`), 400, "BAD_JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubBulkAPI{}
			svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
			rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", tc.body)
			resp := bulkDecodeResponse(t, rec)
			if rec.Code != tc.wantStatus || resp.Code != tc.wantCode {
				t.Fatalf("status=%d body=%s, want %d/%s", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantCode)
			}
			if api.count() != 0 {
				t.Fatalf("bad request reached the platform: %d calls", api.count())
			}
		})
	}

	// Sanity: the same request shape with a valid payload is accepted.
	api := &fakeVulnhubBulkAPI{}
	svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
		map[string]any{"vulns": []vulnhub.PushVulnInput{valid}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("valid batch: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// --- bulk-async: phase / retest guards ---

func TestVulnhubBulkSubmitProjectPhaseGuards(t *testing.T) {
	t.Run("delivered phase locks submission", func(t *testing.T) {
		api := &fakeVulnhubBulkAPI{project: &vulnhub.Project{ID: "p1", Status: "delivered"}}
		store := newMemVulnhubStore()
		svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
		rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
		resp := bulkDecodeResponse(t, rec)
		if rec.Code != http.StatusConflict || resp.Code != "PROJECT_TSF_LOCKED" {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(api.uploads) != 0 || len(api.bulkInputs) != 0 {
			t.Fatalf("locked phase wrote: uploads=%d bulk=%d", len(api.uploads), len(api.bulkInputs))
		}
		if !bulkHasEvent(store, vulnhubBulkEventRejected) {
			t.Fatalf("events = %s", bulkEventKinds(store))
		}
	})

	t.Run("retest blocks unmapped findings before upload", func(t *testing.T) {
		api := &fakeVulnhubBulkAPI{project: &vulnhub.Project{ID: "p1", Status: "retest"}}
		store := newMemVulnhubStore()
		svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
		rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
		resp := bulkDecodeResponse(t, rec)
		if rec.Code != http.StatusConflict || resp.Code != "RETEST_NEW_VULN_FORBIDDEN" {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(api.uploads) != 0 || len(api.bulkInputs) != 0 {
			t.Fatalf("blocked retest wrote: uploads=%d bulk=%d", len(api.uploads), len(api.bulkInputs))
		}
		var details struct {
			BlockedFindingIDs []int64 `json:"blocked_finding_ids"`
		}
		if err := json.Unmarshal(resp.Details, &details); err != nil || len(details.BlockedFindingIDs) != 1 || details.BlockedFindingIDs[0] != 7 {
			t.Fatalf("details = %s (err=%v)", string(resp.Details), err)
		}
	})

	t.Run("retest allows mapped finding and preserves externalId", func(t *testing.T) {
		api := &fakeVulnhubBulkAPI{project: &vulnhub.Project{ID: "p1", Status: "retest"}}
		store := newMemVulnhubStore()
		store.subs[memSubKey(7, "p1")] = &db.VulnhubSubmission{
			ID: 1, FindingID: 7, ProjectID: "p1", ExternalID: "artex:legacy:finding:7",
			PlatformVulnID: "v1", PlatformCode: "R-01", State: db.VulnhubStateSubmitted,
		}
		svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
		rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		resp := bulkDecodeResponse(t, rec)
		if resp.Items[0].ExternalID != "artex:legacy:finding:7" {
			t.Fatalf("item externalId = %q", resp.Items[0].ExternalID)
		}
		if len(api.bulkInputs) != 1 || api.bulkInputs[0].Vulns[0].ExternalID != "artex:legacy:finding:7" {
			t.Fatalf("bulk payload externalId not preserved: %+v", api.bulkInputs)
		}
	})

	t.Run("unknown phase warns and continues", func(t *testing.T) {
		api := &fakeVulnhubBulkAPI{project: &vulnhub.Project{ID: "p1"}}
		store := newMemVulnhubStore()
		svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
		rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
		resp := bulkDecodeResponse(t, rec)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(strings.Join(resp.Warnings, ","), "phase") {
			t.Fatalf("warnings = %v", resp.Warnings)
		}
	})
}

// --- bulk-async: halt handling ---

func TestVulnhubBulkSubmitHaltBlocksBeforeRemote(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	cfg := testVulnhubConfig()
	store.halt = &db.VulnhubHalt{Code: "ARTEX_KEY_REVOKED", Message: "revoked", At: time.Now(), KeyHash: vulnhubKeyHash(cfg.APIKey)}
	svc := newBulkTestService(api, store, cfg, map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusConflict || resp.Code != "VULNHUB_HALTED" || !resp.Halted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if api.count() != 0 {
		t.Fatalf("halted submit reached the platform: %d calls", api.count())
	}

	// A rotated API key clears the stale halt automatically.
	cfg2 := testVulnhubConfig()
	cfg2.APIKey = "vh_artex_rotated_key"
	api2 := &fakeVulnhubBulkAPI{}
	store2 := newMemVulnhubStore()
	store2.halt = store.halt
	svc2 := newBulkTestService(api2, store2, cfg2, map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
	rec = bulkRequest(t, bulkTestMux(svc2), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("rotated key: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store2.halt != nil {
		t.Fatal("stale halt not cleared after key rotation")
	}
}

func TestVulnhubBulkSubmit401HaltsAndBlocksNext(t *testing.T) {
	api := &fakeVulnhubBulkAPI{bulkErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	store := newMemVulnhubStore()
	cfg := testVulnhubConfig()
	svc := newBulkTestService(api, store, cfg, map[int64]*vulnhub.FindingView{7: bulkTestView(7)})

	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusBadGateway || resp.Code != "ARTEX_KEY_REVOKED" || !resp.Halted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.halt == nil || store.halt.Code != "ARTEX_KEY_REVOKED" || store.halt.KeyHash != vulnhubKeyHash(cfg.APIKey) {
		t.Fatalf("halt = %+v", store.halt)
	}
	if !bulkHasEvent(store, vulnhubBulkEventHalted) {
		t.Fatalf("events = %s", bulkEventKinds(store))
	}
	if len(api.uploads) != 1 || len(api.bulkInputs) != 1 {
		t.Fatalf("expected evidence upload then bulk push: uploads=%d bulk=%d", len(api.uploads), len(api.bulkInputs))
	}

	// The persisted halt blocks the next submit before any remote call.
	api.bulkErr = nil
	calls, uploads, bulks := api.count(), len(api.uploads), len(api.bulkInputs)
	rec = bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
	resp = bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusConflict || resp.Code != "VULNHUB_HALTED" || !resp.Halted {
		t.Fatalf("second status=%d body=%s", rec.Code, rec.Body.String())
	}
	if api.count() != calls || len(api.uploads) != uploads || len(api.bulkInputs) != bulks {
		t.Fatalf("halted submit made remote calls: calls %d->%d uploads %d->%d bulk %d->%d",
			calls, api.count(), uploads, len(api.uploads), bulks, len(api.bulkInputs))
	}
}

func TestVulnhubBulkSubmitUpload401Halts(t *testing.T) {
	api := &fakeVulnhubBulkAPI{uploadErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", map[string]any{"findingIds": []int64{7}})
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusBadGateway || !resp.Halted || resp.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.halt == nil || store.halt.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("halt = %+v", store.halt)
	}
	if len(api.bulkInputs) != 0 {
		t.Fatalf("bulk job must not be created after upload 401: %d", len(api.bulkInputs))
	}
}

// --- bulk-async: upstream error mapping ---

func TestVulnhubBulkSubmitErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
		wantCode   string
		wantRetry  string
	}{
		{"400", &vulnhub.APIError{Status: 400, Code: "BULK_VALIDATION_FAILED", Message: "bad batch"}, 400, "BULK_VALIDATION_FAILED", ""},
		{"403", &vulnhub.APIError{Status: 403, Code: "ARTEX_PROJECT_DENIED", Message: "denied"}, 403, "ARTEX_PROJECT_DENIED", ""},
		{"404", &vulnhub.APIError{Status: 404, Code: "PROJECT_NOT_FOUND", Message: "missing"}, 404, "PROJECT_NOT_FOUND", ""},
		{"409", &vulnhub.APIError{Status: 409, Code: "RETEST_NEW_VULN_FORBIDDEN", Message: "frozen"}, 409, "RETEST_NEW_VULN_FORBIDDEN", ""},
		{"413", &vulnhub.APIError{Status: 413, Code: "BODY_TOO_LARGE", Message: "too big"}, 413, "BODY_TOO_LARGE", ""},
		{"429", &vulnhub.APIError{Status: 429, Code: "RATE_LIMITED", Message: "slow", RetryAfter: 9 * time.Second}, 429, "RATE_LIMITED", "9"},
		{"500", &vulnhub.APIError{Status: 500, Message: "broke"}, 502, "VULNHUB_UPSTREAM_ERROR", ""},
		{"plain", errors.New("boom"), 502, "VULNHUB_UPSTREAM_ERROR", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubBulkAPI{bulkErr: tc.apiErr}
			store := newMemVulnhubStore()
			svc := newBulkTestService(api, store, testVulnhubConfig(), nil)
			rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async",
				map[string]any{"vulns": []vulnhub.PushVulnInput{bulkValidPayload()}})
			resp := bulkDecodeResponse(t, rec)
			if rec.Code != tc.wantStatus || resp.Code != tc.wantCode {
				t.Fatalf("status=%d body=%s, want %d/%s", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantCode)
			}
			if got := rec.Header().Get("Retry-After"); got != tc.wantRetry {
				t.Fatalf("Retry-After = %q, want %q", got, tc.wantRetry)
			}
			if store.halt != nil {
				t.Fatalf("non-401 error persisted a halt: %+v", store.halt)
			}
			if tc.name == "400" || tc.name == "403" || tc.name == "404" || tc.name == "409" || tc.name == "413" || tc.name == "429" {
				if !bulkHasEvent(store, vulnhubBulkEventRejected) {
					t.Fatalf("missing rejected event: %s", bulkEventKinds(store))
				}
			} else if !bulkHasEvent(store, vulnhubBulkEventFailed) {
				t.Fatalf("missing failed event: %s", bulkEventKinds(store))
			}
		})
	}
}

// --- jobs: get / retry ---

func TestVulnhubBulkGetJob(t *testing.T) {
	job := &vulnhub.Job{
		JobID: "j1", Status: "running", Stage: "chunk-2", Kind: "ingest_batch", BatchKey: "bk",
		Received: 2, Progress: json.RawMessage(`{"done":1,"total":2}`),
		Results: []vulnhub.BulkResult{
			{Index: 0, ExternalID: "artex:inst-1:finding:7", ID: "v1", Code: "R-01", Dedup: "created"},
			{Index: 1, ExternalID: "artex:inst-1:finding:8", Error: "VULN_ELEMENTS_MISSING"},
		},
	}
	api := &fakeVulnhubBulkAPI{getJobResult: job}
	svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/jobs/j1?projectId=p1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if !resp.OK || resp.ProjectID != "p1" || resp.JobID != "j1" || resp.Status != "running" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.Job == nil || resp.Job.Stage != "chunk-2" || resp.Job.Kind != "ingest_batch" || resp.Job.Received != 2 ||
		len(resp.Job.Results) != 2 || resp.Job.Results[1].Error != "VULN_ELEMENTS_MISSING" {
		t.Fatalf("job = %+v", resp.Job)
	}
	if string(resp.Job.Progress) != `{"done":1,"total":2}` {
		t.Fatalf("progress = %s", string(resp.Job.Progress))
	}
	if len(api.getJobIDs) != 1 || api.getJobIDs[0] != "j1" || api.getJobProjectIDs[0] != "p1" {
		t.Fatalf("getJob calls: ids=%v projects=%v", api.getJobIDs, api.getJobProjectIDs)
	}

	// projectId defaults like the other endpoints.
	rec = bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/jobs/j1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("default project: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(api.getJobProjectIDs) != 2 || api.getJobProjectIDs[1] != "p1" {
		t.Fatalf("default getJob project = %v", api.getJobProjectIDs)
	}
}

func TestVulnhubBulkGetJobErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
		wantCode   string
	}{
		{"404", &vulnhub.APIError{Status: 404, Code: "BULK_JOB_NOT_FOUND", Message: "missing job"}, 404, "BULK_JOB_NOT_FOUND"},
		{"404-default-code", &vulnhub.APIError{Status: 404, Message: "missing"}, 404, "VULNHUB_NOT_FOUND"},
		{"429", &vulnhub.APIError{Status: 429, Code: "RATE_LIMITED", Message: "slow"}, 429, "RATE_LIMITED"},
		{"500", &vulnhub.APIError{Status: 500, Message: "broke"}, 502, "VULNHUB_UPSTREAM_ERROR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubBulkAPI{getJobErr: tc.apiErr}
			svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
			rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/jobs/j1", nil)
			resp := bulkDecodeResponse(t, rec)
			if rec.Code != tc.wantStatus || resp.Code != tc.wantCode {
				t.Fatalf("status=%d body=%s, want %d/%s", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantCode)
			}
		})
	}
}

func TestVulnhubBulkRetryJob(t *testing.T) {
	api := &fakeVulnhubBulkAPI{retryResult: &vulnhub.Job{JobID: "j1", Status: "pending", BatchKey: "bk"}}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/jobs/j1/retry?projectId=p1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := bulkDecodeResponse(t, rec)
	if !resp.OK || !resp.Retried || resp.JobID != "j1" || resp.Status != "pending" || resp.ProjectID != "p1" {
		t.Fatalf("response = %+v", resp)
	}
	if len(api.retryIDs) != 1 || api.retryIDs[0] != "j1" || api.retryProjectIDs[0] != "p1" {
		t.Fatalf("retry calls: ids=%v projects=%v", api.retryIDs, api.retryProjectIDs)
	}
	if !bulkHasEvent(store, vulnhubBulkEventRetry) {
		t.Fatalf("events = %s", bulkEventKinds(store))
	}

	// projectId defaults.
	rec = bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/jobs/j1/retry", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("default project: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(api.retryProjectIDs) != 2 || api.retryProjectIDs[1] != "p1" {
		t.Fatalf("default retry project = %v", api.retryProjectIDs)
	}
}

func TestVulnhubBulkRetryJobErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
		wantCode   string
	}{
		{"400-not-retryable", &vulnhub.APIError{Status: 400, Code: "JOB_NOT_RETRYABLE", Message: "running"}, 400, "JOB_NOT_RETRYABLE"},
		{"409", &vulnhub.APIError{Status: 409, Code: "VULNHUB_CONFLICT", Message: "busy"}, 409, "VULNHUB_CONFLICT"},
		{"429", &vulnhub.APIError{Status: 429, Code: "RATE_LIMITED", Message: "slow"}, 429, "RATE_LIMITED"},
		{"500", &vulnhub.APIError{Status: 500, Message: "broke"}, 502, "VULNHUB_UPSTREAM_ERROR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeVulnhubBulkAPI{retryErr: tc.apiErr}
			store := newMemVulnhubStore()
			svc := newBulkTestService(api, store, testVulnhubConfig(), nil)
			rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/jobs/j1/retry", nil)
			resp := bulkDecodeResponse(t, rec)
			if rec.Code != tc.wantStatus || resp.Code != tc.wantCode {
				t.Fatalf("status=%d body=%s, want %d/%s", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantCode)
			}
			if !bulkHasEvent(store, vulnhubBulkEventRetryFailed) {
				t.Fatalf("missing retry-failed event: %s", bulkEventKinds(store))
			}
		})
	}
}

func TestVulnhubBulkRetryJobHaltHandling(t *testing.T) {
	// An active halt blocks retry before any remote call.
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	cfg := testVulnhubConfig()
	store.halt = &db.VulnhubHalt{Code: "ARTEX_KEY_REVOKED", Message: "revoked", At: time.Now(), KeyHash: vulnhubKeyHash(cfg.APIKey)}
	svc := newBulkTestService(api, store, cfg, nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/jobs/j1/retry", nil)
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusConflict || resp.Code != "VULNHUB_HALTED" || !resp.Halted {
		t.Fatalf("halted retry: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if api.count() != 0 {
		t.Fatalf("halted retry reached the platform: %d calls", api.count())
	}

	// A 401 on retry persists the halt and blocks the next retry.
	api2 := &fakeVulnhubBulkAPI{retryErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	store2 := newMemVulnhubStore()
	svc2 := newBulkTestService(api2, store2, testVulnhubConfig(), nil)
	rec = bulkRequest(t, bulkTestMux(svc2), http.MethodPost, "/api/vulnhub/jobs/j1/retry", nil)
	resp = bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusBadGateway || !resp.Halted || resp.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("401 retry: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store2.halt == nil || store2.halt.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("halt = %+v", store2.halt)
	}
	if !bulkHasEvent(store2, vulnhubBulkEventHalted) {
		t.Fatalf("events = %s", bulkEventKinds(store2))
	}
	calls := api2.count()
	api2.retryErr = nil
	rec = bulkRequest(t, bulkTestMux(svc2), http.MethodPost, "/api/vulnhub/jobs/j1/retry", nil)
	resp = bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusConflict || resp.Code != "VULNHUB_HALTED" || !resp.Halted {
		t.Fatalf("retry after halt: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if api2.count() != calls {
		t.Fatalf("retry after halt made remote calls: %d -> %d", calls, api2.count())
	}
}

func TestVulnhubBulkGetJob401PersistsHalt(t *testing.T) {
	store := newMemVulnhubStore()
	api := &fakeVulnhubBulkAPI{getJobErr: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}
	svc := newBulkTestService(api, store, testVulnhubConfig(), nil)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodGet, "/api/vulnhub/jobs/j1", nil)
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusBadGateway || !resp.Halted || resp.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.halt == nil || store.halt.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("halt = %+v", store.halt)
	}
}

// --- body cap ---

func TestVulnhubBulkSubmitBodyTooLarge(t *testing.T) {
	api := &fakeVulnhubBulkAPI{}
	svc := newBulkTestService(api, newMemVulnhubStore(), testVulnhubConfig(), nil)
	// A JSON string value just over the 20 MiB cap (cheap to build, no huge map).
	payload := []byte(`{"vulns":[],"options":{"pad":"` + strings.Repeat("x", vulnhubBulkMaxBodyBytes) + `"}}`)
	rec := bulkRequest(t, bulkTestMux(svc), http.MethodPost, "/api/vulnhub/vulns/bulk-async", payload)
	resp := bulkDecodeResponse(t, rec)
	if rec.Code != http.StatusRequestEntityTooLarge || resp.Code != "BODY_TOO_LARGE" {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String()[:min(len(rec.Body.String()), 300)])
	}
	if api.count() != 0 {
		t.Fatalf("oversized body reached the platform: %d calls", api.count())
	}
}
