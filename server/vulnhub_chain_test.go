package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
)

// --- fakes (no PostgreSQL, no network) ---

type chainListCall struct {
	projectID string
	filter    vulnhub.ChainListFilter
}

// fakeVulnhubChainAPI implements vulnhubChainAPI. The submission and retest
// fakes stay untouched because the chain interface is separate.
type fakeVulnhubChainAPI struct {
	mu    sync.Mutex
	calls int

	list      *vulnhub.ChainList
	listErr   error
	listCalls []chainListCall

	chains   map[string]*vulnhub.ChainDetail
	getErr   error
	getCalls []string
}

func chainTestAPI() *fakeVulnhubChainAPI {
	return &fakeVulnhubChainAPI{chains: map[string]*vulnhub.ChainDetail{}}
}

func (f *fakeVulnhubChainAPI) ListChains(_ context.Context, projectID string, filter vulnhub.ChainListFilter) (*vulnhub.ChainList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.listCalls = append(f.listCalls, chainListCall{projectID: projectID, filter: filter})
	if f.listErr != nil {
		return nil, f.listErr
	}
	if f.list == nil {
		return &vulnhub.ChainList{}, nil
	}
	cp := *f.list
	cp.Items = append([]vulnhub.ChainDetail(nil), f.list.Items...)
	return &cp, nil
}

func (f *fakeVulnhubChainAPI) GetChain(_ context.Context, chainID string) (*vulnhub.ChainDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.getCalls = append(f.getCalls, chainID)
	if f.getErr != nil {
		return nil, f.getErr
	}
	if d := f.chains[chainID]; d != nil {
		cp := *d
		return &cp, nil
	}
	return nil, &vulnhub.APIError{Status: http.StatusNotFound, Code: "CHAIN_NOT_FOUND", Message: "攻击链路不存在"}
}

// --- helpers ---

func chainTestFactoryFor(c *vulnhubChains) vulnhubChainsFactory {
	return func() (*vulnhubChains, error) { return c, nil }
}

func newTestChains(api *fakeVulnhubChainAPI, store *memVulnhubStore, view *vulnhub.FindingView, cfg config.Vulnhub) *vulnhubChains {
	return &vulnhubChains{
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

const chainTestDescription = "通过信息泄露获取凭据后越权进入后台，最终利用上传接口执行命令获取服务器权限。"

func chainTestDetail(projectID string) *vulnhub.ChainDetail {
	return &vulnhub.ChainDetail{
		ID: "c1", Code: "C-01", Name: "信息泄露 → 越权 → RCE",
		ProjectID: projectID, Goal: "获取生产服务器 root 权限",
		EntryPoint: "https://target.example/api", Description: chainTestDescription,
		Impact: "可接管生产服务器", Prerequisites: "需已登录用户",
		Severity: "high", Status: "draft", Tags: []string{"web"},
		Steps: []vulnhub.ChainStepDetail{
			{ChainStep: vulnhub.ChainStep{Order: 1, Title: "信息泄露", Detail: "接口泄露凭据", VulnID: "v1"}},
			{ChainStep: vulnhub.ChainStep{Order: 2, Title: "越权进入后台", Detail: "利用泄露凭据登录后台", VulnID: "v2"}},
		},
	}
}

func asChainError(t *testing.T, err error) *vulnhubChainError {
	t.Helper()
	var ce *vulnhubChainError
	if !errors.As(err, &ce) {
		t.Fatalf("error type = %T (%v), want *vulnhubChainError", err, err)
	}
	return ce
}

func decodeChainTestJSON(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
}

func chainTestErrorMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	decodeChainTestJSON(t, rec, &body)
	return body
}

func chainTestRequest(method, target, body string) *http.Request {
	return httptest.NewRequest(method, target, strings.NewReader(body))
}

func doVulnhubChainListHTTP(t *testing.T, c *vulnhubChains, rawQuery string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := chainTestRequest(http.MethodGet, "/api/vulnhub/chains"+rawQuery, "")
	rec := httptest.NewRecorder()
	s.handleVulnhubChainList(rec, req, chainTestFactoryFor(c))
	return rec
}

func doVulnhubChainGetHTTP(t *testing.T, c *vulnhubChains, chainID, rawQuery string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := chainTestRequest(http.MethodGet, "/api/vulnhub/chains/"+chainID+rawQuery, "")
	req.SetPathValue("chainId", chainID)
	rec := httptest.NewRecorder()
	s.handleVulnhubChainGet(rec, req, chainTestFactoryFor(c))
	return rec
}

// --- list ---

func TestVulnhubChainListProjectScoping(t *testing.T) {
	ctx := context.Background()
	api := chainTestAPI()
	api.list = &vulnhub.ChainList{
		Items: []vulnhub.ChainDetail{
			{ID: "c1", ProjectID: "p1", Name: "项目内链"},
			{ID: "c2", ProjectID: "p2", Name: "跨项目链"},
			{ID: "c3", Name: "无归属链"},
		},
		Total: 3,
	}
	c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())

	// No projectId resolves the configured default (p1); rows from another
	// project are dropped defensively and the total is recomputed.
	list, projectID, err := c.List(ctx, vulnhubChainListRequest{Page: 1, PageSize: 20})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if projectID != "p1" || len(api.listCalls) != 1 || api.listCalls[0].projectID != "p1" {
		t.Fatalf("project = %q, api saw %+v", projectID, api.listCalls)
	}
	if len(list.Items) != 2 || list.Items[0].ID != "c1" || list.Items[1].ID != "c3" {
		t.Fatalf("items = %+v", list.Items)
	}
	if list.Total != 2 || list.Page != 1 || list.PageSize != 20 {
		t.Fatalf("page = total %d page %d size %d", list.Total, list.Page, list.PageSize)
	}

	// Validated filters/page travel to the SDK call unchanged.
	api.listCalls = nil
	api.list = &vulnhub.ChainList{Items: []vulnhub.ChainDetail{}, Total: 0, Page: 2, PageSize: 50}
	if _, _, err := c.List(ctx, vulnhubChainListRequest{
		ProjectID: "p1", Page: 2, PageSize: 50, Status: "draft,validated",
		Q: "注入", Origin: "human", HypothesisState: "pending_verify",
	}); err != nil {
		t.Fatalf("List filtered: %v", err)
	}
	call := api.listCalls[0]
	if call.projectID != "p1" || call.filter.Page != 2 || call.filter.PageSize != 50 ||
		call.filter.Status != "draft,validated" || call.filter.Q != "注入" ||
		call.filter.Origin != "human" || call.filter.HypothesisState != "pending_verify" {
		t.Fatalf("filter = %+v", call)
	}

	// A project outside vulnhub.projectIds is denied before any remote call.
	before := api.calls
	_, _, err = c.List(ctx, vulnhubChainListRequest{ProjectID: "p2", Page: 1, PageSize: 20})
	if ce := asChainError(t, err); ce.Status != http.StatusForbidden || ce.Code != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("denied list error = %+v", ce)
	}
	if api.calls != before {
		t.Fatalf("denied list reached the platform: %d -> %d", before, api.calls)
	}

	// Multiple allowed projects without a default require an explicit choice.
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = []string{"p1", "p3"}
	cfg.DefaultProjectID = ""
	c2 := newTestChains(api, newMemVulnhubStore(), serverTestView(), cfg)
	_, _, err = c2.List(ctx, vulnhubChainListRequest{Page: 1, PageSize: 20})
	if ce := asChainError(t, err); ce.Status != http.StatusBadRequest || ce.Code != "PROJECT_REQUIRED" {
		t.Fatalf("missing default error = %+v", ce)
	}

	// Unconfigured => stable 503 code.
	cfg3 := testVulnhubConfig()
	cfg3.BaseURL, cfg3.APIKey = "", ""
	c3 := newTestChains(api, newMemVulnhubStore(), serverTestView(), cfg3)
	_, _, err = c3.List(ctx, vulnhubChainListRequest{Page: 1, PageSize: 20})
	if ce := asChainError(t, err); ce.Status != http.StatusServiceUnavailable || ce.Code != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("unconfigured error = %+v", ce)
	}
}

func TestVulnhubChainListHandler(t *testing.T) {
	api := chainTestAPI()
	api.list = &vulnhub.ChainList{
		Items: []vulnhub.ChainDetail{
			{ID: "c1", ProjectID: "p1", Name: "SQL 注入链", Status: "draft"},
			{ID: "c2", ProjectID: "p2", Name: "其他项目链"},
		},
		Total: 2, Page: 2, PageSize: 50,
	}
	c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())

	rec := doVulnhubChainListHTTP(t, c, "?projectId=p1&page=2&pageSize=100&status=draft,validated&q=注入&origin=human&hypothesisState=pending_verify")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK        bool   `json:"ok"`
		ProjectID string `json:"project_id"`
		Items     []struct {
			ID        string `json:"id"`
			ProjectID string `json:"projectId"`
		} `json:"items"`
		Total    int `json:"total"`
		Page     int `json:"page"`
		PageSize int `json:"page_size"`
	}
	decodeChainTestJSON(t, rec, &body)
	if !body.OK || body.ProjectID != "p1" || body.Total != 1 || body.Page != 2 || body.PageSize != 50 {
		t.Fatalf("body = %+v", body)
	}
	if len(body.Items) != 1 || body.Items[0].ID != "c1" || body.Items[0].ProjectID != "p1" {
		t.Fatalf("items = %+v", body.Items)
	}
	call := api.listCalls[0]
	if call.projectID != "p1" || call.filter.Page != 2 || call.filter.PageSize != 50 ||
		call.filter.Status != "draft,validated" || call.filter.Q != "注入" ||
		call.filter.Origin != "human" || call.filter.HypothesisState != "pending_verify" {
		t.Fatalf("api call = %+v", call)
	}

	// Defaults: page=1, pageSize=20; empty items serialise as [].
	api.list = &vulnhub.ChainList{}
	rec = doVulnhubChainListHTTP(t, c, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("defaults status=%d body=%s", rec.Code, rec.Body.String())
	}
	var defaults struct {
		ProjectID string            `json:"project_id"`
		Items     []json.RawMessage `json:"items"`
		Total     int               `json:"total"`
		Page      int               `json:"page"`
		PageSize  int               `json:"page_size"`
	}
	decodeChainTestJSON(t, rec, &defaults)
	if defaults.ProjectID != "p1" || defaults.Total != 0 || defaults.Page != 1 || defaults.PageSize != 20 || defaults.Items == nil {
		t.Fatalf("defaults body = %s", rec.Body.String())
	}

	// Factory failure => 503 VULNHUB_NOT_CONFIGURED.
	s := &Server{}
	rec = httptest.NewRecorder()
	req := chainTestRequest(http.MethodGet, "/api/vulnhub/chains", "")
	s.handleVulnhubChainList(rec, req, func() (*vulnhubChains, error) { return nil, errors.New("VulnHub 未配置") })
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable status=%d body=%s", rec.Code, rec.Body.String())
	}
	if m := chainTestErrorMap(t, rec); m["code"] != "VULNHUB_NOT_CONFIGURED" {
		t.Fatalf("unavailable body = %v", m)
	}
}

func TestVulnhubChainListQueryValidation(t *testing.T) {
	cases := []struct{ name, query string }{
		{"page zero", "?page=0"},
		{"page text", "?page=abc"},
		{"pageSize zero", "?pageSize=0"},
		{"pageSize negative", "?pageSize=-5"},
		{"status invalid", "?status=draft,bogus"},
		{"origin invalid", "?origin=robot"},
		{"hypothesisState invalid", "?hypothesisState=maybe"},
		{"q too long", "?q=" + strings.Repeat("a", maxVulnhubChainListQ+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := chainTestAPI()
			c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
			rec := doVulnhubChainListHTTP(t, c, tc.query)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			body := chainTestErrorMap(t, rec)
			if body["code"] != "VALIDATION_ERROR" {
				t.Fatalf("code=%v body=%v", body["code"], body)
			}
			if api.calls != 0 {
				t.Fatalf("invalid query reached the platform: calls=%d", api.calls)
			}
		})
	}
}

// --- get ---

func TestVulnhubChainGetOwnership(t *testing.T) {
	api := chainTestAPI()
	api.chains["c1"] = chainTestDetail("p1")
	api.chains["c2"] = chainTestDetail("p2")
	api.chains["c3"] = &vulnhub.ChainDetail{ID: "c3", Name: "无归属链"}
	c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())

	rec := doVulnhubChainGetHTTP(t, c, "c1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK        bool                 `json:"ok"`
		ProjectID string               `json:"project_id"`
		Chain     *vulnhub.ChainDetail `json:"chain"`
	}
	decodeChainTestJSON(t, rec, &body)
	if !body.OK || body.ProjectID != "p1" || body.Chain == nil || body.Chain.ID != "c1" || body.Chain.ProjectID != "p1" {
		t.Fatalf("body = %+v", body)
	}
	if body.Chain.Goal != "获取生产服务器 root 权限" || len(body.Chain.Steps) != 2 || body.Chain.Steps[1].VulnID != "v2" {
		t.Fatalf("chain = %+v", body.Chain)
	}

	// A chain owned by a project outside the allowlist is denied and its data
	// is never returned.
	rec = doVulnhubChainGetHTTP(t, c, "c2", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-project status=%d body=%s", rec.Code, rec.Body.String())
	}
	if m := chainTestErrorMap(t, rec); m["code"] != "ARTEX_PROJECT_DENIED" || m["chain"] != nil || strings.Contains(rec.Body.String(), "跨项目") {
		t.Fatalf("cross-project body = %v", m)
	}

	// A chain without projectId cannot be attributed => fail closed.
	rec = doVulnhubChainGetHTTP(t, c, "c3", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unowned status=%d body=%s", rec.Code, rec.Body.String())
	}
	if m := chainTestErrorMap(t, rec); m["code"] != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("unowned body = %v", m)
	}

	// A matching ?projectId is accepted; a mismatched allowed project is
	// denied even though the owning project is itself allowed.
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = []string{"p1", "p3"}
	c2 := newTestChains(api, newMemVulnhubStore(), serverTestView(), cfg)
	if rec := doVulnhubChainGetHTTP(t, c2, "c1", "?projectId=p1"); rec.Code != http.StatusOK {
		t.Fatalf("matching project query status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doVulnhubChainGetHTTP(t, c2, "c1", "?projectId=p3")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatched project query status=%d body=%s", rec.Code, rec.Body.String())
	}
	if m := chainTestErrorMap(t, rec); m["code"] != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("mismatched project body = %v", m)
	}

	// A denied ?projectId is rejected before any remote call.
	before := len(api.getCalls)
	rec = doVulnhubChainGetHTTP(t, c, "c1", "?projectId=p9")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied project query status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(api.getCalls) != before {
		t.Fatalf("denied project query reached the platform: getCalls %d -> %d", before, len(api.getCalls))
	}

	// With no projectIds allowlist configured, id-addressed reads fail closed.
	cfg3 := testVulnhubConfig()
	cfg3.ProjectIDs = nil
	cfg3.DefaultProjectID = ""
	c3 := newTestChains(api, newMemVulnhubStore(), serverTestView(), cfg3)
	rec = doVulnhubChainGetHTTP(t, c3, "c1", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("empty allowlist status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestVulnhubChainGetErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
		wantCode   string
	}{
		{"not found", &vulnhub.APIError{Status: 404, Code: "CHAIN_NOT_FOUND", Message: "攻击链路不存在"}, 404, "CHAIN_NOT_FOUND"},
		{"project denied", &vulnhub.APIError{Status: 403, Code: "ARTEX_PROJECT_DENIED", Message: "project denied"}, 403, "ARTEX_PROJECT_DENIED"},
		{"rate limited", &vulnhub.APIError{Status: 429, Code: "RATE_LIMITED", Message: "slow down"}, 429, "RATE_LIMITED"},
		{"upstream 500", &vulnhub.APIError{Status: 500, Code: "INTERNAL", Message: "boom"}, 502, "INTERNAL"},
		{"transport", errors.New("dial tcp: refused"), 502, "VULNHUB_UPSTREAM_ERROR"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := chainTestAPI()
			api.getErr = tc.apiErr
			c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
			rec := doVulnhubChainGetHTTP(t, c, "c1", "")
			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want %d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			body := chainTestErrorMap(t, rec)
			if body["code"] != tc.wantCode {
				t.Fatalf("code=%v want %s body=%v", body["code"], tc.wantCode, body)
			}
			if body["error"] == "" {
				t.Fatalf("missing error message: %v", body)
			}
		})
	}

	// A 401 on a read persists the global halt and reports halted=true.
	api := chainTestAPI()
	api.getErr = &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
	store := newMemVulnhubStore()
	c := newTestChains(api, store, serverTestView(), testVulnhubConfig())
	rec := doVulnhubChainGetHTTP(t, c, "c1", "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("401 status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := chainTestErrorMap(t, rec)
	if body["code"] != "ARTEX_KEY_REVOKED" || body["halted"] != true {
		t.Fatalf("401 body = %v", body)
	}
	if store.halt == nil || store.halt.Code != "ARTEX_KEY_REVOKED" {
		t.Fatalf("halt = %+v", store.halt)
	}
}

// --- halt semantics ---

func TestVulnhubChainHaltPersistsOnReadAllowsReadsAndRotates(t *testing.T) {
	store := newMemVulnhubStore()
	cfg := testVulnhubConfig()
	api := chainTestAPI()
	api.getErr = &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
	c := newTestChains(api, store, serverTestView(), cfg)

	// A 401 on a read persists the halt.
	rec := doVulnhubChainGetHTTP(t, c, "c1", "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("401 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.halt == nil {
		t.Fatal("401 did not persist halt")
	}
	api.getErr = nil

	// The retained write guard still reports the active halt for the same key
	// (chain write routes were removed in v19; the guard keeps halt parity).
	if err := c.checkWritable(context.Background()); err == nil {
		t.Fatal("halted checkWritable should fail")
	} else if ce := asChainError(t, err); ce.Code != "VULNHUB_HALTED" || !ce.Halted {
		t.Fatalf("halted error = %+v", ce)
	}

	// Reads stay available while writes are halted.
	api.list = &vulnhub.ChainList{Items: []vulnhub.ChainDetail{{ID: "c1", ProjectID: "p1"}}}
	rec = doVulnhubChainListHTTP(t, c, "?projectId=p1")
	if rec.Code != http.StatusOK {
		t.Fatalf("halted list status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Rotating the API key clears the stale halt automatically.
	cfg2 := cfg
	cfg2.APIKey = "vh_artex_rotated_key"
	c2 := newTestChains(api, store, serverTestView(), cfg2)
	if err := c2.checkWritable(context.Background()); err != nil {
		t.Fatalf("rotated key checkWritable: %v", err)
	}
	if store.halt != nil {
		t.Fatalf("rotated key did not clear stale halt: %+v", store.halt)
	}
}

// --- routing ---

func TestVulnhubChainRoutesRegistered(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	s.registerVulnhubChains(mux)

	cases := []struct{ method, path, want string }{
		{http.MethodGet, "/api/vulnhub/chains", "GET /api/vulnhub/chains"},
		{http.MethodGet, "/api/vulnhub/chains/c1", "GET /api/vulnhub/chains/{chainId}"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		_, pattern := mux.Handler(req)
		if pattern != tc.want {
			t.Errorf("%s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}

	// Write routes were removed in v19 (outside the ARTEX key whitelist);
	// wrong methods must not resolve to a handler either.
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/vulnhub/chains"},
		{http.MethodPost, "/api/vulnhub/chains/validate"},
		{http.MethodPatch, "/api/vulnhub/chains/c1"},
		{http.MethodPost, "/api/vulnhub/chains/c1/status"},
		{http.MethodPost, "/api/exploration/findings/7/vulnhub/chain"},
		{http.MethodPut, "/api/vulnhub/chains/c1"},
		{http.MethodGet, "/api/vulnhub/chains/c1/status"},
		{http.MethodPost, "/api/vulnhub/chains/c1"},
		{http.MethodDelete, "/api/vulnhub/chains/c1"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern != "" {
			t.Errorf("%s %s unexpectedly matched %q", tc.method, tc.path, pattern)
		}
	}

	// The existing registerVulnhub hook wires the read-only chain routes too
	// (lead integration); the combined registration must not conflict.
	mux2 := http.NewServeMux()
	s2 := &Server{}
	s2.registerVulnhub(mux2)
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux2.Handler(req); pattern != tc.want {
			t.Errorf("combined mux: %s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}
}
