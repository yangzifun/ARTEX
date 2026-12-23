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
	"github.com/Autumn-27/artex/db"
)

// --- fakes (no PostgreSQL, no network) ---

type chainListCall struct {
	projectID string
	filter    vulnhub.ChainListFilter
}

type chainPushCall struct {
	projectID string
	input     vulnhub.PushChainInput
}

type chainUpdateCall struct {
	chainID string
	input   vulnhub.UpdateChainInput
}

type chainStatusCall struct {
	chainID string
	input   vulnhub.ChainStatusInput
}

type chainValidateCall struct {
	projectID string
	input     vulnhub.PushChainInput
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

	pushResult *vulnhub.Chain
	pushErr    error
	pushCalls  []chainPushCall

	updateResult *vulnhub.ChainDetail
	updateErr    error
	updateCalls  []chainUpdateCall

	statusResult *vulnhub.ChainDetail
	statusErr    error
	statusCalls  []chainStatusCall

	validateResult *vulnhub.ChainValidationResult
	validateErr    error
	validateCalls  []chainValidateCall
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

func (f *fakeVulnhubChainAPI) PushChain(_ context.Context, projectID string, in vulnhub.PushChainInput, _ ...vulnhub.CallOption) (*vulnhub.Chain, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.pushCalls = append(f.pushCalls, chainPushCall{projectID: projectID, input: in})
	if f.pushErr != nil {
		return nil, f.pushErr
	}
	if f.pushResult != nil {
		cp := *f.pushResult
		return &cp, nil
	}
	return &vulnhub.Chain{ID: "c-new", Code: "C-02", Name: in.Name, ExternalID: in.ExternalID, Dedup: "created"}, nil
}

func (f *fakeVulnhubChainAPI) UpdateChain(_ context.Context, chainID string, in vulnhub.UpdateChainInput, _ ...vulnhub.CallOption) (*vulnhub.ChainDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.updateCalls = append(f.updateCalls, chainUpdateCall{chainID: chainID, input: in})
	if f.updateErr != nil {
		return nil, f.updateErr
	}
	if f.updateResult != nil {
		cp := *f.updateResult
		return &cp, nil
	}
	if d := f.chains[chainID]; d != nil {
		cp := *d
		if in.Name != nil {
			cp.Name = *in.Name
		}
		if in.Goal != nil {
			cp.Goal = *in.Goal
		}
		if in.EntryPoint != nil {
			cp.EntryPoint = *in.EntryPoint
		}
		if in.Prerequisites != nil {
			cp.Prerequisites = *in.Prerequisites
		}
		if in.Impact != nil {
			cp.Impact = *in.Impact
		}
		if in.Description != nil {
			cp.Description = *in.Description
		}
		if in.Severity != nil {
			cp.Severity = *in.Severity
		}
		if in.Tags != nil {
			cp.Tags = append([]string(nil), (*in.Tags)...)
		}
		if in.ExternalID != nil {
			cp.ExternalID = *in.ExternalID
		}
		if in.KeyCommand != nil {
			cp.KeyCommand = *in.KeyCommand
		}
		if in.KeyResult != nil {
			cp.KeyResult = *in.KeyResult
		}
		if in.JudgmentBasis != nil {
			cp.JudgmentBasis = *in.JudgmentBasis
		}
		return &cp, nil
	}
	return &vulnhub.ChainDetail{ID: chainID, ProjectID: "p1"}, nil
}

func (f *fakeVulnhubChainAPI) UpdateChainStatus(_ context.Context, chainID string, in vulnhub.ChainStatusInput, _ ...vulnhub.CallOption) (*vulnhub.ChainDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.statusCalls = append(f.statusCalls, chainStatusCall{chainID: chainID, input: in})
	if f.statusErr != nil {
		return nil, f.statusErr
	}
	if f.statusResult != nil {
		cp := *f.statusResult
		return &cp, nil
	}
	if d := f.chains[chainID]; d != nil {
		cp := *d
		if cp.Status == in.Status {
			cp.Unchanged = true
		} else {
			cp.Status = in.Status
		}
		return &cp, nil
	}
	return &vulnhub.ChainDetail{ID: chainID, ProjectID: "p1", Status: in.Status}, nil
}

func (f *fakeVulnhubChainAPI) ValidateChain(_ context.Context, projectID string, in vulnhub.PushChainInput, _ ...vulnhub.CallOption) (*vulnhub.ChainValidationResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.validateCalls = append(f.validateCalls, chainValidateCall{projectID: projectID, input: in})
	if f.validateErr != nil {
		return nil, f.validateErr
	}
	if f.validateResult != nil {
		cp := *f.validateResult
		return &cp, nil
	}
	return &vulnhub.ChainValidationResult{Valid: true}, nil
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

func chainTestValidInput() vulnhub.PushChainInput {
	return vulnhub.PushChainInput{
		Name: "信息泄露 → 越权 → RCE", Goal: "获取生产服务器 root 权限",
		EntryPoint: "https://target.example/api", Description: chainTestDescription,
		Impact: "可接管生产服务器", Prerequisites: "需已登录用户",
		Severity: "high", Tags: []string{"web", "rce"}, ExternalID: "artex:test:chain:1",
		Steps: []vulnhub.ChainStep{
			{Order: 1, Title: "信息泄露", Detail: "接口泄露凭据", VulnID: "v1"},
			{Order: 2, Title: "越权进入后台", Detail: "利用泄露凭据登录后台", VulnID: "v2"},
		},
	}
}

// chainTestCreateObject mirrors chainTestValidInput as a JSON map so tests can
// mutate individual fields for boundary cases.
func chainTestCreateObject() map[string]any {
	return map[string]any{
		"projectId":     "p1",
		"name":          "信息泄露 → 越权 → RCE",
		"goal":          "获取生产服务器 root 权限",
		"entryPoint":    "https://target.example/api",
		"description":   chainTestDescription,
		"impact":        "可接管生产服务器",
		"prerequisites": "需已登录用户",
		"severity":      "high",
		"tags":          []any{"web", "rce"},
		"externalId":    "artex:test:chain:1",
		"steps": []any{
			map[string]any{"order": 1, "title": "信息泄露", "detail": "接口泄露凭据", "vulnId": "v1"},
			map[string]any{"order": 2, "title": "越权进入后台", "detail": "利用泄露凭据登录后台", "vulnId": "v2"},
		},
	}
}

func chainTestJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(raw)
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

func chainTestMissingKeys(t *testing.T, body map[string]any) []string {
	t.Helper()
	items, _ := body["missing"].([]any)
	keys := make([]string, 0, len(items))
	for _, item := range items {
		m, _ := item.(map[string]any)
		if key, _ := m["key"].(string); key != "" {
			keys = append(keys, key)
		}
	}
	return keys
}

func chainTestContains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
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

func doVulnhubChainCreateHTTP(t *testing.T, c *vulnhubChains, body string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := chainTestRequest(http.MethodPost, "/api/vulnhub/chains", body)
	rec := httptest.NewRecorder()
	s.handleVulnhubChainCreate(rec, req, chainTestFactoryFor(c))
	return rec
}

func doVulnhubChainUpdateHTTP(t *testing.T, c *vulnhubChains, chainID, body string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := chainTestRequest(http.MethodPatch, "/api/vulnhub/chains/"+chainID, body)
	req.SetPathValue("chainId", chainID)
	rec := httptest.NewRecorder()
	s.handleVulnhubChainUpdate(rec, req, chainTestFactoryFor(c))
	return rec
}

func doVulnhubChainStatusHTTP(t *testing.T, c *vulnhubChains, chainID, body string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := chainTestRequest(http.MethodPost, "/api/vulnhub/chains/"+chainID+"/status", body)
	req.SetPathValue("chainId", chainID)
	rec := httptest.NewRecorder()
	s.handleVulnhubChainStatus(rec, req, chainTestFactoryFor(c))
	return rec
}

func doVulnhubChainValidateHTTP(t *testing.T, c *vulnhubChains, body string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := chainTestRequest(http.MethodPost, "/api/vulnhub/chains/validate", body)
	rec := httptest.NewRecorder()
	s.handleVulnhubChainValidate(rec, req, chainTestFactoryFor(c))
	return rec
}

func doVulnhubFindingChainHTTP(t *testing.T, c *vulnhubChains, findingID, body string) *httptest.ResponseRecorder {
	t.Helper()
	s := &Server{}
	req := chainTestRequest(http.MethodPost, "/api/exploration/findings/"+findingID+"/vulnhub/chain", body)
	req.SetPathValue("id", findingID)
	rec := httptest.NewRecorder()
	s.handleVulnhubFindingChain(rec, req, chainTestFactoryFor(c))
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

// --- create ---

func TestVulnhubChainCreateHandler(t *testing.T) {
	api := chainTestAPI()
	api.pushResult = &vulnhub.Chain{
		ID: "c-new", Code: "C-02", Name: chainTestValidInput().Name,
		ExternalID: "artex:test:chain:1", Dedup: "created",
	}
	full := chainTestDetail("p1")
	full.ID, full.Code, full.Name, full.ExternalID = "c-new", "C-02", chainTestValidInput().Name, "artex:test:chain:1"
	api.chains["c-new"] = full
	c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())

	rec := doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, chainTestCreateObject()))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK         bool                 `json:"ok"`
		ProjectID  string               `json:"project_id"`
		Chain      *vulnhub.ChainDetail `json:"chain"`
		Idempotent bool                 `json:"idempotent"`
		Dedup      string               `json:"dedup"`
		ExternalID string               `json:"external_id"`
	}
	decodeChainTestJSON(t, rec, &body)
	if !body.OK || body.ProjectID != "p1" || body.Chain == nil || body.Chain.ID != "c-new" {
		t.Fatalf("body = %+v", body)
	}
	if body.Chain.ProjectID != "p1" || body.Chain.Status != "draft" || len(body.Chain.Steps) != 2 {
		t.Fatalf("chain = %+v", body.Chain)
	}
	if body.Idempotent || body.Dedup != "created" || body.ExternalID != "artex:test:chain:1" {
		t.Fatalf("idempotency fields = %+v", body)
	}
	if len(api.pushCalls) != 1 {
		t.Fatalf("push calls = %d", len(api.pushCalls))
	}
	push := api.pushCalls[0]
	if push.projectID != "p1" {
		t.Fatalf("push project = %q", push.projectID)
	}
	if push.input.Name != "信息泄露 → 越权 → RCE" || push.input.Goal != "获取生产服务器 root 权限" ||
		push.input.EntryPoint != "https://target.example/api" || push.input.Description != chainTestDescription ||
		push.input.Severity != "high" || push.input.ExternalID != "artex:test:chain:1" {
		t.Fatalf("push input = %+v", push.input)
	}
	if len(push.input.Steps) != 2 || push.input.Steps[0].VulnID != "v1" || push.input.Steps[1].Title != "越权进入后台" {
		t.Fatalf("push steps = %+v", push.input.Steps)
	}
	// The full detail is enriched by the follow-up GET so the local create
	// response has projectId/steps that the minimal PushChain summary lacks.
	if len(api.getCalls) != 1 || api.getCalls[0] != "c-new" {
		t.Fatalf("get calls = %v", api.getCalls)
	}
}

func TestVulnhubChainCreateProjectResolutionAndEnrichmentFallback(t *testing.T) {
	// No projectId in the body => configured default (p1).
	api := chainTestAPI()
	c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	obj := chainTestCreateObject()
	delete(obj, "projectId")
	delete(obj, "externalId")
	rec := doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, obj))
	if rec.Code != http.StatusOK {
		t.Fatalf("default project status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(api.pushCalls) != 1 || api.pushCalls[0].projectID != "p1" {
		t.Fatalf("push calls = %+v", api.pushCalls)
	}
	// The follow-up detail GET is a 404 in this fake; create must still
	// succeed with the minimal summary merged from PushChain.
	var body struct {
		ProjectID string               `json:"project_id"`
		Chain     *vulnhub.ChainDetail `json:"chain"`
		Dedup     string               `json:"dedup"`
	}
	decodeChainTestJSON(t, rec, &body)
	if body.ProjectID != "p1" || body.Chain == nil || body.Chain.ID != "c-new" || body.Chain.ProjectID != "p1" || body.Dedup != "created" {
		t.Fatalf("fallback body = %s", rec.Body.String())
	}

	// Explicit allowed project p3 wins over the default.
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = []string{"p1", "p3"}
	cfg.DefaultProjectID = "p1"
	api2 := chainTestAPI()
	c2 := newTestChains(api2, newMemVulnhubStore(), serverTestView(), cfg)
	obj = chainTestCreateObject()
	obj["projectId"] = "p3"
	rec = doVulnhubChainCreateHTTP(t, c2, chainTestJSON(t, obj))
	if rec.Code != http.StatusOK {
		t.Fatalf("p3 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(api2.pushCalls) != 1 || api2.pushCalls[0].projectID != "p3" {
		t.Fatalf("p3 push calls = %+v", api2.pushCalls)
	}
	decodeChainTestJSON(t, rec, &body)
	if body.ProjectID != "p3" || body.Chain.ProjectID != "p3" {
		t.Fatalf("p3 body = %s", rec.Body.String())
	}

	// Project outside the allowlist => 403 and zero remote calls.
	api3 := chainTestAPI()
	c3 := newTestChains(api3, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	obj = chainTestCreateObject()
	obj["projectId"] = "p2"
	rec = doVulnhubChainCreateHTTP(t, c3, chainTestJSON(t, obj))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied status=%d body=%s", rec.Code, rec.Body.String())
	}
	if m := chainTestErrorMap(t, rec); m["code"] != "ARTEX_PROJECT_DENIED" {
		t.Fatalf("denied body = %v", m)
	}
	if api3.calls != 0 {
		t.Fatalf("denied create reached the platform: calls=%d", api3.calls)
	}

	// Multiple allowed projects and no default require an explicit projectId.
	cfg4 := testVulnhubConfig()
	cfg4.ProjectIDs = []string{"p1", "p3"}
	cfg4.DefaultProjectID = ""
	c4 := newTestChains(chainTestAPI(), newMemVulnhubStore(), serverTestView(), cfg4)
	obj = chainTestCreateObject()
	delete(obj, "projectId")
	rec = doVulnhubChainCreateHTTP(t, c4, chainTestJSON(t, obj))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing project status=%d body=%s", rec.Code, rec.Body.String())
	}
	if m := chainTestErrorMap(t, rec); m["code"] != "PROJECT_REQUIRED" {
		t.Fatalf("missing project body = %v", m)
	}
}

func TestVulnhubChainCreateValidation(t *testing.T) {
	run := func(t *testing.T, obj map[string]any, rawBody string) (*httptest.ResponseRecorder, *fakeVulnhubChainAPI) {
		t.Helper()
		api := chainTestAPI()
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		body := rawBody
		if obj != nil {
			body = chainTestJSON(t, obj)
		}
		rec := doVulnhubChainCreateHTTP(t, c, body)
		return rec, api
	}

	t.Run("missing elements preflight with zero remote", func(t *testing.T) {
		obj := chainTestCreateObject()
		obj["name"] = "x"
		obj["goal"] = ""
		obj["entryPoint"] = ""
		obj["description"] = ""
		delete(obj, "steps")
		rec, api := run(t, obj, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "CHAIN_ELEMENTS_MISSING" {
			t.Fatalf("body = %v", body)
		}
		keys := chainTestMissingKeys(t, body)
		for _, want := range []string{"name", "goal", "entryPoint", "description", "steps"} {
			if !chainTestContains(keys, want) {
				t.Fatalf("missing keys = %v, want %q", keys, want)
			}
		}
		if details, _ := body["details"].(map[string]any); details["stage"] != "create" {
			t.Fatalf("details = %v", body["details"])
		}
		if len(body["warnings"].([]any)) == 0 {
			t.Fatalf("expected preflight warnings: %v", body)
		}
		if api.calls != 0 {
			t.Fatalf("incomplete payload reached the platform: calls=%d", api.calls)
		}
	})

	t.Run("steps required", func(t *testing.T) {
		obj := chainTestCreateObject()
		delete(obj, "steps")
		rec, api := run(t, obj, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "CHAIN_ELEMENTS_MISSING" || !chainTestContains(chainTestMissingKeys(t, body), "steps") {
			t.Fatalf("body = %v", body)
		}
		if api.calls != 0 {
			t.Fatalf("calls=%d", api.calls)
		}
	})

	t.Run("every step must reference a vuln", func(t *testing.T) {
		obj := chainTestCreateObject()
		obj["steps"] = []any{map[string]any{"title": "无漏洞步骤", "detail": "detail"}}
		rec, api := run(t, obj, "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "CHAIN_ELEMENTS_MISSING" || !chainTestContains(chainTestMissingKeys(t, body), "steps.vulnId") {
			t.Fatalf("body = %v", body)
		}
		if api.calls != 0 {
			t.Fatalf("calls=%d", api.calls)
		}
	})

	validationCases := []struct {
		name     string
		mutate   func(map[string]any)
		wantCode string
	}{
		{"status in create", func(o map[string]any) { o["status"] = "draft" }, "VALIDATION_ERROR"},
		{"null status in create", func(o map[string]any) { o["status"] = nil }, "VALIDATION_ERROR"},
		{"ticketId in create", func(o map[string]any) { o["ticketId"] = "t-1" }, "TICKET_CALLBACK_REQUIRED"},
		{"unknown field", func(o map[string]any) { o["owner"] = "me" }, "VALIDATION_ERROR"},
		{"name too long", func(o map[string]any) { o["name"] = strings.Repeat("a", maxVulnhubChainName+1) }, "VALIDATION_ERROR"},
		{"severity invalid", func(o map[string]any) { o["severity"] = "urgent" }, "VALIDATION_ERROR"},
		{"steps not an array", func(o map[string]any) { o["steps"] = "nope" }, "VALIDATION_ERROR"},
		{"step not an object", func(o map[string]any) { o["steps"] = []any{"nope"} }, "VALIDATION_ERROR"},
		{"attackTactic unsupported", func(o map[string]any) {
			o["steps"] = []any{map[string]any{"title": "a", "vulnId": "v1", "attackTactic": "TA0001"}}
		}, "VALIDATION_ERROR"},
		{"step title too long", func(o map[string]any) {
			o["steps"] = []any{map[string]any{"title": strings.Repeat("t", maxVulnhubChainStepTitle+1), "vulnId": "v1"}}
		}, "VALIDATION_ERROR"},
		{"step order negative", func(o map[string]any) {
			o["steps"] = []any{map[string]any{"title": "a", "vulnId": "v1", "order": -1}}
		}, "VALIDATION_ERROR"},
	}
	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			obj := chainTestCreateObject()
			tc.mutate(obj)
			rec, api := run(t, obj, "")
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			body := chainTestErrorMap(t, rec)
			if body["code"] != tc.wantCode {
				t.Fatalf("code=%v want %s body=%v", body["code"], tc.wantCode, body)
			}
			if api.calls != 0 {
				t.Fatalf("invalid body reached the platform: calls=%d", api.calls)
			}
		})
	}

	for _, tc := range []struct{ name, body string }{
		{"empty body", ""},
		{"malformed json", "{"},
		{"array body", "[]"},
		{"trailing data", `{"name":"x"} {"name":"y"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, api := run(t, nil, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if m := chainTestErrorMap(t, rec); m["code"] != "BAD_JSON" {
				t.Fatalf("body = %v", m)
			}
			if api.calls != 0 {
				t.Fatalf("calls=%d", api.calls)
			}
		})
	}
}

func TestVulnhubChainCreateErrorMapping(t *testing.T) {
	t.Run("externalId conflict", func(t *testing.T) {
		api := chainTestAPI()
		api.pushResult = &vulnhub.Chain{ID: "c-other", ExternalID: "someone-else", Dedup: "unchanged", Idempotent: true}
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, chainTestCreateObject()))
		if rec.Code != http.StatusConflict {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "EXTERNAL_ID_CONFLICT" {
			t.Fatalf("body = %v", body)
		}
		details, _ := body["details"].(map[string]any)
		if details["expectedExternalId"] != "artex:test:chain:1" || details["actualExternalId"] != "someone-else" || details["chainId"] != "c-other" {
			t.Fatalf("details = %v", details)
		}
		if len(api.getCalls) != 0 {
			t.Fatalf("conflict must not fetch the foreign chain: getCalls=%v", api.getCalls)
		}
	})

	t.Run("platform 400 keeps code/missing", func(t *testing.T) {
		api := chainTestAPI()
		api.pushErr = &vulnhub.APIError{
			Status: 400, Code: "CHAIN_ELEMENTS_MISSING", Message: "攻击链路缺少必填要素",
			Missing: []vulnhub.Missing{{Key: "steps", Label: "攻击链路步骤", Hint: "hint"}},
		}
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, chainTestCreateObject()))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "CHAIN_ELEMENTS_MISSING" || body["upstream_status"] != float64(400) {
			t.Fatalf("body = %v", body)
		}
		if keys := chainTestMissingKeys(t, body); len(keys) != 1 || keys[0] != "steps" {
			t.Fatalf("missing keys = %v", keys)
		}
	})

	t.Run("platform 409 keeps code", func(t *testing.T) {
		api := chainTestAPI()
		api.pushErr = &vulnhub.APIError{Status: 409, Code: "TICKET_CALLBACK_REQUIRED", Message: "活跃工单"}
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, chainTestCreateObject()))
		if rec.Code != http.StatusConflict {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "TICKET_CALLBACK_REQUIRED" {
			t.Fatalf("body = %v", m)
		}
	})

	t.Run("platform 403 project denied", func(t *testing.T) {
		api := chainTestAPI()
		api.pushErr = &vulnhub.APIError{Status: 403, Code: "ARTEX_PROJECT_DENIED", Message: "project denied"}
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, chainTestCreateObject()))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "ARTEX_PROJECT_DENIED" {
			t.Fatalf("body = %v", m)
		}
	})

	t.Run("401 persists halt and blocks the next write", func(t *testing.T) {
		api := chainTestAPI()
		api.pushErr = &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
		store := newMemVulnhubStore()
		c := newTestChains(api, store, serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, chainTestCreateObject()))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "ARTEX_KEY_REVOKED" || body["halted"] != true {
			t.Fatalf("body = %v", body)
		}
		if store.halt == nil || store.halt.Code != "ARTEX_KEY_REVOKED" || store.halt.KeyHash == "" {
			t.Fatalf("halt = %+v", store.halt)
		}
		pushBefore := len(api.pushCalls)
		api.pushErr = nil
		rec = doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, chainTestCreateObject()))
		if rec.Code != http.StatusConflict {
			t.Fatalf("halted status=%d body=%s", rec.Code, rec.Body.String())
		}
		body = chainTestErrorMap(t, rec)
		if body["code"] != "VULNHUB_HALTED" || body["halted"] != true {
			t.Fatalf("halted body = %v", body)
		}
		if len(api.pushCalls) != pushBefore {
			t.Fatalf("halted create reached the platform: %d -> %d", pushBefore, len(api.pushCalls))
		}
	})
}

// --- update ---

func TestVulnhubChainUpdateHandler(t *testing.T) {
	api := chainTestAPI()
	api.chains["c1"] = chainTestDetail("p1")
	updated := chainTestDetail("p1")
	updated.Name = "新名称：信息泄露 → 越权 → RCE"
	updated.Impact = "影响已更新"
	updated.Severity = "critical"
	updated.Tags = []string{}
	api.updateResult = updated
	c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())

	rec := doVulnhubChainUpdateHTTP(t, c, "c1", `{"name":"新名称：信息泄露 → 越权 → RCE","impact":"影响已更新","severity":"critical","tags":[]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK        bool                 `json:"ok"`
		ProjectID string               `json:"project_id"`
		Chain     *vulnhub.ChainDetail `json:"chain"`
	}
	decodeChainTestJSON(t, rec, &body)
	if !body.OK || body.ProjectID != "p1" || body.Chain == nil || body.Chain.Name != "新名称：信息泄露 → 越权 → RCE" || body.Chain.Severity != "critical" {
		t.Fatalf("body = %+v", body)
	}
	if len(api.updateCalls) != 1 {
		t.Fatalf("update calls = %d", len(api.updateCalls))
	}
	call := api.updateCalls[0]
	if call.chainID != "c1" {
		t.Fatalf("update chainID = %q", call.chainID)
	}
	if call.input.Name == nil || *call.input.Name != "新名称：信息泄露 → 越权 → RCE" {
		t.Fatalf("name = %v", call.input.Name)
	}
	if call.input.Impact == nil || *call.input.Impact != "影响已更新" || call.input.Severity == nil || *call.input.Severity != "critical" {
		t.Fatalf("input = %+v", call.input)
	}
	if call.input.Tags == nil || len(*call.input.Tags) != 0 {
		t.Fatalf("tags = %v, want non-nil empty slice", call.input.Tags)
	}
	if call.input.Goal != nil || call.input.Description != nil || call.input.ExternalID != nil {
		t.Fatalf("omitted fields must stay nil: %+v", call.input)
	}
	if len(api.getCalls) != 1 || api.getCalls[0] != "c1" {
		t.Fatalf("ownership get calls = %v", api.getCalls)
	}
}

func TestVulnhubChainUpdateValidationAndOwnership(t *testing.T) {
	newUpdateService := func(t *testing.T) (*fakeVulnhubChainAPI, *vulnhubChains) {
		t.Helper()
		api := chainTestAPI()
		api.chains["c1"] = chainTestDetail("p1")
		return api, newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	}

	t.Run("empty patch", func(t *testing.T) {
		api, c := newUpdateService(t)
		rec := doVulnhubChainUpdateHTTP(t, c, "c1", `{}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "VALIDATION_ERROR" {
			t.Fatalf("body = %v", m)
		}
		if api.calls != 0 {
			t.Fatalf("empty patch reached the platform: calls=%d", api.calls)
		}
	})

	t.Run("empty severity counts as no change", func(t *testing.T) {
		api, c := newUpdateService(t)
		rec := doVulnhubChainUpdateHTTP(t, c, "c1", `{"severity":""}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "VALIDATION_ERROR" {
			t.Fatalf("body = %v", m)
		}
		if api.calls != 0 {
			t.Fatalf("calls=%d", api.calls)
		}
	})

	validationCases := []struct {
		name     string
		body     string
		wantCode string
	}{
		{"steps rejected", `{"steps":[{"title":"x","vulnId":"v1"}]}`, "VALIDATION_ERROR"},
		{"status rejected", `{"status":"validated"}`, "VALIDATION_ERROR"},
		{"ticketId forbidden", `{"ticketId":"t-1"}`, "TICKET_CALLBACK_REQUIRED"},
		{"projectId not allowed", `{"projectId":"p1"}`, "VALIDATION_ERROR"},
		{"unknown field", `{"wat":"x"}`, "VALIDATION_ERROR"},
		{"name too long", `{"name":"` + strings.Repeat("a", maxVulnhubChainName+1) + `"}`, "VALIDATION_ERROR"},
		{"severity invalid", `{"severity":"urgent"}`, "VALIDATION_ERROR"},
	}
	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newUpdateService(t)
			rec := doVulnhubChainUpdateHTTP(t, c, "c1", tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if m := chainTestErrorMap(t, rec); m["code"] != tc.wantCode {
				t.Fatalf("code=%v want %s body=%v", m["code"], tc.wantCode, m)
			}
			if api.calls != 0 {
				t.Fatalf("invalid patch reached the platform: calls=%d", api.calls)
			}
		})
	}

	t.Run("merged preflight rejects a short name with zero PATCH", func(t *testing.T) {
		api, c := newUpdateService(t)
		rec := doVulnhubChainUpdateHTTP(t, c, "c1", `{"name":"x"}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "CHAIN_ELEMENTS_MISSING" || !chainTestContains(chainTestMissingKeys(t, body), "name") {
			t.Fatalf("body = %v", body)
		}
		if details, _ := body["details"].(map[string]any); details["stage"] != "update" {
			t.Fatalf("details = %v", body["details"])
		}
		if len(api.getCalls) != 1 || len(api.updateCalls) != 0 {
			t.Fatalf("getCalls=%v updateCalls=%d", api.getCalls, len(api.updateCalls))
		}
	})

	t.Run("cross-project chain denied", func(t *testing.T) {
		api := chainTestAPI()
		api.chains["c1"] = chainTestDetail("p2")
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainUpdateHTTP(t, c, "c1", `{"impact":"影响已更新"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "ARTEX_PROJECT_DENIED" {
			t.Fatalf("body = %v", m)
		}
		if len(api.updateCalls) != 0 {
			t.Fatalf("cross-project chain was patched: %d", len(api.updateCalls))
		}
	})

	t.Run("chain without projectId denied", func(t *testing.T) {
		api := chainTestAPI()
		api.chains["c1"] = &vulnhub.ChainDetail{ID: "c1"}
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainUpdateHTTP(t, c, "c1", `{"impact":"影响已更新"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(api.updateCalls) != 0 {
			t.Fatalf("unowned chain was patched: %d", len(api.updateCalls))
		}
	})
}

func TestVulnhubChainUpdateErrorMapping(t *testing.T) {
	cases := []struct {
		name       string
		apiErr     error
		wantStatus int
		wantCode   string
	}{
		{"ticket guard 409", &vulnhub.APIError{Status: 409, Code: "TICKET_CALLBACK_REQUIRED", Message: "活跃工单"}, 409, "TICKET_CALLBACK_REQUIRED"},
		{"platform 400 code", &vulnhub.APIError{Status: 400, Code: "CHAIN_ELEMENTS_MISSING", Message: "缺少要素"}, 400, "CHAIN_ELEMENTS_MISSING"},
		{"not found", &vulnhub.APIError{Status: 404, Code: "CHAIN_NOT_FOUND", Message: "不存在"}, 404, "CHAIN_NOT_FOUND"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := chainTestAPI()
			api.chains["c1"] = chainTestDetail("p1")
			api.updateErr = tc.apiErr
			c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
			rec := doVulnhubChainUpdateHTTP(t, c, "c1", `{"impact":"影响已更新"}`)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want %d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if m := chainTestErrorMap(t, rec); m["code"] != tc.wantCode {
				t.Fatalf("code=%v want %s body=%v", m["code"], tc.wantCode, m)
			}
		})
	}

	t.Run("401 halts", func(t *testing.T) {
		api := chainTestAPI()
		api.chains["c1"] = chainTestDetail("p1")
		api.updateErr = &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
		store := newMemVulnhubStore()
		c := newTestChains(api, store, serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainUpdateHTTP(t, c, "c1", `{"impact":"影响已更新"}`)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["halted"] != true || m["code"] != "ARTEX_KEY_REVOKED" {
			t.Fatalf("body = %v", m)
		}
		if store.halt == nil {
			t.Fatal("401 update did not persist halt")
		}
	})
}

// --- status ---

func TestVulnhubChainStatusHandler(t *testing.T) {
	api := chainTestAPI()
	api.chains["c1"] = chainTestDetail("p1")
	validated := chainTestDetail("p1")
	validated.Status = "validated"
	api.statusResult = validated
	c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())

	rec := doVulnhubChainStatusHTTP(t, c, "c1", `{"status":"validated","note":"  证据齐全  "}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK        bool                 `json:"ok"`
		ProjectID string               `json:"project_id"`
		Chain     *vulnhub.ChainDetail `json:"chain"`
		Unchanged bool                 `json:"unchanged"`
	}
	decodeChainTestJSON(t, rec, &body)
	if !body.OK || body.ProjectID != "p1" || body.Chain == nil || body.Chain.Status != "validated" || body.Unchanged {
		t.Fatalf("body = %+v", body)
	}
	if len(api.statusCalls) != 1 {
		t.Fatalf("status calls = %d", len(api.statusCalls))
	}
	call := api.statusCalls[0]
	if call.chainID != "c1" || call.input.Status != "validated" || call.input.Note != "证据齐全" {
		t.Fatalf("status call = %+v", call)
	}

	// Same-value transition: unchanged=true is surfaced both on the chain and
	// at the top level.
	unchanged := chainTestDetail("p1")
	unchanged.Status = "validated"
	unchanged.Unchanged = true
	api.statusResult = unchanged
	rec = doVulnhubChainStatusHTTP(t, c, "c1", `{"status":"validated"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("unchanged status=%d body=%s", rec.Code, rec.Body.String())
	}
	var unchangedBody struct {
		Unchanged bool `json:"unchanged"`
		Chain     struct {
			Unchanged bool   `json:"unchanged"`
			Status    string `json:"status"`
		} `json:"chain"`
	}
	decodeChainTestJSON(t, rec, &unchangedBody)
	if !unchangedBody.Unchanged || !unchangedBody.Chain.Unchanged || unchangedBody.Chain.Status != "validated" {
		t.Fatalf("unchanged body = %s", rec.Body.String())
	}
}

func TestVulnhubChainStatusValidationAndOwnership(t *testing.T) {
	newStatusService := func(t *testing.T) (*fakeVulnhubChainAPI, *vulnhubChains) {
		t.Helper()
		api := chainTestAPI()
		api.chains["c1"] = chainTestDetail("p1")
		return api, newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	}

	validationCases := []struct {
		name         string
		body         string
		wantStatus   int
		wantCode     string
		wantNoRemote bool
	}{
		{"unknown status", `{"status":"hacked"}`, 400, "VALIDATION_ERROR", true},
		{"missing status", `{}`, 400, "VALIDATION_ERROR", true},
		{"empty status", `{"status":"  "}`, 400, "VALIDATION_ERROR", true},
		{"note too long", `{"status":"validated","note":"` + strings.Repeat("n", maxVulnhubChainStatusNote+1) + `"}`, 400, "VALIDATION_ERROR", true},
		{"unknown field", `{"status":"validated","force":true}`, 400, "VALIDATION_ERROR", true},
		{"malformed json", `{`, 400, "BAD_JSON", true},
	}
	for _, tc := range validationCases {
		t.Run(tc.name, func(t *testing.T) {
			api, c := newStatusService(t)
			rec := doVulnhubChainStatusHTTP(t, c, "c1", tc.body)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status=%d want %d body=%s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if m := chainTestErrorMap(t, rec); m["code"] != tc.wantCode {
				t.Fatalf("code=%v want %s body=%v", m["code"], tc.wantCode, m)
			}
			if tc.wantNoRemote && api.calls != 0 {
				t.Fatalf("invalid status body reached the platform: calls=%d", api.calls)
			}
		})
	}

	t.Run("cross-project chain denied", func(t *testing.T) {
		api := chainTestAPI()
		api.chains["c1"] = chainTestDetail("p2")
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainStatusHTTP(t, c, "c1", `{"status":"validated"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "ARTEX_PROJECT_DENIED" {
			t.Fatalf("body = %v", m)
		}
		if len(api.statusCalls) != 0 {
			t.Fatalf("cross-project chain status changed: %d", len(api.statusCalls))
		}
	})
}

func TestVulnhubChainStatusErrorMapping(t *testing.T) {
	t.Run("platform 400 invalid transition keeps details", func(t *testing.T) {
		api := chainTestAPI()
		api.chains["c1"] = chainTestDetail("p1")
		api.statusErr = &vulnhub.APIError{
			Status: 400, Code: "CHAIN_INVALID_TRANSITION", Message: "非法状态流转：draft → delivered",
			Details: `{"from":"draft","to":"delivered","allowed":["validated"]}`,
		}
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainStatusHTTP(t, c, "c1", `{"status":"delivered"}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "CHAIN_INVALID_TRANSITION" || body["upstream_status"] != float64(400) {
			t.Fatalf("body = %v", body)
		}
		details, _ := body["details"].(map[string]any)
		if details["from"] != "draft" || details["to"] != "delivered" {
			t.Fatalf("details = %v", details)
		}
	})

	t.Run("platform 400 evidence gate keeps missing", func(t *testing.T) {
		api := chainTestAPI()
		api.chains["c1"] = chainTestDetail("p1")
		api.statusErr = &vulnhub.APIError{
			Status: 400, Code: "CHAIN_EVIDENCE_REQUIRED", Message: "缺少证明证据",
			Missing: []vulnhub.Missing{{Key: "evidence", Label: "证明证据", Hint: "hint"}},
		}
		c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainStatusHTTP(t, c, "c1", `{"status":"validated"}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "CHAIN_EVIDENCE_REQUIRED" {
			t.Fatalf("body = %v", body)
		}
		if keys := chainTestMissingKeys(t, body); len(keys) != 1 || keys[0] != "evidence" {
			t.Fatalf("missing keys = %v", keys)
		}
	})

	t.Run("401 halts", func(t *testing.T) {
		api := chainTestAPI()
		api.chains["c1"] = chainTestDetail("p1")
		api.statusErr = &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
		store := newMemVulnhubStore()
		c := newTestChains(api, store, serverTestView(), testVulnhubConfig())
		rec := doVulnhubChainStatusHTTP(t, c, "c1", `{"status":"validated"}`)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["halted"] != true || body["code"] != "ARTEX_KEY_REVOKED" {
			t.Fatalf("body = %v", body)
		}
		if store.halt == nil {
			t.Fatal("401 status change did not persist halt")
		}
	})
}

// --- validate ---

func TestVulnhubChainValidate(t *testing.T) {
	api := chainTestAPI()
	api.validateResult = &vulnhub.ChainValidationResult{
		Valid:            false,
		Missing:          []vulnhub.Missing{{Key: "description", Label: "攻击路径说明", Hint: "hint"}},
		Warnings:         []string{"建议补充「影响与战果」说明"},
		RequiredElements: []string{"name"},
	}
	c := newTestChains(api, newMemVulnhubStore(), serverTestView(), testVulnhubConfig())
	rec := doVulnhubChainValidateHTTP(t, c, `{"projectId":"p1","name":"只填了名称"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK         bool                           `json:"ok"`
		ProjectID  string                         `json:"project_id"`
		Validation *vulnhub.ChainValidationResult `json:"validation"`
	}
	decodeChainTestJSON(t, rec, &body)
	if !body.OK || body.ProjectID != "p1" || body.Validation == nil || body.Validation.Passed() {
		t.Fatalf("body = %+v", body)
	}
	if len(body.Validation.Missing) != 1 || body.Validation.Missing[0].Key != "description" || len(body.Validation.Warnings) != 1 || len(body.Validation.RequiredElements) != 1 {
		t.Fatalf("validation = %+v", body.Validation)
	}
	if len(api.validateCalls) != 1 || api.validateCalls[0].projectID != "p1" || api.validateCalls[0].input.Name != "只填了名称" {
		t.Fatalf("validate calls = %+v", api.validateCalls)
	}

	// projectId defaults to the configured default when omitted.
	rec = doVulnhubChainValidateHTTP(t, c, `{"name":"只填了名称"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("default status=%d body=%s", rec.Code, rec.Body.String())
	}
	if api.validateCalls[1].projectID != "p1" {
		t.Fatalf("default validate project = %q", api.validateCalls[1].projectID)
	}

	// A project outside the allowlist is denied before the platform is called.
	before := api.calls
	rec = doVulnhubChainValidateHTTP(t, c, `{"projectId":"p2","name":"x"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied status=%d body=%s", rec.Code, rec.Body.String())
	}
	if api.calls != before {
		t.Fatalf("denied validate reached the platform: %d -> %d", before, api.calls)
	}

	// DTO bounds are enforced locally too.
	for _, tc := range []struct{ name, body string }{
		{"unknown field", `{"projectId":"p1","owner":"me"}`},
		{"status rejected", `{"projectId":"p1","status":"draft"}`},
		{"name too long", `{"projectId":"p1","name":"` + strings.Repeat("a", maxVulnhubChainName+1) + `"}`},
		{"steps not array", `{"projectId":"p1","steps":"nope"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := doVulnhubChainValidateHTTP(t, c, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			if m := chainTestErrorMap(t, rec); m["code"] != "VALIDATION_ERROR" {
				t.Fatalf("body = %v", m)
			}
		})
	}

	// 401 on the dry-run persists the halt.
	api2 := chainTestAPI()
	api2.validateErr = &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
	store := newMemVulnhubStore()
	c2 := newTestChains(api2, store, serverTestView(), testVulnhubConfig())
	rec = doVulnhubChainValidateHTTP(t, c2, `{"projectId":"p1","name":"x"}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("401 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if m := chainTestErrorMap(t, rec); m["halted"] != true {
		t.Fatalf("401 body = %v", m)
	}
	if store.halt == nil {
		t.Fatal("401 validate did not persist halt")
	}
}

// --- finding → chain ---

func TestVulnhubFindingChain(t *testing.T) {
	api := chainTestAPI()
	api.pushResult = &vulnhub.Chain{ID: "c-finding", Code: "C-07", Name: "反射型 XSS", ExternalID: "artex:test:finding:7", Dedup: "created"}
	store := newMemVulnhubStore()
	seedMappedFinding(store, 7, "p1", "v1")
	c := chainTestChainsWithView(api, store)

	// Defaults are derived from the finding: title→name, summary→description,
	// anchored asset→entryPoint, and the mapped platform vuln→step.vulnId.
	rec := doVulnhubFindingChainHTTP(t, c, "7", `{"projectId":"p1","externalId":"artex:test:finding:7"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		OK        bool                 `json:"ok"`
		FindingID int64                `json:"finding_id"`
		ProjectID string               `json:"project_id"`
		Chain     *vulnhub.ChainDetail `json:"chain"`
	}
	decodeChainTestJSON(t, rec, &body)
	if !body.OK || body.FindingID != 7 || body.ProjectID != "p1" || body.Chain == nil || body.Chain.ID != "c-finding" {
		t.Fatalf("body = %+v", body)
	}
	if len(api.pushCalls) != 1 {
		t.Fatalf("push calls = %d", len(api.pushCalls))
	}
	push := api.pushCalls[0]
	if push.projectID != "p1" {
		t.Fatalf("push project = %q", push.projectID)
	}
	if push.input.Name != "反射型 XSS" || push.input.Goal != "复现并验证漏洞：反射型 XSS" {
		t.Fatalf("derived name/goal = %q / %q", push.input.Name, push.input.Goal)
	}
	if push.input.EntryPoint != "https://target.example/search" {
		t.Fatalf("derived entryPoint = %q", push.input.EntryPoint)
	}
	if len(push.input.Steps) != 1 || push.input.Steps[0].VulnID != "v1" || push.input.Steps[0].Order != 1 || push.input.Steps[0].Title != "反射型 XSS" {
		t.Fatalf("derived step = %+v", push.input.Steps)
	}

	// Explicit chain fields and a step override travel through; step.vulnId is
	// forced to the mapped platform vulnerability id.
	obj := map[string]any{
		"projectId": "p1", "name": "XSS 到后台接管", "goal": "接管后台管理员会话",
		"entryPoint":  "https://target.example/search?q=",
		"description": "利用搜索页反射型 XSS 窃取管理员会话后进入后台并接管全部管理功能。",
		"severity":    "high", "externalId": "artex:test:finding:7:custom",
		"step": map[string]any{
			"order": 2, "title": "反射型 XSS 验证", "detail": "在搜索响应中回显脚本",
			"evidenceIds": []any{"e1"}, "vulnId": "ignored",
		},
	}
	api.pushResult = &vulnhub.Chain{ID: "c-finding", Code: "C-07", Name: "XSS 到后台接管", ExternalID: "artex:test:finding:7:custom", Dedup: "created"}
	rec = doVulnhubFindingChainHTTP(t, c, "7", chainTestJSON(t, obj))
	if rec.Code != http.StatusOK {
		t.Fatalf("custom status=%d body=%s", rec.Code, rec.Body.String())
	}
	if len(api.pushCalls) != 2 {
		t.Fatalf("push calls = %d", len(api.pushCalls))
	}
	custom := api.pushCalls[1].input
	if custom.Name != "XSS 到后台接管" || custom.Severity != "high" || custom.ExternalID != "artex:test:finding:7:custom" {
		t.Fatalf("custom input = %+v", custom)
	}
	if len(custom.Steps) != 1 || custom.Steps[0].VulnID != "v1" || custom.Steps[0].Title != "反射型 XSS 验证" ||
		custom.Steps[0].Order != 2 || len(custom.Steps[0].EvidenceIDs) != 1 || custom.Steps[0].EvidenceIDs[0] != "e1" {
		t.Fatalf("custom step = %+v", custom.Steps)
	}
}

func chainTestChainsWithView(api *fakeVulnhubChainAPI, store *memVulnhubStore) *vulnhubChains {
	return newTestChains(api, store, serverTestView(), testVulnhubConfig())
}

func TestVulnhubFindingChainErrors(t *testing.T) {
	newService := func(t *testing.T) (*fakeVulnhubChainAPI, *vulnhubChains) {
		t.Helper()
		api := chainTestAPI()
		store := newMemVulnhubStore()
		seedMappedFinding(store, 7, "p1", "v1")
		return api, chainTestChainsWithView(api, store)
	}

	t.Run("bad finding id", func(t *testing.T) {
		api, c := newService(t)
		rec := doVulnhubFindingChainHTTP(t, c, "abc", `{"projectId":"p1"}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "BAD_FINDING_ID" {
			t.Fatalf("body = %v", m)
		}
		if api.calls != 0 {
			t.Fatalf("calls=%d", api.calls)
		}
	})

	t.Run("finding without mapped vuln", func(t *testing.T) {
		api, c := newService(t)
		rec := doVulnhubFindingChainHTTP(t, c, "8", `{"projectId":"p1"}`)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "CHAIN_FINDING_NOT_MAPPED" {
			t.Fatalf("body = %v", m)
		}
		if len(api.pushCalls) != 0 {
			t.Fatalf("unmapped finding reached the platform: %d", len(api.pushCalls))
		}
	})

	t.Run("finding not found", func(t *testing.T) {
		api := chainTestAPI()
		store := newMemVulnhubStore()
		seedMappedFinding(store, 9, "p1", "v9")
		c := newTestChains(api, store, nil, testVulnhubConfig())
		rec := doVulnhubFindingChainHTTP(t, c, "9", `{"projectId":"p1"}`)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "FINDING_NOT_FOUND" {
			t.Fatalf("body = %v", m)
		}
		if len(api.pushCalls) != 0 {
			t.Fatalf("missing finding reached the platform: %d", len(api.pushCalls))
		}
	})

	t.Run("project denied", func(t *testing.T) {
		api, c := newService(t)
		rec := doVulnhubFindingChainHTTP(t, c, "7", `{"projectId":"p2"}`)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "ARTEX_PROJECT_DENIED" {
			t.Fatalf("body = %v", m)
		}
		if api.calls != 0 {
			t.Fatalf("denied finding chain reached the platform: calls=%d", api.calls)
		}
	})

	t.Run("steps not accepted", func(t *testing.T) {
		_, c := newService(t)
		rec := doVulnhubFindingChainHTTP(t, c, "7", `{"projectId":"p1","steps":[]}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "VALIDATION_ERROR" {
			t.Fatalf("body = %v", m)
		}
	})

	t.Run("unknown field", func(t *testing.T) {
		_, c := newService(t)
		rec := doVulnhubFindingChainHTTP(t, c, "7", `{"projectId":"p1","owner":"me"}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "VALIDATION_ERROR" {
			t.Fatalf("body = %v", m)
		}
	})

	t.Run("incomplete derived payload yields friendly missing", func(t *testing.T) {
		api := chainTestAPI()
		store := newMemVulnhubStore()
		seedMappedFinding(store, 7, "p1", "v1")
		view := serverTestView()
		view.Title = "XSS"
		view.Summary = ""
		view.Evidence = ""
		view.Assets = nil
		view.Traffic = nil
		c := newTestChains(api, store, view, testVulnhubConfig())
		rec := doVulnhubFindingChainHTTP(t, c, "7", `{"projectId":"p1"}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		body := chainTestErrorMap(t, rec)
		if body["code"] != "CHAIN_ELEMENTS_MISSING" {
			t.Fatalf("body = %v", body)
		}
		keys := chainTestMissingKeys(t, body)
		for _, want := range []string{"name", "entryPoint", "description"} {
			if !chainTestContains(keys, want) {
				t.Fatalf("missing keys = %v, want %q", keys, want)
			}
		}
		if len(api.pushCalls) != 0 {
			t.Fatalf("incomplete finding chain reached the platform: %d", len(api.pushCalls))
		}
	})

	t.Run("active halt blocks with zero remote", func(t *testing.T) {
		api, c := newService(t)
		c.store.SetVulnhubHalt(context.Background(), db.VulnhubHalt{
			Code: "ARTEX_KEY_REVOKED", Message: "revoked",
			At: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), KeyHash: c.keyHash,
		})
		rec := doVulnhubFindingChainHTTP(t, c, "7", `{"projectId":"p1"}`)
		if rec.Code != http.StatusConflict {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if m := chainTestErrorMap(t, rec); m["code"] != "VULNHUB_HALTED" || m["halted"] != true {
			t.Fatalf("body = %v", m)
		}
		if len(api.pushCalls) != 0 {
			t.Fatalf("halted finding chain reached the platform: %d", len(api.pushCalls))
		}
	})
}

// --- halt semantics ---

func TestVulnhubChainHaltBlocksWritesAllowsReadsAndRotates(t *testing.T) {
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

	// Active halt blocks writes before any remote call.
	before := api.calls
	rec = doVulnhubChainCreateHTTP(t, c, chainTestJSON(t, chainTestCreateObject()))
	if rec.Code != http.StatusConflict {
		t.Fatalf("halted create status=%d body=%s", rec.Code, rec.Body.String())
	}
	if m := chainTestErrorMap(t, rec); m["code"] != "VULNHUB_HALTED" || m["halted"] != true {
		t.Fatalf("halted body = %v", m)
	}
	if api.calls != before {
		t.Fatalf("halted create reached the platform: %d -> %d", before, api.calls)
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
	rec = doVulnhubChainCreateHTTP(t, c2, chainTestJSON(t, chainTestCreateObject()))
	if rec.Code != http.StatusOK {
		t.Fatalf("rotated key create status=%d body=%s", rec.Code, rec.Body.String())
	}
	if store.halt != nil {
		t.Fatalf("rotated key did not clear stale halt: %+v", store.halt)
	}
	if len(api.pushCalls) != 1 {
		t.Fatalf("push calls after rotation = %d", len(api.pushCalls))
	}
}

// --- routing ---

func TestVulnhubChainRoutesRegistered(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	s.registerVulnhubChains(mux)

	cases := []struct{ method, path, want string }{
		{http.MethodGet, "/api/vulnhub/chains", "GET /api/vulnhub/chains"},
		{http.MethodPost, "/api/vulnhub/chains", "POST /api/vulnhub/chains"},
		{http.MethodPost, "/api/vulnhub/chains/validate", "POST /api/vulnhub/chains/validate"},
		{http.MethodGet, "/api/vulnhub/chains/c1", "GET /api/vulnhub/chains/{chainId}"},
		{http.MethodPatch, "/api/vulnhub/chains/c1", "PATCH /api/vulnhub/chains/{chainId}"},
		{http.MethodPost, "/api/vulnhub/chains/c1/status", "POST /api/vulnhub/chains/{chainId}/status"},
		{http.MethodPost, "/api/exploration/findings/7/vulnhub/chain", "POST /api/exploration/findings/{id}/vulnhub/chain"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		_, pattern := mux.Handler(req)
		if pattern != tc.want {
			t.Errorf("%s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}

	// Wrong methods must not resolve to a handler.
	for _, tc := range []struct{ method, path string }{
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

	// The existing registerVulnhub hook wires the parity chain routes too
	// (lead integration); the combined registration must not conflict.
	mux2 := http.NewServeMux()
	s2 := &Server{}
	s2.registerVulnhub(mux2)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/vulnhub/status"},
		{http.MethodGet, "/api/vulnhub/retest/pending"},
		{http.MethodGet, "/api/vulnhub/chains"},
		{http.MethodPost, "/api/exploration/findings/7/vulnhub/chain"},
		{http.MethodPost, "/api/exploration/findings/7/vulnhub/retest"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux2.Handler(req); pattern == "" {
			t.Errorf("%s %s is not registered after registerVulnhub", tc.method, tc.path)
		}
	}
}
