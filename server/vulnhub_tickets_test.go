package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// --- fakes (no PostgreSQL, no network) ---

type ticketReplyCall struct {
	ticketID   string
	body       string
	visibility string
}

type fakeVulnhubTicketAPI struct {
	mu    sync.Mutex
	calls int

	listCalls   []vulnhub.TicketListFilter
	detailCalls []string
	replyCalls  []ticketReplyCall

	listResult    *vulnhub.TicketList
	listByProject map[string]*vulnhub.TicketList
	listErr       error

	detail    *vulnhub.TicketDetail
	detailErr error

	replyResult *vulnhub.TicketReplyResult
	replyErr    error
}

func (f *fakeVulnhubTicketAPI) ListTicketsFiltered(_ context.Context, filter vulnhub.TicketListFilter) (*vulnhub.TicketList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.listCalls = append(f.listCalls, filter)
	if f.listErr != nil {
		return nil, f.listErr
	}
	if f.listByProject != nil {
		if res, ok := f.listByProject[filter.ProjectID]; ok {
			return res, nil
		}
		return &vulnhub.TicketList{}, nil
	}
	if f.listResult != nil {
		return f.listResult, nil
	}
	return &vulnhub.TicketList{}, nil
}

func (f *fakeVulnhubTicketAPI) GetTicketDetail(_ context.Context, ticketID string) (*vulnhub.TicketDetail, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.detailCalls = append(f.detailCalls, ticketID)
	if f.detailErr != nil {
		return nil, f.detailErr
	}
	if f.detail == nil {
		return nil, nil
	}
	cp := *f.detail
	return &cp, nil
}

func (f *fakeVulnhubTicketAPI) ReplyTicket(_ context.Context, ticketID, body, visibility string) (*vulnhub.TicketReplyResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.replyCalls = append(f.replyCalls, ticketReplyCall{ticketID: ticketID, body: body, visibility: visibility})
	if f.replyErr != nil {
		return nil, f.replyErr
	}
	if f.replyResult != nil {
		cp := *f.replyResult
		return &cp, nil
	}
	return &vulnhub.TicketReplyResult{ID: "reply-1", TicketID: ticketID, No: "T-001", Status: "answered", Visibility: visibility}, nil
}

func (f *fakeVulnhubTicketAPI) lists() []vulnhub.TicketListFilter {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]vulnhub.TicketListFilter(nil), f.listCalls...)
}

func (f *fakeVulnhubTicketAPI) details() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.detailCalls...)
}

func (f *fakeVulnhubTicketAPI) replies() []ticketReplyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ticketReplyCall(nil), f.replyCalls...)
}

// ticketMemStore extends memVulnhubStore with the ticket service's store
// surface (ListVulnhubSubmissions + optional ListFindingRetests).
type ticketMemStore struct {
	*memVulnhubStore
	retests []*db.FindingRetest
	listErr error
}

func (m *ticketMemStore) ListVulnhubSubmissions(_ context.Context, projectID string, limit int) ([]*db.VulnhubSubmission, error) {
	if m.listErr != nil {
		return nil, m.listErr
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*db.VulnhubSubmission, 0, len(m.subs))
	for _, s := range m.subs {
		if s == nil {
			continue
		}
		if projectID != "" && s.ProjectID != projectID {
			continue
		}
		out = append(out, cloneSub(s))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UpdatedAt.Equal(out[j].UpdatedAt) {
			return out[i].ID > out[j].ID
		}
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *ticketMemStore) ListFindingRetests(findingID int64) ([]*db.FindingRetest, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*db.FindingRetest, 0)
	for _, r := range m.retests {
		if r != nil && r.FindingID == findingID {
			out = append(out, r)
		}
	}
	return out, nil
}

type ticketHarness struct {
	api       *fakeVulnhubTicketAPI
	retestAPI *fakeVulnhubRetestAPI
	store     *ticketMemStore
	svc       *vulnhubTicketService
	cfg       config.Vulnhub
	view      *vulnhub.FindingView
}

func newTicketHarness(cfg config.Vulnhub, view *vulnhub.FindingView) *ticketHarness {
	h := &ticketHarness{
		api: &fakeVulnhubTicketAPI{},
		retestAPI: &fakeVulnhubRetestAPI{callbackResult: json.RawMessage(
			`{"ok":true,"cycle":2,"cycleOpened":true,"callbackTicketId":"cb-1","auditItemId":"a-2","auditStatus":"pending","targetType":"vuln","targetId":"v-1","applied":{"fields":["description"],"testCases":{"added":1}}}`)},
		store: &ticketMemStore{memVulnhubStore: newMemVulnhubStore()},
		cfg:   cfg,
		view:  view,
	}
	h.svc = h.newService()
	return h
}

func (h *ticketHarness) newService() *vulnhubTicketService {
	rt := &vulnhubRetester{
		cfg: h.cfg, api: h.retestAPI, store: h.store,
		build: func(context.Context, int64) (*vulnhub.FindingView, error) {
			if h.view == nil {
				return nil, errVulnhubFindingNotFound
			}
			return h.view, nil
		},
		now:     func() time.Time { return time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC) },
		keyHash: vulnhubKeyHash(h.cfg.APIKey),
	}
	return &vulnhubTicketService{vulnhubRetester: rt, ticketAPI: h.api, ticketStore: h.store, retestStore: h.store}
}

func (h *ticketHarness) factory() vulnhubTicketsFactory {
	return func() (*vulnhubTicketService, error) { return h.svc, nil }
}

// --- fixture helpers ---

func ticketBoolPtr(b bool) *bool { return &b }

func baseTicketDetail(projectID, targetType, targetID string) *vulnhub.TicketDetail {
	return &vulnhub.TicketDetail{
		Ticket: vulnhub.Ticket{
			ID: "t-1", No: "T-001", Status: "open", SourceType: "audit",
			TargetType: targetType, TargetID: targetID, TargetCode: "R-01", TargetTitle: "反射型 XSS",
			Title: "工单标题", ProjectID: projectID, Cycle: 2,
		},
		Content: "请补充相关材料后回调。",
	}
}

func withSnapshotMissing(d *vulnhub.TicketDetail, missing ...vulnhub.Missing) *vulnhub.TicketDetail {
	d.ContentSnapshot = &vulnhub.TicketContentSnapshot{
		AuditItem: &vulnhub.TicketAuditItem{
			ID: "a-1", Status: "pending_verify", Cycle: 2, AuditAction: "initial",
			Missing: vulnhub.MissingList(missing),
		},
		FixStatus: &vulnhub.TicketFixStatus{AuditAction: "initial"},
	}
	return d
}

func retestTicketDetail(projectID, targetID string, missing ...vulnhub.Missing) *vulnhub.TicketDetail {
	d := baseTicketDetail(projectID, "vuln", targetID)
	d.IsRetestTicket = true
	d.ContentSnapshot = &vulnhub.TicketContentSnapshot{
		AuditItem: &vulnhub.TicketAuditItem{
			ID: "a-r1", Status: "pending_verify", Cycle: 2, AuditAction: "retest",
			Missing: vulnhub.MissingList(missing),
		},
		FixStatus: &vulnhub.TicketFixStatus{AuditAction: "retest"},
	}
	return d
}

func initialTicketMissing() []vulnhub.Missing {
	return []vulnhub.Missing{
		{Key: "description", Label: "漏洞描述", Level: "L1", Required: ticketBoolPtr(true)},
		{Key: "evidence", Label: "补充证据", Hint: "截图/报文/测试用例", Required: ticketBoolPtr(true)},
		{Key: "optional", Label: "可选说明", Required: ticketBoolPtr(false)},
	}
}

func seedTicketMapping(store *ticketMemStore, findingID int64, projectID, vulnID, payload string) *db.VulnhubSubmission {
	sub := &db.VulnhubSubmission{
		ID: 42, FindingID: findingID, ProjectID: projectID,
		ExternalID:     fmt.Sprintf("artex:inst-1:finding:%d", findingID),
		PlatformVulnID: vulnID, PlatformCode: "R-01", State: db.VulnhubStateSubmitted,
	}
	if payload != "" {
		sub.Payload = json.RawMessage(payload)
	}
	store.mu.Lock()
	store.subs[memSubKey(findingID, projectID)] = sub
	store.mu.Unlock()
	return sub
}

// --- HTTP request helpers (handler cores with injected factory) ---

func ticketListRequest(t *testing.T, h *ticketHarness, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	(&Server{}).handleVulnhubTicketsList(rec, req, h.factory())
	return rec
}

func ticketDetailRequest(t *testing.T, h *ticketHarness, ticketID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/tickets/"+ticketID, nil)
	req.SetPathValue("ticketId", ticketID)
	rec := httptest.NewRecorder()
	(&Server{}).handleVulnhubTicketDetail(rec, req, h.factory())
	return rec
}

func ticketReplyRequest(t *testing.T, h *ticketHarness, ticketID, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/vulnhub/tickets/"+ticketID+"/reply", strings.NewReader(body))
	req.SetPathValue("ticketId", ticketID)
	rec := httptest.NewRecorder()
	(&Server{}).handleVulnhubTicketReply(rec, req, h.factory())
	return rec
}

func ticketCallbackRequest(t *testing.T, h *ticketHarness, ticketID, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/vulnhub/tickets/"+ticketID+"/callback", strings.NewReader(body))
	req.SetPathValue("ticketId", ticketID)
	rec := httptest.NewRecorder()
	(&Server{}).handleVulnhubTicketCallbackPost(rec, req, h.factory(), false)
	return rec
}

func ticketHandleRequest(t *testing.T, h *ticketHarness, ticketID, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/vulnhub/tickets/"+ticketID+"/handle", strings.NewReader(body))
	req.SetPathValue("ticketId", ticketID)
	rec := httptest.NewRecorder()
	(&Server{}).handleVulnhubTicketCallbackPost(rec, req, h.factory(), true)
	return rec
}

func ticketDecode(t *testing.T, rec *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(rec.Body.Bytes(), dst); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
}

type ticketErrorResponse struct {
	Error    string                          `json:"error"`
	Code     string                          `json:"code"`
	Missing  []vulnhub.Missing               `json:"missing"`
	Coverage *vulnhub.TicketCallbackCoverage `json:"coverage"`
	Halted   bool                            `json:"halted"`
	Details  struct {
		Errors         []string                        `json:"errors"`
		RejectedFields []string                        `json:"rejectedFields"`
		AllowedFields  []string                        `json:"allowedFields"`
		Missing        []vulnhub.Missing               `json:"missing"`
		Coverage       *vulnhub.TicketCallbackCoverage `json:"coverage"`
		RequiredCount  int                             `json:"requiredCount"`
		TicketID       string                          `json:"ticketId"`
		Field          string                          `json:"field"`
	} `json:"details"`
}

func requireTicketError(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) ticketErrorResponse {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, wantStatus, rec.Body.String())
	}
	var body ticketErrorResponse
	ticketDecode(t, rec, &body)
	if body.Code != wantCode {
		t.Fatalf("code = %q, want %q; body=%s", body.Code, wantCode, rec.Body.String())
	}
	return body
}

type ticketCallbackResponse struct {
	OK               bool                            `json:"ok"`
	TicketID         string                          `json:"ticket_id"`
	ProjectID        string                          `json:"project_id"`
	TargetType       string                          `json:"target_type"`
	TargetID         string                          `json:"target_id"`
	AutoBuilt        bool                            `json:"auto_built"`
	FindingID        *int64                          `json:"finding_id"`
	SubmissionID     *int64                          `json:"submission_id"`
	Coverage         *vulnhub.TicketCallbackCoverage `json:"coverage"`
	LocalGateChecked bool                            `json:"local_gate_checked"`
	Receipt          map[string]any                  `json:"receipt"`
	Callback         map[string]any                  `json:"callback"`
}

func ticketEvent(t *testing.T, h *ticketHarness, kind string) *db.VulnhubEvent {
	t.Helper()
	ev := findStoreEvent(h.store.memVulnhubStore, kind)
	if ev == nil {
		t.Fatalf("missing event %q; have %v", kind, h.store.eventKinds())
	}
	return ev
}

func ticketEventDetail(t *testing.T, ev *db.VulnhubEvent) map[string]any {
	t.Helper()
	var detail map[string]any
	if err := json.Unmarshal(ev.Detail, &detail); err != nil {
		t.Fatalf("event %s detail %q: %v", ev.Kind, ev.Detail, err)
	}
	return detail
}

// ============================================================================
// List
// ============================================================================

func TestVulnhubTicketsListAllowlistFilterAndPagination(t *testing.T) {
	cfg := testVulnhubConfig()
	h := newTicketHarness(cfg, serverTestView())
	h.api.listResult = &vulnhub.TicketList{
		Items: []vulnhub.Ticket{
			{ID: "t1", No: "T-1", Status: "open", ProjectID: "p1", TargetType: "vuln", Title: "A", UpdatedAt: "2026-12-23T11:00:00Z"},
			{ID: "t2", No: "T-2", Status: "answered", ProjectID: "p1", TargetType: "chain", Title: "B"},
			{ID: "leak", No: "T-9", Status: "open", ProjectID: "p2", TargetType: "vuln", Title: "LEAK"},
		},
		Total: 3, Page: 2, PageSize: 50,
		Stats: &vulnhub.TicketStats{Open: 2, Answered: 1, Total: 3},
	}
	rec := ticketListRequest(t, h, "/api/vulnhub/tickets?projectId=p1&status=open,answered&targetType=vuln&q=xss&page=2&pageSize=50&includeClosed=true")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	lists := h.api.lists()
	if len(lists) != 1 {
		t.Fatalf("list calls = %d, want 1", len(lists))
	}
	f := lists[0]
	if f.ProjectID != "p1" || f.Status != "open,answered" || f.TargetType != "vuln" || f.Q != "xss" ||
		f.Page != 2 || f.PageSize != 50 || !f.IncludeClosed {
		t.Fatalf("upstream filter = %+v", f)
	}
	var got struct {
		OK            bool                 `json:"ok"`
		Items         []vulnhub.Ticket     `json:"items"`
		Total         int                  `json:"total"`
		Page          int                  `json:"page"`
		PageSize      int                  `json:"pageSize"`
		PageSizeSnake int                  `json:"page_size"`
		Stats         *vulnhub.TicketStats `json:"stats"`
		ProjectID     string               `json:"project_id"`
		ProjectIDs    []string             `json:"project_ids"`
	}
	ticketDecode(t, rec, &got)
	if !got.OK || got.ProjectID != "p1" || len(got.ProjectIDs) != 1 || got.ProjectIDs[0] != "p1" {
		t.Fatalf("scope envelope = %+v", got)
	}
	if len(got.Items) != 2 || got.Items[0].ID != "t1" || got.Items[1].ID != "t2" {
		t.Fatalf("items = %+v (cross-project row must be filtered)", got.Items)
	}
	for _, it := range got.Items {
		if it.ProjectID != "p1" {
			t.Fatalf("cross-project ticket leaked: %+v", it)
		}
	}
	if got.Total != 2 {
		t.Fatalf("total = %d, want filtered 2 (platform said 3)", got.Total)
	}
	if got.Stats == nil || got.Stats.Open != 1 || got.Stats.Answered != 1 || got.Stats.Total != 2 {
		t.Fatalf("stats = %+v, want recomputed from filtered rows", got.Stats)
	}
	if got.Page != 2 || got.PageSize != 50 || got.PageSizeSnake != 50 {
		t.Fatalf("pagination envelope = page:%d pageSize:%d page_size:%d", got.Page, got.PageSize, got.PageSizeSnake)
	}

	// No projectId → defaultProjectId (p1); platform stats preserved when no
	// foreign rows were dropped; page defaults are 1/20.
	h2 := newTicketHarness(cfg, nil)
	h2.api.listResult = &vulnhub.TicketList{
		Items: []vulnhub.Ticket{{ID: "a", Status: "open", ProjectID: "p1"}},
		Total: 5, Stats: &vulnhub.TicketStats{Open: 3, Answered: 2, Total: 5},
	}
	rec = ticketListRequest(t, h2, "/api/vulnhub/tickets")
	if rec.Code != http.StatusOK {
		t.Fatalf("default-project list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if lists = h2.api.lists(); len(lists) != 1 {
		t.Fatalf("list calls = %d", len(lists))
	}
	if f2 := lists[0]; f2.ProjectID != "p1" || f2.Page != 1 || f2.PageSize != 20 || f2.Status != "" || f2.IncludeClosed {
		t.Fatalf("default filter = %+v", f2)
	}
	var got2 struct {
		Total     int                  `json:"total"`
		Stats     *vulnhub.TicketStats `json:"stats"`
		ProjectID string               `json:"project_id"`
	}
	ticketDecode(t, rec, &got2)
	if got2.Total != 5 || got2.ProjectID != "p1" || got2.Stats == nil || got2.Stats.Open != 3 || got2.Stats.Total != 5 {
		t.Fatalf("default-project envelope = %+v stats=%+v", got2, got2.Stats)
	}

	// pageSize is clamped to 100 (TSF TICKET_LIST_MAX_PAGE_SIZE).
	hClamp := newTicketHarness(cfg, nil)
	rec = ticketListRequest(t, hClamp, "/api/vulnhub/tickets?pageSize=500")
	if rec.Code != http.StatusOK {
		t.Fatalf("clamp status=%d body=%s", rec.Code, rec.Body.String())
	}
	if lists = hClamp.api.lists(); len(lists) != 1 || lists[0].PageSize != 100 {
		t.Fatalf("pageSize was not clamped: %+v", lists)
	}
}

func TestVulnhubTicketsListProjectAllowlistDenied(t *testing.T) {
	h := newTicketHarness(testVulnhubConfig(), nil)
	rec := ticketListRequest(t, h, "/api/vulnhub/tickets?projectId=p2")
	requireTicketError(t, rec, http.StatusForbidden, "ARTEX_PROJECT_DENIED")
	if len(h.api.lists()) != 0 {
		t.Fatalf("denied project reached the platform: %+v", h.api.lists())
	}
}

func TestVulnhubTicketsListInvalidFiltersAreZeroRemote(t *testing.T) {
	for _, target := range []string{
		"/api/vulnhub/tickets?status=weird",
		"/api/vulnhub/tickets?status=open,weird",
		"/api/vulnhub/tickets?page=0",
		"/api/vulnhub/tickets?page=abc",
		"/api/vulnhub/tickets?pageSize=0",
		"/api/vulnhub/tickets?pageSize=abc",
		"/api/vulnhub/tickets?includeClosed=maybe",
		"/api/vulnhub/tickets?q=" + strings.Repeat("x", 501),
	} {
		h := newTicketHarness(testVulnhubConfig(), nil)
		rec := ticketListRequest(t, h, target)
		body := requireTicketError(t, rec, http.StatusBadRequest, "INVALID_FILTER")
		if body.Error == "" {
			t.Fatalf("%s: empty error message", target)
		}
		if len(h.api.lists()) != 0 {
			t.Fatalf("%s: invalid filter reached the platform", target)
		}
	}
}

func TestVulnhubTicketsListMergesConfiguredProjectsWithoutDefault(t *testing.T) {
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = []string{"p1", "p2"}
	cfg.DefaultProjectID = ""
	h := newTicketHarness(cfg, nil)
	h.api.listByProject = map[string]*vulnhub.TicketList{
		"p1": {Items: []vulnhub.Ticket{
			{ID: "t1", Status: "open", ProjectID: "p1", UpdatedAt: "2026-12-23T10:00:00Z"},
			{ID: "t2", Status: "closed", ProjectID: "p1", UpdatedAt: "2026-12-23T09:00:00Z"},
			{ID: "leak", Status: "open", ProjectID: "p2", UpdatedAt: "2026-12-23T12:00:00Z"},
		}, Total: 3},
		"p2": {Items: []vulnhub.Ticket{
			{ID: "t3", Status: "answered", ProjectID: "p2", UpdatedAt: "2026-12-23T11:00:00Z"},
			{ID: "t4", Status: "open", ProjectID: "p2", UpdatedAt: "2026-12-23T12:00:00Z"},
		}, Total: 2},
	}
	rec := ticketListRequest(t, h, "/api/vulnhub/tickets?page=1&pageSize=2")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var page1 struct {
		Items      []vulnhub.Ticket     `json:"items"`
		Total      int                  `json:"total"`
		Page       int                  `json:"page"`
		PageSize   int                  `json:"pageSize"`
		Stats      *vulnhub.TicketStats `json:"stats"`
		ProjectIDs []string             `json:"project_ids"`
	}
	ticketDecode(t, rec, &page1)
	if len(page1.Items) != 2 || page1.Items[0].ID != "t4" || page1.Items[1].ID != "t1" {
		t.Fatalf("page1 items = %+v, want [t4 t1] (open, updated desc)", page1.Items)
	}
	if page1.Total != 4 || page1.Page != 1 || page1.PageSize != 2 {
		t.Fatalf("page1 envelope = %+v", page1)
	}
	if page1.Stats == nil || page1.Stats.Open != 2 || page1.Stats.Answered != 1 || page1.Stats.Closed != 1 || page1.Stats.Total != 4 {
		t.Fatalf("page1 stats = %+v", page1.Stats)
	}
	if strings.Join(page1.ProjectIDs, ",") != "p1,p2" {
		t.Fatalf("project_ids = %v", page1.ProjectIDs)
	}
	lists := h.api.lists()
	if len(lists) != 2 {
		t.Fatalf("list calls = %d, want one scan per project", len(lists))
	}
	for _, f := range lists {
		if f.PageSize != 100 || f.Page != 1 || (f.ProjectID != "p1" && f.ProjectID != "p2") {
			t.Fatalf("multi scan filter = %+v", f)
		}
	}

	// page 2 continues the merged ordering: answered t3 then closed t2.
	rec = ticketListRequest(t, h, "/api/vulnhub/tickets?page=2&pageSize=2")
	if rec.Code != http.StatusOK {
		t.Fatalf("page2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	var page2 struct {
		Items []vulnhub.Ticket `json:"items"`
		Total int              `json:"total"`
	}
	ticketDecode(t, rec, &page2)
	if len(page2.Items) != 2 || page2.Items[0].ID != "t3" || page2.Items[1].ID != "t2" || page2.Total != 4 {
		t.Fatalf("page2 = %+v", page2)
	}

	// An explicit projectId narrows to that project only (no merge).
	h2 := newTicketHarness(cfg, nil)
	h2.api.listByProject = map[string]*vulnhub.TicketList{
		"p2": {Items: []vulnhub.Ticket{{ID: "t3", Status: "answered", ProjectID: "p2"}, {ID: "t4", Status: "open", ProjectID: "p2"}}, Total: 2},
	}
	rec = ticketListRequest(t, h2, "/api/vulnhub/tickets?projectId=p2")
	if rec.Code != http.StatusOK {
		t.Fatalf("explicit p2 status=%d body=%s", rec.Code, rec.Body.String())
	}
	if lists = h2.api.lists(); len(lists) != 1 || lists[0].ProjectID != "p2" || lists[0].PageSize != 20 {
		t.Fatalf("explicit p2 filter = %+v", lists)
	}
	var only struct {
		Items      []vulnhub.Ticket `json:"items"`
		Total      int              `json:"total"`
		ProjectIDs []string         `json:"project_ids"`
	}
	ticketDecode(t, rec, &only)
	if len(only.Items) != 2 || only.Total != 2 || strings.Join(only.ProjectIDs, ",") != "p2" {
		t.Fatalf("explicit p2 envelope = %+v", only)
	}
}

func TestVulnhubTicketsListNoAllowlistConfigured(t *testing.T) {
	cfg := testVulnhubConfig()
	cfg.ProjectIDs = nil
	cfg.DefaultProjectID = ""
	h := newTicketHarness(cfg, nil)
	h.api.listResult = &vulnhub.TicketList{Items: []vulnhub.Ticket{
		{ID: "x", ProjectID: "any"}, {ID: "y", ProjectID: "other"},
	}, Total: 2}
	rec := ticketListRequest(t, h, "/api/vulnhub/tickets")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if lists := h.api.lists(); len(lists) != 1 || lists[0].ProjectID != "" || lists[0].PageSize != 20 {
		t.Fatalf("filter = %+v", lists)
	}
	var got struct {
		Items []vulnhub.Ticket `json:"items"`
	}
	ticketDecode(t, rec, &got)
	if len(got.Items) != 2 {
		t.Fatalf("no allowlist → platform result kept: %+v", got.Items)
	}
}

// ============================================================================
// Detail
// ============================================================================

func TestVulnhubTicketDetailAllowlistAndMissing(t *testing.T) {
	cfg := testVulnhubConfig()
	h := newTicketHarness(cfg, nil)
	detail := withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"),
		vulnhub.Missing{Key: "evidence", Label: "补充证据", Required: ticketBoolPtr(true)},
		vulnhub.Missing{Key: "optional", Label: "可选说明", Required: ticketBoolPtr(false)},
	)
	h.api.detail = detail
	rec := ticketDetailRequest(t, h, "t-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		OK        bool                 `json:"ok"`
		Ticket    vulnhub.TicketDetail `json:"ticket"`
		Missing   []vulnhub.Missing    `json:"missing"`
		LocalGate bool                 `json:"local_gate"`
		IsRetest  bool                 `json:"is_retest_ticket"`
		ProjectID string               `json:"project_id"`
		TicketID  string               `json:"ticket_id"`
	}
	ticketDecode(t, rec, &got)
	if !got.OK || got.TicketID != "t-1" || got.ProjectID != "p1" || !got.LocalGate || got.IsRetest {
		t.Fatalf("detail envelope = %+v", got)
	}
	if got.Ticket.ID != "t-1" || got.Ticket.Title != "工单标题" || got.Ticket.ProjectID != "p1" || got.Ticket.TargetType != "vuln" || got.Ticket.Content == "" {
		t.Fatalf("ticket = %+v", got.Ticket)
	}
	if len(got.Missing) != 2 || got.Missing[0].Key != "evidence" || got.Missing[1].Key != "optional" {
		t.Fatalf("missing = %+v", got.Missing)
	}
	if got.Missing[1].Required == nil || *got.Missing[1].Required {
		t.Fatalf("optional required=false lost: %+v", got.Missing[1])
	}
	if got.Ticket.ContentSnapshot == nil || got.Ticket.ContentSnapshot.AuditItem == nil || len(got.Ticket.ContentSnapshot.AuditItem.Missing) != 2 {
		t.Fatalf("ticket contentSnapshot missing not exposed: %+v", got.Ticket.ContentSnapshot)
	}
	if ds := h.api.details(); len(ds) != 1 || ds[0] != "t-1" {
		t.Fatalf("detail calls = %v", ds)
	}

	// related.auditItem.missing fallback is used for the local gate.
	hRel := newTicketHarness(cfg, nil)
	dRel := baseTicketDetail("p1", "vuln", "v-1")
	dRel.Related = &vulnhub.TicketRelated{AuditItem: &vulnhub.TicketAuditItem{Missing: vulnhub.MissingList{{Key: "rel", Label: "关联缺项", Required: ticketBoolPtr(true)}}}}
	hRel.api.detail = dRel
	rec = ticketDetailRequest(t, hRel, "t-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("related fallback status=%d body=%s", rec.Code, rec.Body.String())
	}
	var gotRel struct {
		Missing   []vulnhub.Missing `json:"missing"`
		LocalGate bool              `json:"local_gate"`
	}
	ticketDecode(t, rec, &gotRel)
	if !gotRel.LocalGate || len(gotRel.Missing) != 1 || gotRel.Missing[0].Key != "rel" {
		t.Fatalf("related fallback = %+v", gotRel)
	}

	// No missing[] at all → local_gate=false and no top-level missing key.
	hNo := newTicketHarness(cfg, nil)
	hNo.api.detail = baseTicketDetail("p1", "vuln", "v-1")
	rec = ticketDetailRequest(t, hNo, "t-1")
	if rec.Code != http.StatusOK {
		t.Fatalf("no-missing status=%d body=%s", rec.Code, rec.Body.String())
	}
	var gotNo struct {
		Missing   []vulnhub.Missing `json:"missing"`
		LocalGate bool              `json:"local_gate"`
	}
	ticketDecode(t, rec, &gotNo)
	if gotNo.LocalGate || gotNo.Missing != nil {
		t.Fatalf("no missing[] envelope = %+v", gotNo)
	}
	// isRetestTicket is surfaced for retest tickets.
	hRT := newTicketHarness(cfg, nil)
	hRT.api.detail = retestTicketDetail("p1", "v-1")
	rec = ticketDetailRequest(t, hRT, "t-1")
	var gotRT struct {
		IsRetest bool                 `json:"is_retest_ticket"`
		Ticket   vulnhub.TicketDetail `json:"ticket"`
	}
	ticketDecode(t, rec, &gotRT)
	if !gotRT.IsRetest || !gotRT.Ticket.IsRetestTicket {
		t.Fatalf("retest detail flag = %+v / %+v", gotRT, gotRT.Ticket)
	}
}

func TestVulnhubTicketDetailDeniedMissingAndErrors(t *testing.T) {
	cfg := testVulnhubConfig()

	// Ticket belongs to a project outside the allowlist → 403, even though the
	// platform returned it.
	h := newTicketHarness(cfg, nil)
	h.api.detail = baseTicketDetail("p2", "vuln", "v-2")
	rec := ticketDetailRequest(t, h, "t-1")
	requireTicketError(t, rec, http.StatusForbidden, "ARTEX_PROJECT_DENIED")
	if len(h.api.details()) != 1 {
		t.Fatalf("detail calls = %v", h.api.details())
	}

	// Missing/empty projectId is fail-closed too.
	hEmpty := newTicketHarness(cfg, nil)
	hEmpty.api.detail = baseTicketDetail("", "vuln", "v-1")
	requireTicketError(t, ticketDetailRequest(t, hEmpty, "t-1"), http.StatusForbidden, "ARTEX_PROJECT_DENIED")

	// Platform 404 keeps the platform's code.
	h404 := newTicketHarness(cfg, nil)
	h404.api.detailErr = &vulnhub.APIError{Status: http.StatusNotFound, Code: "REPORT_TICKET_NOT_FOUND", Message: "工单不存在"}
	requireTicketError(t, ticketDetailRequest(t, h404, "t-404"), http.StatusNotFound, "REPORT_TICKET_NOT_FOUND")
}

// ============================================================================
// Reply
// ============================================================================

func TestVulnhubTicketReplyValidationIsZeroRemote(t *testing.T) {
	cfg := testVulnhubConfig()
	cases := []struct {
		name string
		body string
	}{
		{"empty object", `{}`},
		{"null body", `{"body":null,"visibility":"public"}`},
		{"blank body", `{"body":"   ","visibility":"public"}`},
		{"missing visibility", `{"body":"hello"}`},
		{"null visibility", `{"body":"hello","visibility":null}`},
		{"bad visibility", `{"body":"hello","visibility":"everyone"}`},
		{"visibility wrong case", `{"body":"hello","visibility":"Public"}`},
		{"unknown key", `{"body":"hello","visibility":"public","status":"closed"}`},
		{"body non-string", `{"body":7,"visibility":"public"}`},
		{"not object", `[]`},
		{"malformed", `{"body":`},
		{"too long", `{"body":"` + strings.Repeat("a", 8001) + `","visibility":"public"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newTicketHarness(cfg, nil)
			h.api.detail = baseTicketDetail("p1", "vuln", "v-1")
			rec := ticketReplyRequest(t, h, "t-1", tc.body)
			requireTicketError(t, rec, http.StatusBadRequest, "TICKET_REPLY_INVALID")
			if len(h.api.details()) != 0 || len(h.api.replies()) != 0 {
				t.Fatalf("invalid reply reached remote: details=%v replies=%v", h.api.details(), h.api.replies())
			}
		})
	}
}

func TestVulnhubTicketReplySuccessAllowlistAndHalt(t *testing.T) {
	cfg := testVulnhubConfig()
	h := newTicketHarness(cfg, nil)
	h.api.detail = baseTicketDetail("p1", "vuln", "v-1")
	rec := ticketReplyRequest(t, h, "t-1", `{"body":"已收到反馈，正在补充材料。","visibility":"public"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		OK        bool                      `json:"ok"`
		TicketID  string                    `json:"ticket_id"`
		ProjectID string                    `json:"project_id"`
		Reply     vulnhub.TicketReplyResult `json:"reply"`
	}
	ticketDecode(t, rec, &got)
	if !got.OK || got.TicketID != "t-1" || got.ProjectID != "p1" || got.Reply.ID != "reply-1" || got.Reply.Status != "answered" {
		t.Fatalf("reply envelope = %+v", got)
	}
	replies := h.api.replies()
	if len(replies) != 1 || replies[0].ticketID != "t-1" || replies[0].body != "已收到反馈，正在补充材料。" || replies[0].visibility != "public" {
		t.Fatalf("reply calls = %+v", replies)
	}
	if ds := h.api.details(); len(ds) != 1 || ds[0] != "t-1" {
		t.Fatalf("reply must load the ticket before writing: details=%v", ds)
	}

	// internal visibility passes through.
	h.api.replyCalls = nil
	rec = ticketReplyRequest(t, h, "t-1", `{"body":"内部备注：先核实证据","visibility":"internal"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("internal status=%d body=%s", rec.Code, rec.Body.String())
	}
	if replies = h.api.replies(); len(replies) != 1 || replies[0].visibility != "internal" {
		t.Fatalf("internal reply = %+v", replies)
	}

	// 8000-rune body is the allowed boundary.
	hBoundary := newTicketHarness(cfg, nil)
	hBoundary.api.detail = baseTicketDetail("p1", "vuln", "v-1")
	boundaryBody, _ := json.Marshal(map[string]any{"body": strings.Repeat("好", 8000), "visibility": "public"})
	rec = ticketReplyRequest(t, hBoundary, "t-1", string(boundaryBody))
	if rec.Code != http.StatusOK {
		t.Fatalf("8000-char boundary status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Ticket in another project → 403 and zero ReplyTicket writes.
	hDeny := newTicketHarness(cfg, nil)
	hDeny.api.detail = baseTicketDetail("p2", "vuln", "v-2")
	rec = ticketReplyRequest(t, hDeny, "t-1", `{"body":"已收到","visibility":"public"}`)
	requireTicketError(t, rec, http.StatusForbidden, "ARTEX_PROJECT_DENIED")
	if len(hDeny.api.details()) != 1 || len(hDeny.api.replies()) != 0 {
		t.Fatalf("denied reply reached write: details=%v replies=%v", hDeny.api.details(), hDeny.api.replies())
	}

	// Platform 404 → 404, no reply call.
	h404 := newTicketHarness(cfg, nil)
	h404.api.detailErr = &vulnhub.APIError{Status: http.StatusNotFound, Code: "REPORT_TICKET_NOT_FOUND", Message: "工单不存在"}
	requireTicketError(t, ticketReplyRequest(t, h404, "t-1", `{"body":"已收到","visibility":"public"}`), http.StatusNotFound, "REPORT_TICKET_NOT_FOUND")
	if len(h404.api.replies()) != 0 {
		t.Fatalf("404 reply still wrote: %v", h404.api.replies())
	}

	// A persisted 401 halt blocks the write before it is attempted.
	hHalt := newTicketHarness(cfg, nil)
	hHalt.api.detail = baseTicketDetail("p1", "vuln", "v-1")
	hHalt.store.halt = &db.VulnhubHalt{Code: "ARTEX_KEY_REVOKED", Message: "revoked", At: time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), KeyHash: vulnhubKeyHash(cfg.APIKey)}
	rec = ticketReplyRequest(t, hHalt, "t-1", `{"body":"已收到","visibility":"public"}`)
	body := requireTicketError(t, rec, http.StatusConflict, "VULNHUB_HALTED")
	if !body.Halted || len(hHalt.api.replies()) != 0 {
		t.Fatalf("halted reply = body:%+v replies:%v", body, hHalt.api.replies())
	}
}

// ============================================================================
// Callback: auto-build from mapped finding
// ============================================================================

func TestVulnhubTicketCallbackAutoBuildsFromMappedFinding(t *testing.T) {
	h := newTicketHarness(testVulnhubConfig(), serverTestView())
	h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"), initialTicketMissing()...)
	seedTicketMapping(h.store, 7, "p1", "v-1", `{"evidenceIds":["ev-stored-1","ev-stored-2"]}`)

	rec := ticketCallbackRequest(t, h, "t-1", `{}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got ticketCallbackResponse
	ticketDecode(t, rec, &got)
	if !got.OK || got.TicketID != "t-1" || got.ProjectID != "p1" || got.TargetType != "vuln" || got.TargetID != "v-1" {
		t.Fatalf("callback envelope = %+v", got)
	}
	if !got.AutoBuilt || !got.LocalGateChecked {
		t.Fatalf("auto_built/local_gate_checked = %v/%v", got.AutoBuilt, got.LocalGateChecked)
	}
	if got.FindingID == nil || *got.FindingID != 7 || got.SubmissionID == nil || *got.SubmissionID != 42 {
		t.Fatalf("mapping attribution = finding:%v submission:%v", got.FindingID, got.SubmissionID)
	}
	if got.Receipt["ok"] != true || got.Receipt["cycle"].(float64) != 2 || got.Receipt["callbackTicketId"] != "cb-1" {
		t.Fatalf("receipt = %+v", got.Receipt)
	}
	if got.Callback["callbackTicketId"] != "cb-1" {
		t.Fatalf("callback alias = %+v", got.Callback)
	}
	if got.Coverage == nil || !got.Coverage.OK || got.Coverage.RequiredCount != 2 || len(got.Coverage.Covered) != 2 || len(got.Coverage.Skipped) != 1 {
		t.Fatalf("coverage = %+v", got.Coverage)
	}
	via := map[string]string{}
	for _, c := range got.Coverage.Covered {
		via[c.Key] = c.Via
	}
	// The auto-built callback carries both finding-derived testCases and the
	// saved submission evidenceIds; the evaluator's priority (testCases first,
	// matching TSF) reports testCases as the evidence item's coverage source.
	if via["description"] != "fields.description" || via["evidence"] != "testCases" {
		t.Fatalf("coverage via = %v", via)
	}

	if ds := h.api.details(); len(ds) != 1 || ds[0] != "t-1" {
		t.Fatalf("detail calls = %v", ds)
	}
	if len(h.retestAPI.callbacks) != 1 {
		t.Fatalf("CallbackTicket calls = %d, want 1", len(h.retestAPI.callbacks))
	}
	call := h.retestAPI.callbacks[0]
	if call.ticketID != "t-1" {
		t.Fatalf("callback ticket = %q", call.ticketID)
	}
	cb := call.input
	if cb.TicketID != "t-1" {
		t.Fatalf("callback ticketId = %q", cb.TicketID)
	}
	if cb.Fields["title"] != "反射型 XSS" || cb.Fields["severity"] != "high" {
		t.Fatalf("finding-derived title/severity missing: %+v", cb.Fields)
	}
	for _, key := range []string{"description", "reproduction", "remediation", "location", "vulnType"} {
		if s, _ := cb.Fields[key].(string); strings.TrimSpace(s) == "" {
			t.Fatalf("finding-derived field %q missing/empty: %+v", key, cb.Fields)
		}
	}
	if len(cb.TestCases) == 0 || strings.TrimSpace(cb.TestCases[0].Request) == "" {
		t.Fatalf("finding-derived testCases missing: %+v", cb.TestCases)
	}
	evidence := strings.Join(cb.EvidenceIDs, ",")
	if !strings.Contains(evidence, "ev-stored-1") || !strings.Contains(evidence, "ev-stored-2") {
		t.Fatalf("saved submission evidenceIds not attached: %v", cb.EvidenceIDs)
	}
	if len(cb.Retest) != 0 {
		t.Fatalf("initial callback must not carry retest: %s", cb.Retest)
	}
	wire, err := json.Marshal(cb)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), `"retest"`) {
		t.Fatalf("initial callback wire body carried retest: %s", wire)
	}

	// Events: submitting + submitted on the mapped submission/finding.
	subEv := ticketEvent(t, h, "ticket_callback_submitting")
	if subEv.SubmissionID != 42 || subEv.FindingID != 7 {
		t.Fatalf("submitting event attribution = %+v", subEv)
	}
	if d := ticketEventDetail(t, subEv); d["auto_built"] != true || d["ticket_id"] != "t-1" || d["has_retest"] != false {
		t.Fatalf("submitting detail = %v", d)
	}
	doneEv := ticketEvent(t, h, "ticket_callback_submitted")
	if doneEv.SubmissionID != 42 || doneEv.FindingID != 7 {
		t.Fatalf("submitted event attribution = %+v", doneEv)
	}
	done := ticketEventDetail(t, doneEv)
	if done["ticket_id"] != "t-1" || done["auto_built"] != true || done["local_gate_checked"] != true ||
		done["required_count"].(float64) != 2 || done["covered_count"].(float64) != 2 ||
		done["callbackTicketId"] != "cb-1" || done["cycle"].(float64) != 2 || done["has_retest"] != false {
		t.Fatalf("submitted detail = %v", done)
	}
}

func TestVulnhubTicketCallbackAutoOverridesAndAliases(t *testing.T) {
	cfg := testVulnhubConfig()

	t.Run("auto merges caller fields/testCases/evidenceIds over finding baseline", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"), initialTicketMissing()...)
		seedTicketMapping(h.store, 7, "p1", "v-1", `{"evidenceIds":["ev-stored"]}`)
		body := `{"auto":true,"fields":{"title":"人工覆盖标题"},"testCases":[{"name":"回调补充用例","request":"GET /x HTTP/1.1","response":"HTTP/1.1 200 OK"}],"evidenceIds":["ev-body"]}`
		rec := ticketCallbackRequest(t, h, "t-1", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("CallbackTicket calls = %d", len(h.retestAPI.callbacks))
		}
		cb := h.retestAPI.callbacks[0].input
		if cb.Fields["title"] != "人工覆盖标题" {
			t.Fatalf("caller title did not override finding: %+v", cb.Fields)
		}
		if s, _ := cb.Fields["description"].(string); s == "" {
			t.Fatalf("finding description was dropped on override: %+v", cb.Fields)
		}
		if len(cb.TestCases) != 2 || cb.TestCases[1].Name != "回调补充用例" {
			t.Fatalf("testCases = %+v, want finding case + appended callback case", cb.TestCases)
		}
		if got := strings.Join(cb.EvidenceIDs, ","); got != "ev-stored,ev-body" {
			t.Fatalf("evidenceIds = %v, want stored then body", cb.EvidenceIDs)
		}
		var resp ticketCallbackResponse
		ticketDecode(t, rec, &resp)
		if !resp.AutoBuilt || resp.Coverage == nil || !resp.Coverage.OK {
			t.Fatalf("response = %+v", resp)
		}
	})

	t.Run("fromFinding is an auto alias", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"), initialTicketMissing()...)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		rec := ticketCallbackRequest(t, h, "t-1", `{"fromFinding":true}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp ticketCallbackResponse
		ticketDecode(t, rec, &resp)
		if !resp.AutoBuilt || len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("fromFinding did not auto-build: %+v calls=%d", resp, len(h.retestAPI.callbacks))
		}
	})

	t.Run("/handle forces auto mode with an empty body", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"), initialTicketMissing()...)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		rec := ticketHandleRequest(t, h, "t-1", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp ticketCallbackResponse
		ticketDecode(t, rec, &resp)
		if !resp.AutoBuilt || len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("/handle did not auto-build: %+v calls=%d", resp, len(h.retestAPI.callbacks))
		}
	})
}

func TestVulnhubTicketCallbackAutoBuildFailuresAreZeroWrites(t *testing.T) {
	cfg := testVulnhubConfig()

	t.Run("auto with no local mapping", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"), initialTicketMissing()...)
		rec := ticketCallbackRequest(t, h, "t-1", `{"auto":true}`)
		requireTicketError(t, rec, http.StatusConflict, "TICKET_FINDING_NOT_MAPPED")
		if len(h.api.details()) != 1 || len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("details=%v callbacks=%d", h.api.details(), len(h.retestAPI.callbacks))
		}
	})

	t.Run("mapped finding disappeared", func(t *testing.T) {
		h := newTicketHarness(cfg, nil) // build returns errVulnhubFindingNotFound
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"), initialTicketMissing()...)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		rec := ticketCallbackRequest(t, h, "t-1", `{"auto":true}`)
		requireTicketError(t, rec, http.StatusConflict, "TICKET_FINDING_UNAVAILABLE")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("callbacks = %d, want 0", len(h.retestAPI.callbacks))
		}
	})

	t.Run("mapping store read failure", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"), initialTicketMissing()...)
		h.store.listErr = errors.New("boom")
		rec := ticketCallbackRequest(t, h, "t-1", `{"auto":true}`)
		requireTicketError(t, rec, http.StatusInternalServerError, "STORE_ERROR")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("callbacks = %d, want 0", len(h.retestAPI.callbacks))
		}
	})

	t.Run("auto is vuln-only", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p1", "chain", "c-1")
		rec := ticketCallbackRequest(t, h, "t-1", `{"auto":true}`)
		requireTicketError(t, rec, http.StatusBadRequest, "TICKET_AUTO_UNSUPPORTED")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("callbacks = %d, want 0", len(h.retestAPI.callbacks))
		}
	})

	t.Run("implicit auto without mapping falls through to the gate", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"),
			vulnhub.Missing{Key: "evidence", Label: "补充证据", Required: ticketBoolPtr(true)})
		rec := ticketCallbackRequest(t, h, "t-1", `{}`)
		body := requireTicketError(t, rec, http.StatusBadRequest, "TICKET_CALLBACK_MISSING")
		if len(body.Missing) != 1 || body.Missing[0].Key != "evidence" {
			t.Fatalf("missing = %+v", body.Missing)
		}
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("gate-failed callback reached the platform: %d", len(h.retestAPI.callbacks))
		}
	})
}

// ============================================================================
// Callback: local coverage gate = zero platform writes
// ============================================================================

func TestVulnhubTicketCallbackLocalGateBlocksWithZeroPlatformWrites(t *testing.T) {
	cfg := testVulnhubConfig()

	t.Run("verification item not covered by a short summary even after auto-build", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"),
			vulnhub.Missing{Key: "verification", Label: "回调验证结论", Hint: "补充核实说明", Required: ticketBoolPtr(true)},
			vulnhub.Missing{Key: "optional", Label: "可选说明", Required: ticketBoolPtr(false)},
		)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		rec := ticketCallbackRequest(t, h, "t-1", `{"verificationSummary":"短"}`)
		body := requireTicketError(t, rec, http.StatusBadRequest, "TICKET_CALLBACK_MISSING")
		if len(body.Missing) != 1 || body.Missing[0].Key != "verification" {
			t.Fatalf("top-level missing = %+v", body.Missing)
		}
		if body.Coverage == nil || body.Coverage.OK || body.Coverage.RequiredCount != 1 ||
			len(body.Coverage.Missing) != 1 || len(body.Coverage.Skipped) != 1 {
			t.Fatalf("top-level coverage = %+v", body.Coverage)
		}
		if len(body.Details.Missing) != 1 || body.Details.Missing[0].Key != "verification" ||
			body.Details.Coverage == nil || body.Details.Coverage.OK || body.Details.RequiredCount != 1 {
			t.Fatalf("details = %+v", body.Details)
		}
		// Zero platform writes: only the read that fetches missing[] happened.
		if len(h.api.details()) != 1 || len(h.retestAPI.callbacks) != 0 || h.retestAPI.calls != 0 {
			t.Fatalf("gate failure made a remote write: details=%v callbacks=%d apiCalls=%d", h.api.details(), len(h.retestAPI.callbacks), h.retestAPI.calls)
		}
		if findStoreEvent(h.store.memVulnhubStore, "ticket_callback_submitting") != nil {
			t.Fatal("gate-failed callback emitted ticket_callback_submitting")
		}
		ev := ticketEvent(t, h, "ticket_callback_rejected")
		if ev.SubmissionID != 42 || ev.FindingID != 7 {
			t.Fatalf("gate failure event attribution = %+v", ev)
		}
		detail := ticketEventDetail(t, ev)
		if detail["code"] != "TICKET_CALLBACK_MISSING" || detail["local_gate"] != true || detail["ticket_id"] != "t-1" {
			t.Fatalf("gate failure event detail = %v", detail)
		}
		if detail["required_count"].(float64) != 1 || detail["covered_count"].(float64) != 0 {
			t.Fatalf("gate failure counts = %v", detail)
		}
	})

	t.Run("evidence item cannot be covered by summary alone", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"),
			vulnhub.Missing{Key: "evidence", Label: "补充证据", Hint: "截图/报文/测试用例", Required: ticketBoolPtr(true)})
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		rec := ticketCallbackRequest(t, h, "t-1", `{"fields":{"title":"显式标题"},"verificationSummary":"已核实全部缺项与材料并确认一致"}`)
		body := requireTicketError(t, rec, http.StatusBadRequest, "TICKET_CALLBACK_MISSING")
		if len(body.Missing) != 1 || body.Missing[0].Key != "evidence" {
			t.Fatalf("missing = %+v", body.Missing)
		}
		if body.Coverage == nil || body.Coverage.RequiredCount != 1 || len(body.Coverage.Covered) != 0 {
			t.Fatalf("coverage = %+v", body.Coverage)
		}
		if len(h.retestAPI.callbacks) != 0 || h.retestAPI.calls != 0 {
			t.Fatalf("gate failure reached the platform: callbacks=%d apiCalls=%d", len(h.retestAPI.callbacks), h.retestAPI.calls)
		}
	})

	t.Run("required=false items are skipped and the callback proceeds", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "vuln", "v-1"),
			vulnhub.Missing{Key: "optional", Label: "补充证据", Required: ticketBoolPtr(false)})
		rec := ticketCallbackRequest(t, h, "t-1", `{}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp ticketCallbackResponse
		ticketDecode(t, rec, &resp)
		if resp.Coverage == nil || !resp.Coverage.OK || resp.Coverage.RequiredCount != 0 || len(resp.Coverage.Skipped) != 1 {
			t.Fatalf("coverage = %+v", resp.Coverage)
		}
		if len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("CallbackTicket calls = %d, want 1", len(h.retestAPI.callbacks))
		}
	})

	t.Run("no missing[] means no local gate and the body is allowed", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p1", "vuln", "v-1")
		rec := ticketCallbackRequest(t, h, "t-1", `{"fields":{"title":"显式标题"}}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp ticketCallbackResponse
		ticketDecode(t, rec, &resp)
		if resp.Coverage != nil || resp.LocalGateChecked || resp.AutoBuilt {
			t.Fatalf("no-missing envelope = %+v", resp)
		}
		if len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("CallbackTicket calls = %d, want 1", len(h.retestAPI.callbacks))
		}
		cb := h.retestAPI.callbacks[0].input
		// Explicit content suppresses auto-build: only caller fields are sent.
		if cb.Fields["title"] != "显式标题" || cb.Fields["description"] != nil {
			t.Fatalf("explicit body unexpectedly gained finding fields: %+v", cb.Fields)
		}
	})
}

func TestVulnhubTicketCallbackChainExplicitFields(t *testing.T) {
	h := newTicketHarness(testVulnhubConfig(), serverTestView())
	h.api.detail = withSnapshotMissing(baseTicketDetail("p1", "chain", "c-1"),
		vulnhub.Missing{Key: "name", Label: "链路名称", Required: ticketBoolPtr(true)})
	rec := ticketCallbackRequest(t, h, "t-1", `{"fields":{"name":"攻击链示例","goal":"获取敏感数据","entryPoint":"登录页","description":"完整攻击链描述"}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp ticketCallbackResponse
	ticketDecode(t, rec, &resp)
	if !resp.OK || resp.TargetType != "chain" || resp.Coverage == nil || !resp.Coverage.OK || resp.AutoBuilt {
		t.Fatalf("chain response = %+v", resp)
	}
	if resp.FindingID != nil || resp.SubmissionID != nil {
		t.Fatalf("chain callback must not fabricate mapping attribution: finding=%v submission=%v", resp.FindingID, resp.SubmissionID)
	}
	if len(h.retestAPI.callbacks) != 1 {
		t.Fatalf("CallbackTicket calls = %d", len(h.retestAPI.callbacks))
	}
	cb := h.retestAPI.callbacks[0].input
	if cb.Fields["name"] != "攻击链示例" || cb.Fields["goal"] != "获取敏感数据" {
		t.Fatalf("chain fields = %+v", cb.Fields)
	}
	if cb.Fields["title"] != nil {
		t.Fatalf("chain callback gained finding-derived vuln fields: %+v", cb.Fields)
	}
	// Events still record the callback, with no finding/submission attribution.
	ev := ticketEvent(t, h, "ticket_callback_submitted")
	if ev.FindingID != 0 || ev.SubmissionID != 0 {
		t.Fatalf("chain event attribution = %+v", ev)
	}
}

// ============================================================================
// Callback: retest tickets send only raw retest (+ caller members)
// ============================================================================

func TestVulnhubTicketCallbackRetestTicketSendsRawRetestOnly(t *testing.T) {
	cfg := testVulnhubConfig()
	missing := []vulnhub.Missing{{Key: "retestEvidence", Label: "修复证据（fix）", Hint: "补复测修复证据", Required: ticketBoolPtr(true)}}

	t.Run("full retest round is forwarded without finding-derived fields", func(t *testing.T) {
		// view=nil proves no finding-derived build can happen on this path.
		h := newTicketHarness(cfg, nil)
		h.api.detail = retestTicketDetail("p1", "v-1", missing...)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		body := `{"retest":{"result":"fixed","vulnStatus":"fixed","isFixed":true,"summary":"已修复：重放不再触发","evidences":[{"evidenceId":"ev-fix","role":"fix"}],"testCases":[{"name":"复测重放","request":"GET /search?q=1 HTTP/1.1","response":"HTTP/1.1 200 OK"}]}}`
		rec := ticketCallbackRequest(t, h, "t-1", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp ticketCallbackResponse
		ticketDecode(t, rec, &resp)
		if !resp.OK || resp.AutoBuilt || resp.Coverage == nil || !resp.Coverage.OK || resp.LocalGateChecked == false {
			t.Fatalf("retest response = %+v coverage=%+v", resp, resp.Coverage)
		}
		if resp.FindingID == nil || *resp.FindingID != 7 || resp.SubmissionID == nil || *resp.SubmissionID != 42 {
			t.Fatalf("retest mapping attribution = finding:%v submission:%v", resp.FindingID, resp.SubmissionID)
		}
		if len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("CallbackTicket calls = %d, want 1", len(h.retestAPI.callbacks))
		}
		cb := h.retestAPI.callbacks[0].input
		if len(cb.Fields) != 0 || len(cb.TestCases) != 0 || len(cb.EvidenceIDs) != 0 {
			t.Fatalf("retest ticket callback injected finding-derived content: fields=%v testCases=%v evidenceIds=%v", cb.Fields, cb.TestCases, cb.EvidenceIDs)
		}
		if cb.TicketID != "t-1" {
			t.Fatalf("ticketId = %q", cb.TicketID)
		}
		var rt map[string]any
		if err := json.Unmarshal(cb.Retest, &rt); err != nil {
			t.Fatalf("retest = %s: %v", cb.Retest, err)
		}
		if rt["result"] != "fixed" || rt["vulnStatus"] != "fixed" || rt["isFixed"] != true || rt["summary"] != "已修复：重放不再触发" {
			t.Fatalf("retest object = %v", rt)
		}
		wire, err := json.Marshal(cb)
		if err != nil {
			t.Fatal(err)
		}
		var wireObj map[string]json.RawMessage
		if err := json.Unmarshal(wire, &wireObj); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"fields", "testCases", "evidenceIds"} {
			if _, ok := wireObj[key]; ok {
				t.Fatalf("retest ticket wire body must not contain %q: %s", key, wire)
			}
		}
		done := ticketEventDetail(t, ticketEvent(t, h, "ticket_callback_submitted"))
		if done["has_retest"] != true || done["auto_built"] != false || done["ticket_id"] != "t-1" {
			t.Fatalf("retest submitted event = %v", done)
		}
	})

	t.Run("partial retest edit is forwarded verbatim (no D100 nulls added)", func(t *testing.T) {
		h := newTicketHarness(cfg, nil)
		h.api.detail = retestTicketDetail("p1", "v-1", missing...)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		rawRetest := `{"summary":"仅更新本轮复测说明与证据","evidences":[{"evidenceId":"ev-9","role":"fix"}]}`
		body := `{"retest":` + rawRetest + `}`
		rec := ticketCallbackRequest(t, h, "t-1", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("CallbackTicket calls = %d", len(h.retestAPI.callbacks))
		}
		cb := h.retestAPI.callbacks[0].input
		if string(cb.Retest) != rawRetest {
			t.Fatalf("partial retest changed: got %s want %s", cb.Retest, rawRetest)
		}
		wire, _ := json.Marshal(cb)
		var wireObj map[string]json.RawMessage
		if err := json.Unmarshal(wire, &wireObj); err != nil {
			t.Fatal(err)
		}
		var nested map[string]json.RawMessage
		if err := json.Unmarshal(wireObj["retest"], &nested); err != nil {
			t.Fatalf("wire retest = %s: %v", wireObj["retest"], err)
		}
		for _, key := range []string{"result", "vulnStatus", "isFixed"} {
			if _, ok := nested[key]; ok {
				t.Fatalf("partial retest gained %q: %s", key, wireObj["retest"])
			}
		}
	})

	t.Run("caller top-level fields pass through, still no finding derivation", func(t *testing.T) {
		h := newTicketHarness(cfg, nil)
		h.api.detail = retestTicketDetail("p1", "v-1", missing...)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		body := `{"retest":{"result":"fixed","vulnStatus":"fixed","isFixed":true,"summary":"已修复：重放不再触发","evidences":[{"evidenceId":"ev-fix","role":"fix"}]},"fields":{"description":"caller supplied"}}`
		rec := ticketCallbackRequest(t, h, "t-1", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		cb := h.retestAPI.callbacks[0].input
		if cb.Fields["description"] != "caller supplied" || cb.Fields["title"] != nil {
			t.Fatalf("retest caller fields = %+v (finding-derived title must be absent)", cb.Fields)
		}
	})
}

func TestVulnhubTicketCallbackRetestAutoFromLocalFindingRetests(t *testing.T) {
	cfg := testVulnhubConfig()
	missing := []vulnhub.Missing{{Key: "retestEvidence", Label: "修复证据（fix）", Required: ticketBoolPtr(true)}}

	t.Run("auto builds retest from latest completed local verdict", func(t *testing.T) {
		h := newTicketHarness(cfg, nil)
		h.api.detail = retestTicketDetail("p1", "v-1", missing...)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		h.store.retests = []*db.FindingRetest{
			{ID: 3, FindingID: 7, Status: "completed", Verdict: "fixed", Summary: "已修复：重放不再触发", Evidence: "复测重放请求与响应均正常，原 payload 不再回显。"},
		}
		rec := ticketCallbackRequest(t, h, "t-1", `{"auto":true}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp ticketCallbackResponse
		ticketDecode(t, rec, &resp)
		if !resp.OK || !resp.AutoBuilt || resp.Coverage == nil || !resp.Coverage.OK {
			t.Fatalf("retest auto response = %+v", resp)
		}
		if len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("CallbackTicket calls = %d", len(h.retestAPI.callbacks))
		}
		cb := h.retestAPI.callbacks[0].input
		if len(cb.Fields) != 0 || len(cb.TestCases) != 0 || len(cb.EvidenceIDs) != 0 {
			t.Fatalf("retest auto injected initial-ticket content: fields=%v testCases=%v evidenceIds=%v", cb.Fields, cb.TestCases, cb.EvidenceIDs)
		}
		var rt map[string]any
		if err := json.Unmarshal(cb.Retest, &rt); err != nil {
			t.Fatalf("retest = %s: %v", cb.Retest, err)
		}
		if rt["result"] != "fixed" || rt["vulnStatus"] != "fixed" || rt["isFixed"] != true {
			t.Fatalf("local verdict mapping = %v", rt)
		}
		if rt["summary"] != "已修复：重放不再触发" {
			t.Fatalf("retest summary = %v", rt["summary"])
		}
		if s, _ := rt["pocCode"].(string); strings.TrimSpace(s) == "" {
			t.Fatalf("local retest evidence not mapped to pocCode: %v", rt)
		}
	})

	t.Run("no local retest and auto requested", func(t *testing.T) {
		h := newTicketHarness(cfg, nil)
		h.api.detail = retestTicketDetail("p1", "v-1", missing...)
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		rec := ticketCallbackRequest(t, h, "t-1", `{"auto":true}`)
		requireTicketError(t, rec, http.StatusConflict, "TICKET_RETEST_NOT_AVAILABLE")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("callbacks = %d, want 0", len(h.retestAPI.callbacks))
		}
	})

	t.Run("retest auto with no mapping", func(t *testing.T) {
		h := newTicketHarness(cfg, nil)
		h.api.detail = retestTicketDetail("p1", "v-1", missing...)
		rec := ticketCallbackRequest(t, h, "t-1", `{"auto":true}`)
		requireTicketError(t, rec, http.StatusConflict, "TICKET_FINDING_NOT_MAPPED")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("callbacks = %d, want 0", len(h.retestAPI.callbacks))
		}
	})

	t.Run("retest ticket without retest and only a summary is gated locally", func(t *testing.T) {
		h := newTicketHarness(cfg, nil)
		h.api.detail = retestTicketDetail("p1", "v-1", missing...)
		rec := ticketCallbackRequest(t, h, "t-1", `{"verificationSummary":"已核实复测结论与全部材料并确认一致"}`)
		body := requireTicketError(t, rec, http.StatusBadRequest, "TICKET_CALLBACK_MISSING")
		if len(body.Missing) != 1 || body.Missing[0].Key != "retestEvidence" {
			t.Fatalf("retest gate missing = %+v", body.Missing)
		}
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("gate-failed retest reached platform: %d", len(h.retestAPI.callbacks))
		}
	})
}

// ============================================================================
// Callback: validation / target errors / platform errors / 401 halt
// ============================================================================

func TestVulnhubTicketCallbackValidationErrors(t *testing.T) {
	cfg := testVulnhubConfig()

	// Preflight failures happen before any remote read/write.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"unknown top key", `{"foo":1}`},
		{"auto wrong type", `{"auto":"yes"}`},
		{"fromFinding wrong type", `{"fromFinding":1}`},
		{"projectId wrong type", `{"projectId":7}`},
		{"ticketId mismatch", `{"ticketId":"other-ticket"}`},
		{"retest not object", `{"retest":["x"]}`},
		{"evidenceIds wrong type", `{"evidenceIds":"e1"}`},
		{"testCases wrong type", `{"testCases":"x"}`},
		{"status content field", `{"fields":{"status":"closed"}}`},
		{"fields not object", `{"fields":[]}`},
		{"not an object", `[]`},
		{"malformed json", `{"fields":`},
	} {
		t.Run("preflight/"+tc.name, func(t *testing.T) {
			h := newTicketHarness(cfg, serverTestView())
			h.api.detail = baseTicketDetail("p1", "vuln", "v-1")
			rec := ticketCallbackRequest(t, h, "t-1", tc.body)
			body := requireTicketError(t, rec, http.StatusBadRequest, "TICKET_CALLBACK_INVALID")
			if body.Error == "" {
				t.Fatalf("empty error message: %s", rec.Body.String())
			}
			if len(h.api.details()) != 0 || len(h.retestAPI.callbacks) != 0 {
				t.Fatalf("preflight failure reached remote: details=%v callbacks=%d", h.api.details(), len(h.retestAPI.callbacks))
			}
		})
	}

	// Target-specific field whitelist is applied after the detail (targetType) is known.
	t.Run("vuln target rejects chain fields after detail", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p1", "vuln", "v-1")
		rec := ticketCallbackRequest(t, h, "t-1", `{"fields":{"name":"chain field"}}`)
		body := requireTicketError(t, rec, http.StatusBadRequest, "TICKET_CALLBACK_INVALID")
		if strings.Join(body.Details.RejectedFields, ",") != "name" {
			t.Fatalf("rejectedFields = %v", body.Details.RejectedFields)
		}
		if len(h.api.details()) != 1 || len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("post-detail validation: details=%v callbacks=%d", h.api.details(), len(h.retestAPI.callbacks))
		}
	})

	t.Run("closed ticket", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		d := baseTicketDetail("p1", "vuln", "v-1")
		d.Status = "closed"
		h.api.detail = d
		rec := ticketCallbackRequest(t, h, "t-1", `{}`)
		requireTicketError(t, rec, http.StatusConflict, "REPORT_TICKET_INVALID_TRANSITION")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("closed ticket callback wrote: %d", len(h.retestAPI.callbacks))
		}
	})

	t.Run("general target unsupported", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p1", "general", "")
		rec := ticketCallbackRequest(t, h, "t-1", `{}`)
		requireTicketError(t, rec, http.StatusConflict, "TICKET_TARGET_UNSUPPORTED")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("general ticket callback wrote: %d", len(h.retestAPI.callbacks))
		}
	})

	t.Run("projectId in body must match the ticket project", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p1", "vuln", "v-1")
		rec := ticketCallbackRequest(t, h, "t-1", `{"projectId":"p2","fields":{"title":"x"}}`)
		requireTicketError(t, rec, http.StatusBadRequest, "TICKET_PROJECT_MISMATCH")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("project mismatch wrote: %d", len(h.retestAPI.callbacks))
		}
	})

	t.Run("ticket outside allowlist is 403 after detail", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p2", "vuln", "v-2")
		rec := ticketCallbackRequest(t, h, "t-1", `{"fields":{"title":"x"}}`)
		requireTicketError(t, rec, http.StatusForbidden, "ARTEX_PROJECT_DENIED")
		if len(h.retestAPI.callbacks) != 0 {
			t.Fatalf("denied ticket callback wrote: %d", len(h.retestAPI.callbacks))
		}
	})

	t.Run("empty ticketId", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		req := httptest.NewRequest(http.MethodPost, "/api/vulnhub/tickets//callback", strings.NewReader(`{}`))
		req.SetPathValue("ticketId", "")
		rec := httptest.NewRecorder()
		(&Server{}).handleVulnhubTicketCallbackPost(rec, req, h.factory(), false)
		requireTicketError(t, rec, http.StatusBadRequest, "TICKET_ID_REQUIRED")
	})
}

func TestVulnhubTicketCallbackPlatformErrorsAnd401Halt(t *testing.T) {
	cfg := testVulnhubConfig()

	t.Run("platform TICKET_CALLBACK_MISSING is passed through with missing/details", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p1", "vuln", "v-1") // no local missing[] → platform decides
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		missing := []vulnhub.Missing{{Key: "retestEvidence", Label: "复测证据", Hint: "fixed 需 fix 证据"}}
		h.retestAPI.callbackErr = &vulnhub.APIError{
			Status: http.StatusBadRequest, Code: "TICKET_CALLBACK_MISSING", Message: "回调验证门缺少必填项",
			Missing: missing, Details: `{"missing":[{"key":"retestEvidence","label":"复测证据","hint":"fixed 需 fix 证据"}]}`,
		}
		rec := ticketCallbackRequest(t, h, "t-1", `{"fields":{"title":"x"}}`)
		body := requireTicketError(t, rec, http.StatusBadRequest, "TICKET_CALLBACK_MISSING")
		if len(body.Missing) != 1 || body.Missing[0].Key != "retestEvidence" || body.Details.Missing[0].Key != "retestEvidence" {
			t.Fatalf("platform missing not preserved: %+v", body)
		}
		if len(h.retestAPI.callbacks) != 1 {
			t.Fatalf("callback calls = %d, want 1", len(h.retestAPI.callbacks))
		}
		ev := ticketEvent(t, h, "ticket_callback_rejected")
		if ev.SubmissionID != 42 || ev.FindingID != 7 {
			t.Fatalf("rejected event attribution = %+v", ev)
		}
	})

	t.Run("platform 409 keeps code and records ticket_callback_failed", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p1", "vuln", "v-1")
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		h.retestAPI.callbackErr = &vulnhub.APIError{Status: http.StatusConflict, Code: "REPORT_TICKET_INVALID_TRANSITION", Message: "ticket closed"}
		rec := ticketCallbackRequest(t, h, "t-1", `{"fields":{"title":"x"}}`)
		requireTicketError(t, rec, http.StatusConflict, "REPORT_TICKET_INVALID_TRANSITION")
		if ticketEvent(t, h, "ticket_callback_failed") == nil {
			t.Fatal("missing ticket_callback_failed event")
		}
	})

	t.Run("401 halts and blocks the next callback", func(t *testing.T) {
		h := newTicketHarness(cfg, serverTestView())
		h.api.detail = baseTicketDetail("p1", "vuln", "v-1")
		seedTicketMapping(h.store, 7, "p1", "v-1", "")
		h.retestAPI.callbackErr = &vulnhub.APIError{Status: http.StatusUnauthorized, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}
		rec := ticketCallbackRequest(t, h, "t-1", `{"fields":{"title":"x"}}`)
		body := requireTicketError(t, rec, http.StatusBadGateway, "ARTEX_KEY_REVOKED")
		if !body.Halted {
			t.Fatalf("401 callback error not halted: %s", rec.Body.String())
		}
		if h.store.halt == nil {
			t.Fatal("401 callback did not persist halt")
		}
		haltEv := ticketEvent(t, h, "ticket_callback_halted")
		if haltEv.SubmissionID != 42 || haltEv.FindingID != 7 {
			t.Fatalf("halted event attribution = %+v", haltEv)
		}
		callsBefore := len(h.retestAPI.callbacks)
		h.retestAPI.callbackErr = nil
		rec2 := ticketCallbackRequest(t, h, "t-1", `{"fields":{"title":"x"}}`)
		body2 := requireTicketError(t, rec2, http.StatusConflict, "VULNHUB_HALTED")
		if !body2.Halted {
			t.Fatalf("halted error missing halted flag: %s", rec2.Body.String())
		}
		if len(h.retestAPI.callbacks) != callsBefore {
			t.Fatalf("halted callback reached the platform: %d -> %d", callsBefore, len(h.retestAPI.callbacks))
		}
	})
}

// ============================================================================
// Factory / routing
// ============================================================================

func TestVulnhubTicketsFactoryUnavailable(t *testing.T) {
	notConfigured := func() (*vulnhubTicketService, error) { return nil, errors.New("VulnHub 未配置") }
	for _, tc := range []struct {
		name string
		call func(w *httptest.ResponseRecorder)
	}{
		{"list", func(w *httptest.ResponseRecorder) {
			req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/tickets", nil)
			(&Server{}).handleVulnhubTicketsList(w, req, notConfigured)
		}},
		{"detail", func(w *httptest.ResponseRecorder) {
			req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/tickets/t-1", nil)
			req.SetPathValue("ticketId", "t-1")
			(&Server{}).handleVulnhubTicketDetail(w, req, notConfigured)
		}},
		{"callback", func(w *httptest.ResponseRecorder) {
			req := httptest.NewRequest(http.MethodPost, "/api/vulnhub/tickets/t-1/callback", strings.NewReader(`{}`))
			req.SetPathValue("ticketId", "t-1")
			(&Server{}).handleVulnhubTicketCallbackPost(w, req, notConfigured, false)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			tc.call(rec)
			body := requireTicketError(t, rec, http.StatusServiceUnavailable, "VULNHUB_NOT_CONFIGURED")
			if body.Error == "" {
				t.Fatal("missing config error message")
			}
		})
	}
}

func TestVulnhubTicketsRoutesRegistered(t *testing.T) {
	s := &Server{}
	mux := http.NewServeMux()
	s.registerVulnhubTickets(mux)

	cases := []struct{ method, path, want string }{
		{http.MethodGet, "/api/vulnhub/tickets", "GET /api/vulnhub/tickets"},
		{http.MethodGet, "/api/vulnhub/tickets/t-1", "GET /api/vulnhub/tickets/{ticketId}"},
		{http.MethodPost, "/api/vulnhub/tickets/t-1/reply", "POST /api/vulnhub/tickets/{ticketId}/reply"},
		{http.MethodPost, "/api/vulnhub/tickets/t-1/callback", "POST /api/vulnhub/tickets/{ticketId}/callback"},
		{http.MethodPost, "/api/vulnhub/tickets/t-1/handle", "POST /api/vulnhub/tickets/{ticketId}/handle"},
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
		{http.MethodDelete, "/api/vulnhub/tickets/t-1"},
		{http.MethodGet, "/api/vulnhub/tickets/t-1/callback"},
		{http.MethodGet, "/api/vulnhub/tickets/t-1/reply"},
		{http.MethodGet, "/api/vulnhub/tickets/t-1/handle"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern != "" {
			t.Errorf("%s %s unexpectedly matched %q", tc.method, tc.path, pattern)
		}
	}
}

// Compile-time guard: the production retester API still exposes CallbackTicket
// (the ticket service calls it through the embedded *vulnhubRetester).
var _ vulnhubRetestAPI = (*vulnhub.Client)(nil)
