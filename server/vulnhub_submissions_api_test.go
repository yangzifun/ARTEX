package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	_ "modernc.org/sqlite"
)

// --- fakes (no PostgreSQL, no network) ---

// fakeVulnhubSubmissionsStore implements vulnhubSubmissionsReader. List mimics
// ListVulnhubSubmissions' project filter and LIMIT so handler behaviour can be
// asserted against a realistic slice; GetFinding is scripted per finding id.
type fakeVulnhubSubmissionsStore struct {
	subs        []*db.VulnhubSubmission
	listErr     error
	listCalls   int
	lastProject string
	lastLimit   int

	findings     map[int64]*db.DBFinding
	findingErrs  map[int64]error
	findingCalls []int64
}

func (f *fakeVulnhubSubmissionsStore) ListVulnhubSubmissions(_ context.Context, projectID string, limit int) ([]*db.VulnhubSubmission, error) {
	f.listCalls++
	f.lastProject = projectID
	f.lastLimit = limit
	if f.listErr != nil {
		return nil, f.listErr
	}
	out := make([]*db.VulnhubSubmission, 0, len(f.subs))
	for _, sub := range f.subs {
		if sub == nil {
			continue
		}
		if projectID != "" && sub.ProjectID != projectID {
			continue
		}
		out = append(out, sub)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (f *fakeVulnhubSubmissionsStore) GetFinding(id int64) (*db.DBFinding, error) {
	f.findingCalls = append(f.findingCalls, id)
	if err := f.findingErrs[id]; err != nil {
		return nil, err
	}
	return f.findings[id], nil
}

// --- helpers ---

type vulnhubSubmissionsTestEnvelope struct {
	OK    bool            `json:"ok"`
	Items json.RawMessage `json:"items"`
	Total int             `json:"total"`
	Error string          `json:"error"`
	Code  string          `json:"code"`
}

func decodeVulnhubSubmissionsEnvelope(t *testing.T, rec *httptest.ResponseRecorder) vulnhubSubmissionsTestEnvelope {
	t.Helper()
	var env vulnhubSubmissionsTestEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode response %q: %v", rec.Body.String(), err)
	}
	return env
}

func decodeVulnhubSubmissionsItems(t *testing.T, raw json.RawMessage) ([]vulnhubSubmissionListItem, []map[string]json.RawMessage) {
	t.Helper()
	var items []vulnhubSubmissionListItem
	if err := json.Unmarshal(raw, &items); err != nil {
		t.Fatalf("decode items: %v (raw=%s)", err, raw)
	}
	var rawItems []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawItems); err != nil {
		t.Fatalf("decode raw items: %v (raw=%s)", err, raw)
	}
	return items, rawItems
}

func serveVulnhubSubmissions(t *testing.T, store vulnhubSubmissionsReader, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	(&Server{}).handleVulnhubSubmissionsList(rec, req, store)
	return rec
}

func vulnhubSubmissionsTestValues(t *testing.T, rawQuery string) url.Values {
	t.Helper()
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		t.Fatalf("parse query %q: %v", rawQuery, err)
	}
	return values
}

func assertNoHeavyVulnhubSubmissionKeys(t *testing.T, rawItems []map[string]json.RawMessage) {
	t.Helper()
	for i, item := range rawItems {
		for _, forbidden := range []string{"gate", "payload", "payload_hash", "receipt"} {
			if _, ok := item[forbidden]; ok {
				t.Errorf("item[%d] leaks heavy field %q", i, forbidden)
			}
		}
	}
}

// --- query parsing ---

func TestVulnhubSubmissionsParseQuery(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    vulnhubSubmissionsQuery
		wantErr bool
	}{
		{name: "empty uses defaults", raw: "", want: vulnhubSubmissionsQuery{Limit: 100}},
		{name: "all params", raw: "findingId=7&projectId=%20p1%20&limit=50", want: vulnhubSubmissionsQuery{FindingID: 7, ProjectID: "p1", Limit: 50}},
		{name: "empty values", raw: "findingId=&projectId=%20%20&limit=", want: vulnhubSubmissionsQuery{Limit: 100}},
		{name: "limit trimmed", raw: "limit=%2042%20", want: vulnhubSubmissionsQuery{Limit: 42}},
		{name: "limit zero clamps to 1", raw: "limit=0", want: vulnhubSubmissionsQuery{Limit: 1}},
		{name: "limit negative clamps to 1", raw: "limit=-25", want: vulnhubSubmissionsQuery{Limit: 1}},
		{name: "limit at max", raw: "limit=500", want: vulnhubSubmissionsQuery{Limit: 500}},
		{name: "limit above max clamps", raw: "limit=501", want: vulnhubSubmissionsQuery{Limit: 500}},
		{name: "limit huge clamps", raw: "limit=1000000", want: vulnhubSubmissionsQuery{Limit: 500}},
		{name: "limit text is bad", raw: "limit=abc", wantErr: true},
		{name: "limit fraction is bad", raw: "limit=10.5", wantErr: true},
		{name: "limit suffix is bad", raw: "limit=10x", wantErr: true},
		{name: "findingId trimmed", raw: "findingId=%207%20", want: vulnhubSubmissionsQuery{FindingID: 7, Limit: 100}},
		{name: "findingId zero is bad", raw: "findingId=0", wantErr: true},
		{name: "findingId negative is bad", raw: "findingId=-7", wantErr: true},
		{name: "findingId text is bad", raw: "findingId=abc", wantErr: true},
		{name: "findingId fraction is bad", raw: "findingId=1.5", wantErr: true},
		{name: "projectId trimmed", raw: "projectId=%20proj-a%20", want: vulnhubSubmissionsQuery{ProjectID: "proj-a", Limit: 100}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, errMsg := parseVulnhubSubmissionsQuery(vulnhubSubmissionsTestValues(t, tc.raw))
			if tc.wantErr {
				if errMsg == "" {
					t.Fatalf("parse(%q) accepted invalid query, got %+v", tc.raw, got)
				}
				return
			}
			if errMsg != "" {
				t.Fatalf("parse(%q) error = %q", tc.raw, errMsg)
			}
			if got != tc.want {
				t.Fatalf("parse(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

// --- enrichment + response shape ---

func TestVulnhubSubmissionsListResponseShapeAndEnrichment(t *testing.T) {
	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	submittedAt := base.Add(30 * time.Minute)
	taskID := int64(42)
	store := &fakeVulnhubSubmissionsStore{
		subs: []*db.VulnhubSubmission{
			{
				ID: 11, FindingID: 7, CaseID: 3, ProjectID: "p1", ExternalID: "artex:inst:finding:7",
				PlatformVulnID: "v-1", PlatformCode: "R-01", State: db.VulnhubStateSubmitted,
				Verification: "evidenced", Gate: json.RawMessage(`{"ok":true}`),
				Payload: json.RawMessage(`{"title":"private payload"}`), PayloadHash: "hash-7",
				Receipt: json.RawMessage(`{"id":"receipt-1"}`), Attempts: 2,
				LastErrorCode: "UPSTREAM", LastError: "upstream timeout",
				SubmittedAt: &submittedAt, CreatedAt: base, UpdatedAt: base.Add(time.Hour),
			},
			{
				ID: 12, FindingID: 8, ProjectID: "p1", ExternalID: "artex:inst:finding:8",
				State: db.VulnhubStateFailed, Attempts: 1, LastErrorCode: "UPSTREAM", LastError: "boom",
				CreatedAt: base.Add(time.Minute), UpdatedAt: base.Add(2 * time.Minute),
			},
			{
				ID: 13, FindingID: 9, ProjectID: "p2", ExternalID: "artex:inst:finding:9",
				State:     db.VulnhubStateBlocked,
				CreatedAt: base.Add(2 * time.Minute), UpdatedAt: base.Add(3 * time.Minute),
			},
			{
				ID: 14, FindingID: 10, ProjectID: "p1", ExternalID: "artex:inst:finding:10",
				State:     db.VulnhubStateSubmitting,
				CreatedAt: base.Add(3 * time.Minute), UpdatedAt: base.Add(4 * time.Minute),
			},
			{
				ID: 15, FindingID: 11, ProjectID: "p2", ExternalID: "artex:inst:finding:11",
				State:     db.VulnhubStateSubmitted,
				CreatedAt: base.Add(4 * time.Minute), UpdatedAt: base.Add(5 * time.Minute),
			},
		},
		findings: map[int64]*db.DBFinding{
			7:  {ID: 7, TaskID: &taskID, Name: "Reflected XSS", VulnClass: "xss", Severity: "high"},
			8:  {ID: 8, TaskID: nil, Name: "", VulnClass: "sqli", Severity: "critical"},
			11: {ID: 11, TaskID: nil, Name: "   ", VulnClass: "ssrf", Severity: "medium"},
		},
		findingErrs: map[int64]error{10: errors.New("finding lookup failed")},
	}

	rec := serveVulnhubSubmissions(t, store, "/api/vulnhub/submissions")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q", ct)
	}
	env := decodeVulnhubSubmissionsEnvelope(t, rec)
	if !env.OK {
		t.Fatalf("ok = false body=%s", rec.Body.String())
	}
	if env.Total != 5 {
		t.Fatalf("total = %d, want 5", env.Total)
	}
	if store.lastProject != "" || store.lastLimit != 100 {
		t.Fatalf("ListVulnhubSubmissions args = (%q, %d), want (\"\", 100)", store.lastProject, store.lastLimit)
	}
	if want := []int64{7, 8, 9, 10, 11}; !reflect.DeepEqual(store.findingCalls, want) {
		t.Fatalf("GetFinding calls = %v, want %v (one lookup per kept item, including errors)", store.findingCalls, want)
	}

	items, rawItems := decodeVulnhubSubmissionsItems(t, env.Items)
	if len(items) != 5 || len(rawItems) != 5 {
		t.Fatalf("items len = %d/%d, want 5", len(items), len(rawItems))
	}
	assertNoHeavyVulnhubSubmissionKeys(t, rawItems)

	// Full row: every documented list field is present and copied faithfully,
	// while the finding enrichment fills the three extra fields.
	full := items[0]
	if full.ID != 11 || full.FindingID != 7 || full.CaseID != 3 || full.ProjectID != "p1" ||
		full.ExternalID != "artex:inst:finding:7" || full.PlatformVulnID != "v-1" ||
		full.PlatformCode != "R-01" || full.State != db.VulnhubStateSubmitted ||
		full.Verification != "evidenced" || full.Attempts != 2 ||
		full.LastErrorCode != "UPSTREAM" || full.LastError != "upstream timeout" ||
		full.SubmittedAt == nil || !full.SubmittedAt.Equal(submittedAt) ||
		!full.CreatedAt.Equal(base) || !full.UpdatedAt.Equal(base.Add(time.Hour)) {
		t.Fatalf("full item = %+v", full)
	}
	if full.FindingName != "Reflected XSS" || full.FindingSeverity != "high" ||
		full.FindingTaskID == nil || *full.FindingTaskID != 42 {
		t.Fatalf("full item enrichment = name %q severity %q task %v", full.FindingName, full.FindingSeverity, full.FindingTaskID)
	}
	for _, key := range []string{
		"id", "finding_id", "case_id", "project_id", "external_id",
		"platform_vuln_id", "platform_code", "state", "verification", "attempts",
		"last_error_code", "last_error", "submitted_at", "created_at", "updated_at",
		"finding_name", "finding_severity", "finding_task_id",
	} {
		if _, ok := rawItems[0][key]; !ok {
			t.Errorf("full item missing key %q", key)
		}
	}

	// Name fallback + nil task id: finding_name falls back to VulnClass and
	// finding_task_id is present as JSON null.
	fallback := items[1]
	if fallback.FindingName != "sqli" || fallback.FindingSeverity != "critical" || fallback.FindingTaskID != nil {
		t.Fatalf("fallback enrichment = %+v (raw=%s)", fallback, rawItems[1]["finding_task_id"])
	}
	if string(rawItems[1]["finding_task_id"]) != "null" {
		t.Fatalf("finding_task_id = %s, want null", rawItems[1]["finding_task_id"])
	}
	for _, key := range []string{"case_id", "platform_vuln_id", "platform_code", "verification", "submitted_at"} {
		if _, ok := rawItems[1][key]; ok {
			t.Errorf("empty optional key %q should be omitted (raw=%s)", key, rawItems[1][key])
		}
	}

	// Missing finding and failed lookup both still return the row, with empty
	// enrichment and a null task id.
	for _, idx := range []int{2, 3} {
		item := items[idx]
		if item.FindingName != "" || item.FindingSeverity != "" || item.FindingTaskID != nil {
			t.Fatalf("items[%d] enrichment = %+v, want empty/nil", idx, item)
		}
		for _, key := range []string{"finding_name", "finding_severity", "finding_task_id"} {
			if _, ok := rawItems[idx][key]; !ok {
				t.Errorf("items[%d] missing enrichment key %q", idx, key)
			}
		}
		if string(rawItems[idx]["finding_task_id"]) != "null" {
			t.Errorf("items[%d] finding_task_id = %s, want null", idx, rawItems[idx]["finding_task_id"])
		}
	}

	// Whitespace-only Name also falls back to VulnClass.
	if items[4].FindingName != "ssrf" || items[4].FindingSeverity != "medium" || items[4].FindingTaskID != nil {
		t.Fatalf("whitespace-name enrichment = %+v", items[4])
	}
}

// --- findingId post-query filter, project pass-through, limit wiring ---

func TestVulnhubSubmissionsListFindingFilter(t *testing.T) {
	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	taskID := int64(42)
	store := &fakeVulnhubSubmissionsStore{
		subs: []*db.VulnhubSubmission{
			{ID: 1, FindingID: 7, ProjectID: "p1", ExternalID: "ext-1", State: db.VulnhubStateSubmitted, CreatedAt: base, UpdatedAt: base.Add(4 * time.Minute)},
			{ID: 2, FindingID: 8, ProjectID: "p1", ExternalID: "ext-2", State: db.VulnhubStateSubmitted, CreatedAt: base, UpdatedAt: base.Add(3 * time.Minute)},
			{ID: 3, FindingID: 7, ProjectID: "p2", ExternalID: "ext-3", State: db.VulnhubStateSubmitted, CreatedAt: base, UpdatedAt: base.Add(2 * time.Minute)},
			{ID: 4, FindingID: 7, ProjectID: "p1", ExternalID: "ext-4", State: db.VulnhubStateBlocked, CreatedAt: base, UpdatedAt: base.Add(time.Minute)},
		},
		findings: map[int64]*db.DBFinding{
			7: {ID: 7, TaskID: &taskID, Name: "Reflected XSS", VulnClass: "xss", Severity: "high"},
			8: {ID: 8, Name: "", VulnClass: "sqli", Severity: "critical"},
		},
	}

	// findingId is applied AFTER ListVulnhubSubmissions; projectId and the
	// clamped limit are passed through to the query.
	rec := serveVulnhubSubmissions(t, store, "/api/vulnhub/submissions?findingId=7&projectId=%20p1%20&limit=9999")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if store.lastProject != "p1" || store.lastLimit != 500 {
		t.Fatalf("ListVulnhubSubmissions args = (%q, %d), want (\"p1\", 500)", store.lastProject, store.lastLimit)
	}
	env := decodeVulnhubSubmissionsEnvelope(t, rec)
	items, rawItems := decodeVulnhubSubmissionsItems(t, env.Items)
	if env.Total != 2 || len(items) != 2 {
		t.Fatalf("total/items = %d/%d, want 2/2 (body=%s)", env.Total, len(items), rec.Body.String())
	}
	if items[0].ID != 1 || items[1].ID != 4 {
		t.Fatalf("filtered ids = [%d, %d], want [1, 4] (order preserved)", items[0].ID, items[1].ID)
	}
	if items[0].FindingName != "Reflected XSS" || items[0].FindingTaskID == nil || *items[0].FindingTaskID != 42 {
		t.Fatalf("filtered enrichment = %+v", items[0])
	}
	// Only kept rows are looked up: the f8 row was dropped before enrichment.
	if want := []int64{7, 7}; !reflect.DeepEqual(store.findingCalls, want) {
		t.Fatalf("GetFinding calls = %v, want %v", store.findingCalls, want)
	}
	assertNoHeavyVulnhubSubmissionKeys(t, rawItems)

	// A filter matching nothing returns items: [] (not null) and total 0.
	emptyStore := &fakeVulnhubSubmissionsStore{
		subs: []*db.VulnhubSubmission{
			{ID: 1, FindingID: 7, ProjectID: "p1", ExternalID: "ext-1", State: db.VulnhubStateSubmitted},
		},
		findings: map[int64]*db.DBFinding{7: {ID: 7, Name: "Reflected XSS", Severity: "high"}},
	}
	rec = serveVulnhubSubmissions(t, emptyStore, "/api/vulnhub/submissions?findingId=999")
	if rec.Code != http.StatusOK {
		t.Fatalf("no-match status = %d body=%s", rec.Code, rec.Body.String())
	}
	env = decodeVulnhubSubmissionsEnvelope(t, rec)
	if strings.TrimSpace(string(env.Items)) != "[]" {
		t.Fatalf("no-match items = %s, want []", env.Items)
	}
	if env.Total != 0 {
		t.Fatalf("no-match total = %d, want 0", env.Total)
	}
	if len(emptyStore.findingCalls) != 0 {
		t.Fatalf("no-match still performed finding lookups: %v", emptyStore.findingCalls)
	}

	// Empty database result also marshals items as [].
	rec = serveVulnhubSubmissions(t, &fakeVulnhubSubmissionsStore{}, "/api/vulnhub/submissions")
	env = decodeVulnhubSubmissionsEnvelope(t, rec)
	if rec.Code != http.StatusOK || strings.TrimSpace(string(env.Items)) != "[]" || env.Total != 0 || !env.OK {
		t.Fatalf("empty response = %d %s", rec.Code, rec.Body.String())
	}
}

func TestVulnhubSubmissionsListLimitWiring(t *testing.T) {
	cases := []struct {
		rawQuery    string
		wantLimit   int
		wantProject string
	}{
		{rawQuery: "", wantLimit: 100},
		{rawQuery: "limit=1", wantLimit: 1},
		{rawQuery: "limit=0", wantLimit: 1},
		{rawQuery: "limit=-5", wantLimit: 1},
		{rawQuery: "limit=500", wantLimit: 500},
		{rawQuery: "limit=501", wantLimit: 500},
		{rawQuery: "limit=999999", wantLimit: 500},
		{rawQuery: "projectId=%20p%202%20", wantLimit: 100, wantProject: "p 2"},
	}
	for _, tc := range cases {
		t.Run(tc.rawQuery, func(t *testing.T) {
			store := &fakeVulnhubSubmissionsStore{}
			target := "/api/vulnhub/submissions"
			if tc.rawQuery != "" {
				target += "?" + tc.rawQuery
			}
			rec := serveVulnhubSubmissions(t, store, target)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			if store.lastLimit != tc.wantLimit {
				t.Fatalf("limit passed to ListVulnhubSubmissions = %d, want %d", store.lastLimit, tc.wantLimit)
			}
			if store.lastProject != tc.wantProject {
				t.Fatalf("projectId passed to ListVulnhubSubmissions = %q, want %q", store.lastProject, tc.wantProject)
			}
		})
	}
}

// --- error mapping ---

func TestVulnhubSubmissionsListBadQuery(t *testing.T) {
	for _, rawQuery := range []string{
		"limit=abc", "limit=1.5", "limit=10x",
		"findingId=0", "findingId=-7", "findingId=abc", "findingId=1.5",
	} {
		t.Run(rawQuery, func(t *testing.T) {
			store := &fakeVulnhubSubmissionsStore{
				subs: []*db.VulnhubSubmission{
					{ID: 1, FindingID: 7, ProjectID: "p1", ExternalID: "ext-1", State: db.VulnhubStateSubmitted},
				},
			}
			rec := serveVulnhubSubmissions(t, store, "/api/vulnhub/submissions?"+rawQuery)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			env := decodeVulnhubSubmissionsEnvelope(t, rec)
			if env.Code != "BAD_QUERY" || env.Error == "" {
				t.Fatalf("error body = %+v, want code BAD_QUERY with a message", env)
			}
			if env.OK || env.Total != 0 || len(env.Items) != 0 {
				t.Fatalf("bad query unexpectedly returned a list: %s", rec.Body.String())
			}
			if store.listCalls != 0 || len(store.findingCalls) != 0 {
				t.Fatalf("bad query reached the store: list=%d findings=%v", store.listCalls, store.findingCalls)
			}
		})
	}
}

func TestVulnhubSubmissionsListDatabaseUnavailable(t *testing.T) {
	for name, s := range map[string]*Server{
		"nil manager": {},
		"nil pg":      {m: &Manager{}},
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.vulnhubSubmissionsList(rec, httptest.NewRequest(http.MethodGet, "/api/vulnhub/submissions", nil))
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			env := decodeVulnhubSubmissionsEnvelope(t, rec)
			if env.Code != "DATABASE_UNAVAILABLE" || env.Error == "" {
				t.Fatalf("error body = %+v, want code DATABASE_UNAVAILABLE with a message", env)
			}
		})
	}

	// The core treats a nil reader the same way.
	rec := serveVulnhubSubmissions(t, nil, "/api/vulnhub/submissions")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil store status = %d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeVulnhubSubmissionsEnvelope(t, rec); env.Code != "DATABASE_UNAVAILABLE" {
		t.Fatalf("nil store code = %q", env.Code)
	}
}

func TestVulnhubSubmissionsListReadFailureDoesNotLeakDetails(t *testing.T) {
	store := &fakeVulnhubSubmissionsStore{
		listErr: errors.New(`pq: password authentication failed for user "artex" password=supersecret DSN=postgres://u:supersecret@db/artex`),
	}
	rec := serveVulnhubSubmissions(t, store, "/api/vulnhub/submissions")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	env := decodeVulnhubSubmissionsEnvelope(t, rec)
	if env.Code != "SUBMISSIONS_READ_FAILED" || env.Error == "" {
		t.Fatalf("error body = %+v, want code SUBMISSIONS_READ_FAILED with a message", env)
	}
	for _, leaked := range []string{"supersecret", "password", "postgres://", "artex@"} {
		if strings.Contains(rec.Body.String(), leaked) {
			t.Errorf("response leaked database error detail %q: %s", leaked, rec.Body.String())
		}
	}
	if store.listCalls != 1 {
		t.Fatalf("list calls = %d, want 1", store.listCalls)
	}
	if len(store.findingCalls) != 0 {
		t.Fatalf("read failure still performed finding lookups: %v", store.findingCalls)
	}
}

// --- routing + JWT middleware ---

func TestVulnhubSubmissionsRouteRegistered(t *testing.T) {
	s := &Server{jwtKey: []byte("vulnhub-submissions-route-test-key")}
	mux := http.NewServeMux()
	s.registerVulnhub(mux)

	for _, path := range []string{
		"/api/vulnhub/submissions",
		"/api/vulnhub/submissions?findingId=7&projectId=p1&limit=20",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if _, pattern := mux.Handler(req); pattern != "GET /api/vulnhub/submissions" {
			t.Fatalf("GET %s matched %q, want GET /api/vulnhub/submissions", path, pattern)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		req := httptest.NewRequest(method, "/api/vulnhub/submissions", nil)
		if _, pattern := mux.Handler(req); pattern != "" {
			t.Errorf("%s /api/vulnhub/submissions unexpectedly matched %q", method, pattern)
		}
	}

	// Pre-existing VulnHub routes stay registered after the new route is added.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/vulnhub/status"},
		{http.MethodPost, "/api/vulnhub/test"},
		{http.MethodPost, "/api/vulnhub/halt/clear"},
		{http.MethodGet, "/api/vulnhub/settings"},
		{http.MethodGet, "/api/vulnhub/projects"},
		{http.MethodGet, "/api/vulnhub/retest/pending"},
		{http.MethodGet, "/api/vulnhub/tickets"},
		{http.MethodGet, "/api/vulnhub/chains"},
		{http.MethodGet, "/api/vulnhub/evidences"},
		{http.MethodGet, "/api/vulnhub/vulns"},
		{http.MethodGet, "/api/exploration/findings/7/vulnhub"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern == "" {
			t.Errorf("%s %s is no longer registered", tc.method, tc.path)
		}
	}

	// Production wraps the mux with requireAuth: unauthenticated calls are
	// rejected before the handler, while a valid JWT reaches it.
	authed := s.requireAuth(mux)
	rec := httptest.NewRecorder()
	authed.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/vulnhub/submissions", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d body=%s, want 401", rec.Code, rec.Body.String())
	}

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/submissions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	authed.ServeHTTP(rec, req)
	// The bare test server has no database; reaching the handler proves auth
	// passed and the route is wired.
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("authenticated status = %d body=%s, want 503 from the handler", rec.Code, rec.Body.String())
	}
	if env := decodeVulnhubSubmissionsEnvelope(t, rec); env.Code != "DATABASE_UNAVAILABLE" {
		t.Fatalf("authenticated error code = %q, want DATABASE_UNAVAILABLE", env.Code)
	}
}

// --- real SQL end-to-end (SQLite backing a real *db.DB; no PostgreSQL needed) ---

func newVulnhubSubmissionsSQLiteDB(t *testing.T) *db.DB {
	t.Helper()
	sqldb, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	sqldb.SetMaxOpenConns(1) // keep the private in-memory database on one conn
	t.Cleanup(func() { _ = sqldb.Close() })
	for _, stmt := range []string{
		`CREATE TABLE tasks (id INTEGER PRIMARY KEY, description TEXT)`,
		`CREATE TABLE findings (
			id INTEGER PRIMARY KEY, task_id INTEGER, node_id INTEGER, vulnclass TEXT NOT NULL,
			name TEXT, severity TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '',
			evidence TEXT NOT NULL DEFAULT '', worker TEXT NOT NULL DEFAULT '',
			asset_ids TEXT NOT NULL DEFAULT '[]', status TEXT, remark TEXT,
			created_at DATETIME NOT NULL, evidence_version INTEGER NOT NULL DEFAULT 0,
			report_evidence_version INTEGER NOT NULL DEFAULT 0, report TEXT,
			report_conversation_id INTEGER)`,
		`CREATE TABLE finding_traffic_bindings (finding_id INTEGER NOT NULL)`,
		`CREATE TABLE vulnhub_submissions (
			id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id INTEGER NOT NULL,
			case_id INTEGER NOT NULL DEFAULT 0, project_id TEXT NOT NULL,
			external_id TEXT NOT NULL, platform_vuln_id TEXT NOT NULL DEFAULT '',
			platform_code TEXT NOT NULL DEFAULT '', state TEXT NOT NULL,
			verification TEXT NOT NULL DEFAULT '', gate TEXT, payload TEXT,
			payload_hash TEXT NOT NULL DEFAULT '', receipt TEXT,
			attempts INTEGER NOT NULL DEFAULT 0, last_error_code TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '', submitted_at DATETIME,
			created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL)`,
	} {
		if _, err := sqldb.Exec(stmt); err != nil {
			t.Fatalf("sqlite schema: %v", err)
		}
	}
	return &db.DB{DB: sqldb}
}

func TestVulnhubSubmissionsListSQLiteEndToEnd(t *testing.T) {
	pg := newVulnhubSubmissionsSQLiteDB(t)
	base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	submittedAt := base.Add(-90 * time.Minute)

	seed := []struct {
		query string
		args  []any
	}{
		{`INSERT INTO tasks(id, description) VALUES(42, 'task 42')`, nil},
		{`INSERT INTO findings(id, task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, status, remark, created_at)
			VALUES(7, 42, NULL, 'xss', 'Reflected XSS', 'high', 'summary', 'evidence', 'worker', '[]', 'pending', '', ?)`, []any{base}},
		{`INSERT INTO findings(id, task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids, status, remark, created_at)
			VALUES(8, NULL, NULL, 'sqli', '', 'critical', 'summary', 'evidence', 'worker', '[]', 'pending', '', ?)`, []any{base}},
		// Submission 1: finding 7 / p1, submitted, heavy blobs populated.
		{`INSERT INTO vulnhub_submissions(finding_id, case_id, project_id, external_id, platform_vuln_id, platform_code, state,
				verification, gate, payload, payload_hash, receipt, attempts, last_error_code, last_error, submitted_at, created_at, updated_at)
			VALUES(7, 3, 'p1', 'ext-7-p1', 'v-7', 'R-07', 'submitted', 'evidenced', '{"gate":"secret"}', '{"payload":"secret"}', 'hash', '{"receipt":"secret"}', 2, '', '', ?, ?, ?)`,
			[]any{submittedAt, base.Add(-2 * time.Hour), base.Add(-1 * time.Hour)}},
		// Submission 2: same finding in a second project.
		{`INSERT INTO vulnhub_submissions(finding_id, project_id, external_id, state, last_error_code, last_error, created_at, updated_at)
			VALUES(7, 'p2', 'ext-7-p2', 'failed', 'UPSTREAM', 'timeout', ?, ?)`,
			[]any{base.Add(-3 * time.Hour), base.Add(-2 * time.Hour)}},
		// Submission 3: finding 8 / p1, blocked, newest updated_at.
		{`INSERT INTO vulnhub_submissions(finding_id, project_id, external_id, state, created_at, updated_at)
			VALUES(8, 'p1', 'ext-8-p1', 'blocked', ?, ?)`,
			[]any{base.Add(-1 * time.Hour), base}},
		// Submission 4: finding 9 was deleted; the mapping survives.
		{`INSERT INTO vulnhub_submissions(finding_id, project_id, external_id, state, created_at, updated_at)
			VALUES(9, 'p1', 'ext-9-p1', 'submitted', ?, ?)`,
			[]any{base.Add(-4 * time.Hour), base.Add(-4 * time.Hour)}},
	}
	for _, stmt := range seed {
		if _, err := pg.Exec(stmt.query, stmt.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	s := &Server{m: &Manager{pg: pg}, jwtKey: []byte("vulnhub-submissions-sqlite-test-key")}
	mux := http.NewServeMux()
	s.registerVulnhub(mux)
	handler := s.requireAuth(mux)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/submissions"+query, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	itemIDs := func(items []vulnhubSubmissionListItem) []int64 {
		ids := make([]int64, 0, len(items))
		for _, item := range items {
			ids = append(ids, item.ID)
		}
		return ids
	}

	// projectId scopes the SQL query; rows come back newest-first, enriched
	// from the real findings table.
	rec := get("?projectId=p1&limit=10")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	env := decodeVulnhubSubmissionsEnvelope(t, rec)
	items, rawItems := decodeVulnhubSubmissionsItems(t, env.Items)
	if env.Total != 3 || len(items) != 3 || !env.OK {
		t.Fatalf("p1 total/items/ok = %d/%d/%v body=%s", env.Total, len(items), env.OK, rec.Body.String())
	}
	if got, want := itemIDs(items), []int64{3, 1, 4}; !reflect.DeepEqual(got, want) {
		t.Fatalf("p1 order = %v, want %v", got, want)
	}
	assertNoHeavyVulnhubSubmissionKeys(t, rawItems)
	body := rec.Body.String()
	for _, leaked := range []string{"secret", `"gate"`, `"payload"`, `"receipt"`, `"payload_hash"`} {
		if strings.Contains(body, leaked) {
			t.Errorf("list response contains %q: %s", leaked, body)
		}
	}

	// Newest row: finding 8 has empty Name -> VulnClass fallback, no task.
	newest := items[0]
	if newest.FindingName != "sqli" || newest.FindingSeverity != "critical" || newest.FindingTaskID != nil {
		t.Fatalf("finding 8 enrichment = %+v", newest)
	}
	// Submitted row: full enrichment + submitted_at.
	submitted := items[1]
	if submitted.FindingName != "Reflected XSS" || submitted.FindingSeverity != "high" ||
		submitted.FindingTaskID == nil || *submitted.FindingTaskID != 42 {
		t.Fatalf("finding 7 enrichment = %+v", submitted)
	}
	if submitted.SubmittedAt == nil || !submitted.SubmittedAt.Equal(submittedAt) {
		t.Fatalf("submitted_at = %v, want %v", submitted.SubmittedAt, submittedAt)
	}
	if submitted.CaseID != 3 || submitted.PlatformVulnID != "v-7" || submitted.PlatformCode != "R-07" ||
		submitted.Verification != "evidenced" || submitted.Attempts != 2 {
		t.Fatalf("submitted row fields = %+v", submitted)
	}
	// Deleted finding: row still listed, enrichment empty/null.
	deleted := items[2]
	if deleted.FindingID != 9 || deleted.FindingName != "" || deleted.FindingSeverity != "" || deleted.FindingTaskID != nil {
		t.Fatalf("deleted-finding row = %+v", deleted)
	}
	if string(rawItems[0]["finding_task_id"]) != "null" || string(rawItems[2]["finding_task_id"]) != "null" {
		t.Fatalf("finding_task_id null encoding: %s / %s", rawItems[0]["finding_task_id"], rawItems[2]["finding_task_id"])
	}

	// findingId filters post-query across all projects (projectId omitted).
	rec = get("?findingId=7")
	env = decodeVulnhubSubmissionsEnvelope(t, rec)
	items, _ = decodeVulnhubSubmissionsItems(t, env.Items)
	if env.Total != 2 || !reflect.DeepEqual(itemIDs(items), []int64{1, 2}) {
		t.Fatalf("findingId=7 result = total %d ids %v (body=%s)", env.Total, itemIDs(items), rec.Body.String())
	}
	if items[1].ProjectID != "p2" || items[1].State != db.VulnhubStateFailed || items[1].LastError != "timeout" {
		t.Fatalf("findingId=7 p2 row = %+v", items[1])
	}

	// findingId + projectId compose; findingId=7 within p1 is row 1 only.
	rec = get("?findingId=7&projectId=p1")
	env = decodeVulnhubSubmissionsEnvelope(t, rec)
	items, _ = decodeVulnhubSubmissionsItems(t, env.Items)
	if env.Total != 1 || !reflect.DeepEqual(itemIDs(items), []int64{1}) {
		t.Fatalf("findingId=7&projectId=p1 result = total %d ids %v", env.Total, itemIDs(items))
	}

	// Filter matching nothing -> [] not null.
	rec = get("?findingId=999")
	env = decodeVulnhubSubmissionsEnvelope(t, rec)
	if strings.TrimSpace(string(env.Items)) != "[]" || env.Total != 0 {
		t.Fatalf("findingId=999 items/total = %s/%d", env.Items, env.Total)
	}

	// No filter: all four rows, newest-first.
	rec = get("")
	env = decodeVulnhubSubmissionsEnvelope(t, rec)
	items, _ = decodeVulnhubSubmissionsItems(t, env.Items)
	if env.Total != 4 || !reflect.DeepEqual(itemIDs(items), []int64{3, 1, 2, 4}) {
		t.Fatalf("unfiltered result = total %d ids %v", env.Total, itemIDs(items))
	}

	// LIMIT applies in SQL and total reflects the returned (filtered) count.
	rec = get("?limit=2")
	env = decodeVulnhubSubmissionsEnvelope(t, rec)
	items, _ = decodeVulnhubSubmissionsItems(t, env.Items)
	if env.Total != 2 || !reflect.DeepEqual(itemIDs(items), []int64{3, 1}) {
		t.Fatalf("limit=2 result = total %d ids %v", env.Total, itemIDs(items))
	}

	// Invalid query against a live DB still maps to 400 BAD_QUERY.
	rec = get("?findingId=0")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("findingId=0 status = %d body=%s", rec.Code, rec.Body.String())
	}
	if env = decodeVulnhubSubmissionsEnvelope(t, rec); env.Code != "BAD_QUERY" {
		t.Fatalf("findingId=0 code = %q", env.Code)
	}
}
