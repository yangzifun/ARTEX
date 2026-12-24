package vulnhub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestListProjectsPaginationAndQuery(t *testing.T) {
	var mu sync.Mutex
	var pages, sizes []string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/projects" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if got := r.Header.Get("x-api-token"); got != "vh_artex_secret_value" {
			t.Errorf("x-api-token = %q", got)
		}
		if ua := r.Header.Get("User-Agent"); ua == "" {
			t.Error("missing User-Agent")
		}
		page := r.URL.Query().Get("page")
		pages = append(pages, page)
		sizes = append(sizes, r.URL.Query().Get("pageSize"))
		w.Header().Set("Content-Type", "application/json")
		switch page {
		case "1":
			fmt.Fprint(w, `{"items":[{"id":"p1","code":"PJ-000001","name":"Alpha","status":"first_test","projectPhase":"first_test"},{"id":"p2","code":"PJ-000002","name":"Beta","status":"in_progress"}],"total":3,"page":1,"pageSize":100}`)
		case "2":
			fmt.Fprint(w, `{"items":[{"id":"p3","code":"PJ-000003","name":"Gamma","status":"retest"}],"total":3,"page":2,"pageSize":100}`)
		default:
			t.Errorf("unexpected page query %q", page)
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	projects, err := c.ListProjects(context.Background())
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if len(projects) != 3 {
		t.Fatalf("projects len = %d, want 3: %+v", len(projects), projects)
	}
	if projects[0].ID != "p1" || projects[0].Code != "PJ-000001" || projects[0].Name != "Alpha" || projects[0].Status != "first_test" || projects[0].ProjectPhase != "first_test" {
		t.Fatalf("projects[0] = %+v", projects[0])
	}
	if projects[0].Phase() != "first_test" {
		t.Fatalf("projects[0].Phase() = %q, want first_test", projects[0].Phase())
	}
	if projects[1].ID != "p2" || projects[1].Name != "Beta" || projects[1].Status != "in_progress" {
		t.Fatalf("projects[1] = %+v", projects[1])
	}
	// The list endpoint does not carry projectPhase: Phase falls back to status.
	if projects[1].ProjectPhase != "" || projects[1].Phase() != "in_progress" {
		t.Fatalf("projects[1] phase = (%q,%q), want (\"\",in_progress)", projects[1].ProjectPhase, projects[1].Phase())
	}
	if projects[2].ID != "p3" || projects[2].Status != "retest" || projects[2].Phase() != "retest" {
		t.Fatalf("projects[2] = %+v", projects[2])
	}

	mu.Lock()
	defer mu.Unlock()
	if len(pages) != 2 || pages[0] != "1" || pages[1] != "2" {
		t.Fatalf("pages queried = %v, want [1 2]", pages)
	}
	for i, s := range sizes {
		if s != "100" {
			t.Fatalf("page %d pageSize = %q, want 100", i+1, s)
		}
	}
}

func TestListProjectsStopsOnEmptyPage(t *testing.T) {
	// No total: the server returns a full first page (100 rows) and an empty
	// second page. ListProjects must stop there and keep all rows.
	var mu sync.Mutex
	var calls int
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		page := r.URL.Query().Get("page")
		w.Header().Set("Content-Type", "application/json")
		if page == "1" {
			items := make([]Project, 100)
			for i := range items {
				items[i] = Project{ID: "p" + strconv.Itoa(i), Code: "PJ-" + strconv.Itoa(i), Name: "Project " + strconv.Itoa(i), Status: "first_test"}
			}
			_ = json.NewEncoder(w).Encode(projectListPage{Items: items, Total: 0, Page: 1, PageSize: 100})
			return
		}
		if page != "2" {
			t.Errorf("unexpected page %q", page)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, `{"items":[],"total":0,"page":2,"pageSize":100}`)
	})

	projects, err := c.ListProjects(context.Background())
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if len(projects) != 100 {
		t.Fatalf("projects len = %d, want 100", len(projects))
	}
	if projects[0].ID != "p0" || projects[99].ID != "p99" {
		t.Fatalf("unexpected project order: first=%q last=%q", projects[0].ID, projects[99].ID)
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 2 {
		t.Fatalf("HTTP calls = %d, want 2 (full page then empty page)", calls)
	}
}

func TestListProjectsStopsOnShortPageWithoutTotal(t *testing.T) {
	calls := 0
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"items":[{"id":"p1","name":"Alpha"}],"page":1,"pageSize":100}`)
	})
	projects, err := c.ListProjects(context.Background())
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if len(projects) != 1 || projects[0].ID != "p1" {
		t.Fatalf("projects = %+v", projects)
	}
	if calls != 1 {
		t.Fatalf("HTTP calls = %d, want 1 (short page ends listing)", calls)
	}
}

func TestListProjectsPageCap(t *testing.T) {
	var mu sync.Mutex
	var pages []int
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		pages = append(pages, page)
		items := make([]Project, 100)
		for i := range items {
			items[i] = Project{ID: fmt.Sprintf("p%d-%d", page, i)}
		}
		w.Header().Set("Content-Type", "application/json")
		// total omitted and every page full: only the defensive cap stops it.
		_ = json.NewEncoder(w).Encode(projectListPage{Items: items, Page: page, PageSize: 100})
	})
	projects, err := c.ListProjects(context.Background())
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if len(projects) != listProjectsMaxPages*listProjectsPageSize {
		t.Fatalf("projects len = %d, want %d", len(projects), listProjectsMaxPages*listProjectsPageSize)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(pages) != listProjectsMaxPages {
		t.Fatalf("HTTP calls = %d, want %d", len(pages), listProjectsMaxPages)
	}
	for i, p := range pages {
		if p != i+1 {
			t.Fatalf("pages[%d] = %d, want %d", i, p, i+1)
		}
	}
}

func TestListProjectsUpstreamErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		code   string
		msg    string
	}{
		{"unauthorized", http.StatusUnauthorized, `{"code":"ARTEX_KEY_REVOKED","message":"key revoked"}`, "ARTEX_KEY_REVOKED", "key revoked"},
		{"forbidden", http.StatusForbidden, `{"code":"ARTEX_PROJECT_DENIED","message":"not allowed"}`, "ARTEX_PROJECT_DENIED", "not allowed"},
		{"server error", http.StatusBadGateway, `{"message":"upstream exploded"}`, "", "upstream exploded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			})
			projects, err := c.ListProjects(context.Background())
			if err == nil {
				t.Fatalf("ListProjects succeeded with %+v, want error", projects)
			}
			if projects != nil {
				t.Fatalf("projects = %+v, want nil on error", projects)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("list projects page 1")) {
				t.Errorf("error %q does not mention the failing page", err)
			}
			var ae *APIError
			if !errors.As(err, &ae) {
				t.Fatalf("error %T is not *APIError: %v", err, err)
			}
			if ae.Status != tc.status {
				t.Errorf("APIError.Status = %d, want %d", ae.Status, tc.status)
			}
			if ae.Code != tc.code {
				t.Errorf("APIError.Code = %q, want %q", ae.Code, tc.code)
			}
			if ae.Message != tc.msg {
				t.Errorf("APIError.Message = %q, want %q", ae.Message, tc.msg)
			}
			if calls != 1 {
				t.Errorf("HTTP calls = %d, want 1 (non-retryable status)", calls)
			}
		})
	}
}

func TestListProjectsErrorOnLaterPage(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "1" {
			fmt.Fprint(w, `{"items":[{"id":"p1"}],"total":2,"page":1,"pageSize":100}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, `{"code":"FORBIDDEN","message":"denied"}`)
	})
	projects, err := c.ListProjects(context.Background())
	if err == nil || projects != nil {
		t.Fatalf("ListProjects = %+v, %v; want nil, error", projects, err)
	}
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusForbidden {
		t.Fatalf("error = %v (APIError %+v), want 403 APIError", err, ae)
	}
	if !strings.Contains(err.Error(), "list projects page 2") {
		t.Fatalf("error %q does not mention page 2", err)
	}
}
