package vulnhub

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
)

func TestListProjectTargetsPagination(t *testing.T) {
	var mu sync.Mutex
	var gotPages, gotSizes []string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/projects/p1/targets" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("x-api-token") != "vh_artex_secret_value" {
			t.Errorf("missing auth header")
		}
		gotPages = append(gotPages, r.URL.Query().Get("page"))
		gotSizes = append(gotSizes, r.URL.Query().Get("pageSize"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("page") {
		case "1":
			fmt.Fprint(w, `{"projectId":"p1","items":[{"id":"t1","projectId":"p1","kind":"domain","value":"example.com","name":"主站"},{"id":"t2","kind":"ip","value":"10.0.0.1","name":"边界"}],"total":3,"page":1,"pageSize":200}`)
		case "2":
			fmt.Fprint(w, `{"projectId":"p1","items":[{"id":"t3","kind":"cidr","value":"10.0.0.0/24"}],"total":3,"page":2,"pageSize":200}`)
		default:
			t.Errorf("unexpected page query %q", r.URL.Query().Get("page"))
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	targets, err := c.ListProjectTargets(context.Background(), "p1")
	if err != nil {
		t.Fatalf("ListProjectTargets: %v", err)
	}
	if len(targets) != 3 {
		t.Fatalf("targets len = %d, want 3: %+v", len(targets), targets)
	}
	if targets[0].ID != "t1" || targets[0].Kind != "domain" || targets[0].Value != "example.com" || targets[0].Name != "主站" {
		t.Fatalf("target[0] = %+v", targets[0])
	}
	if targets[1].Kind != "ip" || targets[1].Value != "10.0.0.1" {
		t.Fatalf("target[1] = %+v", targets[1])
	}
	if targets[2].ID != "t3" || targets[2].Kind != "cidr" || targets[2].Value != "10.0.0.0/24" {
		t.Fatalf("target[2] = %+v", targets[2])
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotPages) != 2 || gotPages[0] != "1" || gotPages[1] != "2" {
		t.Fatalf("pages queried = %v, want [1 2]", gotPages)
	}
	for _, s := range gotSizes {
		if s != "200" {
			t.Fatalf("pageSize = %q, want 200", s)
		}
	}
}

func TestListAssetsPagination(t *testing.T) {
	var mu sync.Mutex
	var gotPages, gotSizes []string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/projects/p2/assets" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotPages = append(gotPages, r.URL.Query().Get("page"))
		gotSizes = append(gotSizes, r.URL.Query().Get("pageSize"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("page") {
		case "1":
			fmt.Fprint(w, `{"items":[{"id":"a1","projectId":"p2","kind":"domain","value":"api.example.com","name":"API","hostname":"api.example.com","url":"https://api.example.com/v1"},{"id":"a2","kind":"url","value":"https://portal.example.org/login"}],"total":3,"page":1,"pageSize":500}`)
		case "2":
			fmt.Fprint(w, `{"items":[{"id":"a3","kind":"ip","value":"10.20.0.7","hostname":"host1.example.com","name":"host1"}],"total":3,"page":2,"pageSize":500}`)
		default:
			t.Errorf("unexpected page query %q", r.URL.Query().Get("page"))
			w.WriteHeader(http.StatusBadRequest)
		}
	})

	assets, err := c.ListAssets(context.Background(), "p2")
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if len(assets) != 3 {
		t.Fatalf("assets len = %d, want 3: %+v", len(assets), assets)
	}
	if assets[0].ID != "a1" || assets[0].Kind != "domain" || assets[0].Value != "api.example.com" || assets[0].Name != "API" || assets[0].Hostname != "api.example.com" || assets[0].URL != "https://api.example.com/v1" {
		t.Fatalf("asset[0] = %+v", assets[0])
	}
	if assets[2].ID != "a3" || assets[2].Kind != "ip" || assets[2].Value != "10.20.0.7" || assets[2].Hostname != "host1.example.com" {
		t.Fatalf("asset[2] = %+v", assets[2])
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotPages) != 2 || gotPages[0] != "1" || gotPages[1] != "2" {
		t.Fatalf("pages queried = %v, want [1 2]", gotPages)
	}
	for _, s := range gotSizes {
		if s != "500" {
			t.Fatalf("pageSize = %q, want 500", s)
		}
	}
}

func TestLoadProjectScopeFlattensTargetsAndAssets(t *testing.T) {
	calls := map[string]int{}
	var mu sync.Mutex
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls[r.URL.Path+"?page="+r.URL.Query().Get("page")]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/projects/p1/targets":
			if r.URL.Query().Get("pageSize") != "200" {
				t.Errorf("targets pageSize = %q", r.URL.Query().Get("pageSize"))
			}
			if r.URL.Query().Get("page") == "1" {
				fmt.Fprint(w, `{"items":[{"id":"t1","projectId":"p1","kind":"domain","value":"example.com","name":"主站"},{"id":"t2","kind":"system","value":"Legacy system","name":"example.com"}],"total":6,"page":1,"pageSize":200}`)
			} else {
				fmt.Fprint(w, `{"items":[{"id":"t3","kind":"ip","value":"10.20.0.5"},{"id":"t4","kind":"cidr","value":"10.20.0.0/16"},{"id":"t5","kind":"org","value":"Acme"},{"id":"t6","kind":"repo","value":"https://git.example.com/acme/repo"}],"total":6,"page":2,"pageSize":200}`)
			}
		case "/api/v1/projects/p1/assets":
			if r.URL.Query().Get("pageSize") != "500" {
				t.Errorf("assets pageSize = %q", r.URL.Query().Get("pageSize"))
			}
			if r.URL.Query().Get("page") == "1" {
				fmt.Fprint(w, `{"items":[{"id":"a1","kind":"domain","value":"api.example.com","name":"API"},{"id":"a2","kind":"url","value":"https://portal.example.org/login"}],"total":4,"page":1,"pageSize":500}`)
			} else {
				fmt.Fprint(w, `{"items":[{"id":"a3","kind":"ip","value":"10.20.0.7","hostname":"host1.example.com","name":"host1"},{"id":"a4","kind":"host","value":"internal.corp","hostname":"host1.example.com","url":"http://10.20.0.8:8080/x","externalUrl":"https://ext.example.com/x"}],"total":4,"page":2,"pageSize":500}`)
			}
		case "/api/v1/projects/p2/targets":
			fmt.Fprint(w, `{"items":[{"id":"t9","kind":"domain","value":"other.example.net"}],"total":1,"page":1,"pageSize":200}`)
		case "/api/v1/projects/p2/assets":
			fmt.Fprint(w, `{"items":[],"total":0,"page":1,"pageSize":500}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	scope, err := c.LoadProjectScope(context.Background(), []string{" p1 ", "p1", "", "p2"})
	if err != nil {
		t.Fatalf("LoadProjectScope: %v", err)
	}
	want := []string{
		"example.com",
		"10.20.0.5",
		"10.20.0.0/16",
		"api.example.com",
		"https://portal.example.org/login",
		"10.20.0.7",
		"host1.example.com",
		"internal.corp",
		"http://10.20.0.8:8080/x",
		"https://ext.example.com/x",
		"other.example.net",
	}
	if len(scope) != len(want) {
		t.Fatalf("scope len = %d, want %d\n got: %#v\nwant: %#v", len(scope), len(want), scope, want)
	}
	for i := range want {
		if scope[i] != want[i] {
			t.Fatalf("scope[%d] = %q, want %q\n got: %#v", i, scope[i], want[i], scope)
		}
	}
	for _, forbidden := range []string{"Legacy system", "Acme", "https://git.example.com/acme/repo", "host1"} {
		for _, got := range scope {
			if got == forbidden {
				t.Fatalf("non-scope value %q leaked into scope: %#v", forbidden, scope)
			}
		}
	}
	// Dedupe: p1 is loaded exactly once even though it was listed twice in projectIDs.
	mu.Lock()
	defer mu.Unlock()
	wantCalls := map[string]int{
		"/api/v1/projects/p1/targets?page=1": 1,
		"/api/v1/projects/p1/targets?page=2": 1,
		"/api/v1/projects/p1/assets?page=1":  1,
		"/api/v1/projects/p1/assets?page=2":  1,
		"/api/v1/projects/p2/targets?page=1": 1,
		"/api/v1/projects/p2/assets?page=1":  1,
	}
	if len(calls) != len(wantCalls) {
		t.Fatalf("requests = %v, want %v", calls, wantCalls)
	}
	for k, n := range wantCalls {
		if calls[k] != n {
			t.Fatalf("call %q = %d, want %d (all=%v)", k, calls[k], n, calls)
		}
	}
}

func TestLoadProjectScopeErrors(t *testing.T) {
	t.Run("targets error aborts", func(t *testing.T) {
		c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/projects/p1/targets" && r.URL.Query().Get("page") == "2" {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"message":"boom"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/api/v1/projects/p1/targets" {
				fmt.Fprint(w, `{"items":[{"id":"t1","kind":"domain","value":"example.com"}],"total":2,"page":1,"pageSize":200}`)
				return
			}
			t.Errorf("unexpected request %s", r.URL.Path)
		})
		scope, err := c.LoadProjectScope(context.Background(), []string{"p1"})
		if err == nil || !strings.Contains(err.Error(), "targets") || !strings.Contains(err.Error(), "page 2") {
			t.Fatalf("err = %v, want page 2 targets error", err)
		}
		if scope != nil {
			t.Fatalf("partial scope must not be returned: %#v", scope)
		}
	})

	t.Run("assets error aborts", func(t *testing.T) {
		c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/projects/p1/targets":
				fmt.Fprint(w, `{"items":[{"id":"t1","kind":"domain","value":"example.com"}],"total":1,"page":1,"pageSize":200}`)
			case "/api/v1/projects/p1/assets":
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"code":"ARTEX_PROJECT_DENIED","message":"no"}`))
			default:
				t.Errorf("unexpected request %s", r.URL.Path)
			}
		})
		scope, err := c.LoadProjectScope(context.Background(), []string{"p1"})
		if err == nil || !strings.Contains(err.Error(), "assets") {
			t.Fatalf("err = %v, want assets error", err)
		}
		if scope != nil {
			t.Fatalf("partial scope must not be returned: %#v", scope)
		}
	})

	t.Run("empty project id does not issue a request", func(t *testing.T) {
		c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			t.Errorf("no HTTP call expected, got %s", r.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		})
		if _, err := c.ListProjectTargets(context.Background(), "  "); err == nil {
			t.Fatal("empty project id should error")
		}
		if _, err := c.ListAssets(context.Background(), ""); err == nil {
			t.Fatal("empty project id should error")
		}
		if scope, err := c.LoadProjectScope(context.Background(), nil); err != nil || len(scope) != 0 {
			t.Fatalf("nil projectIDs: scope=%v err=%v", scope, err)
		}
	})
}

func TestListProjectTargetsStopsOnEmptyPageWithoutTotal(t *testing.T) {
	requests := 0
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		// No total/pageSize: fall back to the short-page heuristic.
		fmt.Fprint(w, `{"items":[{"id":"t1","kind":"domain","value":"example.com"}]}`)
	})
	targets, err := c.ListProjectTargets(context.Background(), "p1")
	if err != nil {
		t.Fatalf("ListProjectTargets: %v", err)
	}
	if len(targets) != 1 || requests != 1 {
		t.Fatalf("targets=%d requests=%d, want 1/1", len(targets), requests)
	}
}

func TestLoadProjectScopeJSONShape(t *testing.T) {
	// Sanity check the wire shapes used by tests: array items with the fields
	// documented for the platform list endpoints.
	var page scopePage[ProjectTarget]
	if err := json.Unmarshal([]byte(`{"items":[{"id":"t1","projectId":"p1","kind":"domain","value":"example.com","name":"n"}],"total":1,"page":1,"pageSize":200}`), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Total != 1 || page.Page != 1 || page.PageSize != 200 {
		t.Fatalf("unexpected page decode: %+v", page)
	}
}
