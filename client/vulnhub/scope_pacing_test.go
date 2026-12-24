package vulnhub

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestScopeRequestIntervalPacesEveryPage(t *testing.T) {
	var mu sync.Mutex
	var slept []time.Duration
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/projects/p1/targets":
			fmt.Fprint(w, `{"items":[{"id":"t1","kind":"domain","value":"a.example.com"}],"total":1,"page":1,"pageSize":200}`)
		case "/api/v1/projects/p1/assets":
			fmt.Fprint(w, `{"items":[{"id":"a1","value":"b.example.com"}],"total":1,"page":1,"pageSize":500}`)
		case "/api/v1/projects/p2/targets":
			fmt.Fprint(w, `{"items":[{"id":"t2","kind":"ip","value":"10.0.0.1"}],"total":1,"page":1,"pageSize":200}`)
		case "/api/v1/projects/p2/assets":
			fmt.Fprint(w, `{"items":[{"id":"a2","value":"10.0.0.2"}],"total":1,"page":1,"pageSize":500}`)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, func(o *Options) {
		o.ScopeRequestInterval = 250 * time.Millisecond
		o.Sleep = func(_ context.Context, d time.Duration) error {
			mu.Lock()
			slept = append(slept, d)
			mu.Unlock()
			return nil
		}
	})

	scope, err := c.LoadProjectScope(context.Background(), []string{"p1", "p2"})
	if err != nil {
		t.Fatalf("LoadProjectScope: %v", err)
	}
	if len(scope) != 4 {
		t.Fatalf("scope = %v, want 4 entries", scope)
	}
	mu.Lock()
	defer mu.Unlock()
	// One targets page + one assets page per project = four paced requests.
	if len(slept) != 4 {
		t.Fatalf("paced %d requests, want 4: %v", len(slept), slept)
	}
	for i, d := range slept {
		if d != 250*time.Millisecond {
			t.Fatalf("sleep[%d] = %s, want 250ms", i, d)
		}
	}
}

func TestScopeRequestIntervalStopsWhenContextCanceled(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request should not be sent after canceled sleep: %s", r.URL.Path)
		w.WriteHeader(http.StatusInternalServerError)
	}, func(o *Options) {
		o.ScopeRequestInterval = time.Hour
		o.Sleep = func(context.Context, time.Duration) error { return context.Canceled }
	})
	_, err := c.LoadProjectScope(context.Background(), []string{"p1"})
	if err == nil || !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("LoadProjectScope error = %v, want context canceled", err)
	}
}
