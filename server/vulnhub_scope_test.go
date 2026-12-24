package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/guard"
)

func scopeTestConfig() config.Vulnhub {
	return config.Vulnhub{
		BaseURL: "https://vh.example/api/v1", APIKey: "vh_test_key",
		ProjectIDs: []string{"p1"}, TimeoutSeconds: 5, AuthHeader: "x-api-token",
	}
}

// scopeTestSwap replaces the server scope seams for one test and restores them
// (plus the global guard policy) afterwards. A nil load keeps the default loader.
func scopeTestSwap(t *testing.T, cfg func() (config.Vulnhub, error), load func(context.Context, []string) ([]string, error)) {
	t.Helper()
	oldCfg, oldLoad, oldLog := vulnhubScopeConfig, vulnhubScopeLoad, vulnhubScopeLogf
	if cfg != nil {
		vulnhubScopeConfig = cfg
	}
	if load != nil {
		vulnhubScopeLoad = load
	}
	vulnhubScopeLogf = func(string, ...any) {}
	t.Cleanup(func() {
		vulnhubScopeConfig, vulnhubScopeLoad, vulnhubScopeLogf = oldCfg, oldLoad, oldLog
		guard.ClearTargetPolicy()
	})
}

func scopeTestWaitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func scopeTestPreToolUse(t *testing.T, g *guard.Guard, tool, input string) (bool, string) {
	t.Helper()
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), tool, []byte(input))
	return blocked, msg
}

func scopeTestStop(t *testing.T, cancel context.CancelFunc, done <-chan struct{}) {
	t.Helper()
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("scope loop did not stop after context cancellation")
	}
}

func TestVulnhubScopeLoopInstallsGuardPolicy(t *testing.T) {
	guard.ClearTargetPolicy()
	t.Cleanup(guard.ClearTargetPolicy)

	cfg := scopeTestConfig()
	load := func(_ context.Context, ids []string) ([]string, error) {
		if len(ids) != 1 || ids[0] != "p1" {
			t.Errorf("loader projectIDs = %v", ids)
		}
		return []string{"example.com", "10.20.0.0/16", "192.168.1.10"}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runVulnhubScopeLoop(ctx, cfg, load, func(string, ...any) {}, time.Hour)
	}()

	scopeTestWaitFor(t, "policy installed", func() bool {
		p := guard.CurrentTargetPolicy()
		return p != nil && p.AllowedCount() == 3
	})
	p := guard.CurrentTargetPolicy()
	if !p.Allows("api.example.com") || !p.Allows("10.20.3.3") || p.Allows("10.21.3.3") || p.Allows("evil.com") {
		t.Fatalf("unexpected policy: %s", p.Summary())
	}

	g := guard.New()
	if blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl -s https://api.example.com/health"}`); blocked {
		t.Fatalf("in-scope domain blocked: %s", msg)
	}
	blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl -s https://evil.com/"}`)
	if !blocked {
		t.Fatal("out-of-scope Bash curl was not blocked")
	}
	for _, want := range []string{"ARTEX_PROJECT_DENIED", "evil.com", "platform scope decision"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("block message missing %q: %q", want, msg)
		}
	}
	if blocked, _ := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl 10.20.3.3"}`); blocked {
		t.Fatal("in-scope IP blocked")
	}
	if blocked, _ := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl 10.21.3.3"}`); !blocked {
		t.Fatal("out-of-scope IP not blocked")
	}
	if blocked, _ := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl http://127.0.0.1:8787/health"}`); blocked {
		t.Fatal("loopback control endpoint must be allowed")
	}
	// MCP raw Host header is covered end-to-end through the Guard hook.
	if blocked, msg := scopeTestPreToolUse(t, g, "mcp__yakit__send_http_request", `{"rawRequest":"GET / HTTP/1.1\r\nHost: evil.com\r\n\r\n"}`); !blocked || !strings.Contains(msg, "evil.com") {
		t.Fatalf("MCP out-of-scope Host not blocked: blocked=%v msg=%q", blocked, msg)
	}

	scopeTestStop(t, cancel, done)
}

func TestVulnhubScopeRefreshErrorKeepsPreviousPolicy(t *testing.T) {
	guard.ClearTargetPolicy()
	t.Cleanup(guard.ClearTargetPolicy)

	cfg := scopeTestConfig()
	var mu sync.Mutex
	calls := 0
	errSeen := make(chan struct{}, 1)
	load := func(_ context.Context, _ []string) ([]string, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			return []string{"example.com"}, nil
		}
		select {
		case errSeen <- struct{}{}:
		default:
		}
		return nil, fmt.Errorf("upstream unavailable")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runVulnhubScopeLoop(ctx, cfg, load, func(string, ...any) {}, 15*time.Millisecond)
	}()

	scopeTestWaitFor(t, "initial policy", func() bool {
		p := guard.CurrentTargetPolicy()
		return p != nil && p.AllowedCount() == 1
	})
	first := guard.CurrentTargetPolicy()
	select {
	case <-errSeen:
	case <-time.After(5 * time.Second):
		t.Fatal("no refresh error observed")
	}
	// Let the failed refresh return and further ticks run.
	time.Sleep(60 * time.Millisecond)
	if got := guard.CurrentTargetPolicy(); got != first {
		t.Fatalf("policy was replaced after a refresh error: first=%p now=%p", first, got)
	}
	if !first.Allows("example.com") || first.Allows("evil.com") {
		t.Fatalf("previous policy no longer intact: %s", first.Summary())
	}
	mu.Lock()
	seen := calls
	mu.Unlock()
	if seen < 2 {
		t.Fatalf("expected a refresh attempt, calls=%d", seen)
	}
	scopeTestStop(t, cancel, done)
}

func TestVulnhubScopeForbiddenDisablesRemoteGuard(t *testing.T) {
	guard.ClearTargetPolicy()
	t.Cleanup(guard.ClearTargetPolicy)
	guard.SetTargetPolicy(guard.NewTargetPolicy([]string{"example.com"}))

	cfg := scopeTestConfig()
	var mu sync.Mutex
	logs := []string{}
	load := func(_ context.Context, _ []string) ([]string, error) {
		return nil, fmt.Errorf("load scope for project p1 targets: %w", &vulnhub.APIError{
			Status:  http.StatusForbidden,
			Message: "ARTEX service key is submission-only: pulling scope is not supported",
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runVulnhubScopeLoop(ctx, cfg, load, func(format string, args ...any) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(format, args...))
			mu.Unlock()
		}, time.Hour)
	}()

	scopeTestWaitFor(t, "403 clears remote scope guard", func() bool {
		return guard.CurrentTargetPolicy() == nil
	})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scope loop kept retrying after a permanent 403 permission denial")
	}
	cancel()
	mu.Lock()
	seen := strings.Join(logs, "\n")
	mu.Unlock()
	if !strings.Contains(seen, "scope API forbidden") {
		t.Fatalf("expected a scope-forbidden log, got: %s", seen)
	}
}

func TestVulnhubScopeEmptyScopeFailsClosed(t *testing.T) {
	guard.ClearTargetPolicy()
	t.Cleanup(guard.ClearTargetPolicy)

	cfg := scopeTestConfig()
	load := func(context.Context, []string) ([]string, error) { return []string{}, nil }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runVulnhubScopeLoop(ctx, cfg, load, func(string, ...any) {}, time.Hour)
	}()

	scopeTestWaitFor(t, "empty policy installed", func() bool {
		p := guard.CurrentTargetPolicy()
		return p != nil && p.AllowedCount() == 0
	})
	g := guard.New()
	if blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl https://example.com/"}`); !blocked || !strings.Contains(msg, "ARTEX_PROJECT_DENIED") {
		t.Fatalf("empty scope must fail closed: blocked=%v msg=%q", blocked, msg)
	}
	if blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl http://127.0.0.1:8787/health"}`); blocked {
		t.Fatalf("local control endpoint must stay allowed: %s", msg)
	}
	if blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"ls -la"}`); blocked {
		t.Fatalf("no-target call must stay allowed: %s", msg)
	}
	scopeTestStop(t, cancel, done)
}

func TestStartVulnhubScopeGatesAndPreinstallsFailClosed(t *testing.T) {
	t.Run("not configured installs nothing and skips loader", func(t *testing.T) {
		guard.SetTargetPolicy(guard.NewTargetPolicy([]string{"stale.example"}))
		var loadCalls int32
		scopeTestSwap(t,
			func() (config.Vulnhub, error) { return config.Vulnhub{}, nil },
			func(context.Context, []string) ([]string, error) {
				atomic.AddInt32(&loadCalls, 1)
				return []string{"example.com"}, nil
			})
		s := &Server{}
		s.startVulnhubScope(context.Background())
		time.Sleep(30 * time.Millisecond)
		if got := atomic.LoadInt32(&loadCalls); got != 0 {
			t.Fatalf("loader called %d times without config", got)
		}
		if guard.CurrentTargetPolicy() != nil {
			t.Fatal("policy should be cleared when VulnHub is not configured")
		}
	})

	t.Run("scopeGuard false disables guard", func(t *testing.T) {
		guard.SetTargetPolicy(guard.NewTargetPolicy([]string{"stale.example"}))
		off := false
		cfg := scopeTestConfig()
		cfg.ScopeGuard = &off
		var loadCalls int32
		scopeTestSwap(t,
			func() (config.Vulnhub, error) { return cfg, nil },
			func(context.Context, []string) ([]string, error) {
				atomic.AddInt32(&loadCalls, 1)
				return []string{"example.com"}, nil
			})
		s := &Server{}
		s.startVulnhubScope(context.Background())
		time.Sleep(30 * time.Millisecond)
		if atomic.LoadInt32(&loadCalls) != 0 {
			t.Fatal("loader called while scope guard is disabled")
		}
		if guard.CurrentTargetPolicy() != nil {
			t.Fatal("scopeGuard=false must clear the policy")
		}
	})

	t.Run("explicit scopeGuard true with no projectIds installs empty fail-closed policy", func(t *testing.T) {
		guard.ClearTargetPolicy()
		on := true
		cfg := scopeTestConfig()
		cfg.ProjectIDs = nil
		cfg.ScopeGuard = &on
		var loadCalls int32
		scopeTestSwap(t,
			func() (config.Vulnhub, error) { return cfg, nil },
			func(context.Context, []string) ([]string, error) {
				atomic.AddInt32(&loadCalls, 1)
				return []string{"example.com"}, nil
			})
		s := &Server{}
		s.startVulnhubScope(context.Background())
		time.Sleep(30 * time.Millisecond)
		if atomic.LoadInt32(&loadCalls) != 0 {
			t.Fatal("loader must not be called with no projectIds")
		}
		p := guard.CurrentTargetPolicy()
		if p == nil || p.AllowedCount() != 0 {
			t.Fatalf("expected enabled empty policy, got %v", p)
		}
		g := guard.New()
		if blocked, _ := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl https://example.com/"}`); !blocked {
			t.Fatal("empty policy must block non-local targets")
		}
	})
}

func TestStartVulnhubScopePreinstallsThenLoads(t *testing.T) {
	guard.ClearTargetPolicy()
	t.Cleanup(guard.ClearTargetPolicy)

	cfg := scopeTestConfig()
	release := make(chan struct{})
	var loadCalls int32
	scopeTestSwap(t,
		func() (config.Vulnhub, error) { return cfg, nil },
		func(ctx context.Context, ids []string) ([]string, error) {
			atomic.AddInt32(&loadCalls, 1)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return []string{"example.com", "10.20.0.0/16"}, nil
		})

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{}
	s.startVulnhubScope(ctx)
	// The synchronous preinstall must already deny non-local targets before the
	// first remote scope load returns.
	p := guard.CurrentTargetPolicy()
	if p == nil || p.AllowedCount() != 0 {
		t.Fatalf("expected fail-closed preinstalled policy, got %v", p)
	}
	g := guard.New()
	if blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl https://example.com/"}`); !blocked {
		t.Fatalf("preloaded fail-closed policy should block before scope is loaded: %s", msg)
	}
	if blocked, _ := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl http://127.0.0.1:8787/"}`); blocked {
		t.Fatal("loopback must remain allowed while loading")
	}
	close(release)
	scopeTestWaitFor(t, "scope loaded after preinstall", func() bool {
		p := guard.CurrentTargetPolicy()
		return p != nil && p.AllowedCount() == 2
	})
	if blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl https://api.example.com/"}`); blocked {
		t.Fatalf("loaded scope did not allow in-scope target: %s", msg)
	}
	if blocked, _ := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl https://evil.com/"}`); !blocked {
		t.Fatal("loaded scope did not block out-of-scope target")
	}
	cancel()
	scopeTestWaitFor(t, "loader called", func() bool { return atomic.LoadInt32(&loadCalls) >= 1 })
	time.Sleep(20 * time.Millisecond)
}

func TestStartVulnhubScopeLoadsThroughRealClient(t *testing.T) {
	guard.ClearTargetPolicy()
	t.Cleanup(guard.ClearTargetPolicy)

	var targetCalls, assetCalls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("x-api-token") != "vh_test_key" {
			t.Errorf("missing auth header on %s", r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/v1/projects/p1/targets":
			atomic.AddInt32(&targetCalls, 1)
			if r.URL.Query().Get("pageSize") != "200" {
				t.Errorf("targets pageSize = %q", r.URL.Query().Get("pageSize"))
			}
			fmt.Fprint(w, `{"items":[{"id":"t1","kind":"domain","value":"example.com"},{"id":"t2","kind":"system","value":"ignored system"}],"total":2,"page":1,"pageSize":200}`)
		case "/api/v1/projects/p1/assets":
			atomic.AddInt32(&assetCalls, 1)
			if r.URL.Query().Get("pageSize") != "500" {
				t.Errorf("assets pageSize = %q", r.URL.Query().Get("pageSize"))
			}
			fmt.Fprint(w, `{"items":[{"id":"a1","kind":"host","value":"api.example.com","hostname":"api.example.com"},{"id":"a2","kind":"ip","value":"10.20.0.5"}],"total":2,"page":1,"pageSize":500}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := scopeTestConfig()
	cfg.BaseURL = srv.URL
	scopeTestSwap(t, func() (config.Vulnhub, error) { return cfg, nil }, nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Server{}
	s.startVulnhubScope(ctx)
	scopeTestWaitFor(t, "scope loaded via real client", func() bool {
		p := guard.CurrentTargetPolicy()
		return p != nil && p.AllowedCount() >= 3
	})
	g := guard.New()
	if blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl https://api.example.com/"}`); blocked {
		t.Fatalf("asset hostname not allowed: %s", msg)
	}
	if blocked, _ := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl https://10.20.0.5/"}`); blocked {
		t.Fatal("asset IP not allowed")
	}
	if blocked, msg := scopeTestPreToolUse(t, g, "Bash", `{"command":"curl https://evil.com/"}`); !blocked || !strings.Contains(msg, "ARTEX_PROJECT_DENIED") {
		t.Fatalf("out-of-scope target not blocked: blocked=%v msg=%q", blocked, msg)
	}
	if atomic.LoadInt32(&targetCalls) == 0 || atomic.LoadInt32(&assetCalls) == 0 {
		t.Fatalf("expected targets+assets calls, got targets=%d assets=%d", targetCalls, assetCalls)
	}
}

func TestRunVulnhubScopeWiresConfig(t *testing.T) {
	guard.ClearTargetPolicy()
	t.Cleanup(guard.ClearTargetPolicy)

	cfg := scopeTestConfig()
	var loadCalls int32
	scopeTestSwap(t,
		func() (config.Vulnhub, error) { return cfg, nil },
		func(context.Context, []string) ([]string, error) {
			atomic.AddInt32(&loadCalls, 1)
			return []string{"example.com"}, nil
		})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s := &Server{}
	go func() { defer close(done); s.runVulnhubScope(ctx) }()
	scopeTestWaitFor(t, "runVulnhubScope loaded policy", func() bool {
		p := guard.CurrentTargetPolicy()
		return p != nil && p.AllowedCount() == 1
	})
	if atomic.LoadInt32(&loadCalls) == 0 {
		t.Fatal("loader was not called")
	}
	scopeTestStop(t, cancel, done)
}

func TestVulnhubScopeRefreshIntervalEnv(t *testing.T) {
	oldLog := vulnhubScopeLogf
	vulnhubScopeLogf = func(string, ...any) {}
	t.Cleanup(func() { vulnhubScopeLogf = oldLog })

	cases := []struct {
		raw  string
		want time.Duration
	}{
		{"", 5 * time.Minute},
		{"7", 7 * time.Second},
		{"300", 5 * time.Minute},
		{"0", 5 * time.Minute},
		{"-5", 5 * time.Minute},
		{"abc", 5 * time.Minute},
	}
	for _, tc := range cases {
		t.Run("value="+tc.raw, func(t *testing.T) {
			t.Setenv(EnvVulnhubScopeRefreshSeconds, tc.raw)
			if got := vulnhubScopeRefreshInterval(); got != tc.want {
				t.Fatalf("interval(%q) = %s, want %s", tc.raw, got, tc.want)
			}
		})
	}
}

func TestVulnhubScopeGuardJSONUnmarshal(t *testing.T) {
	// The new scopeGuard field round-trips through the normal config type.
	var cfg config.Vulnhub
	if err := json.Unmarshal([]byte(`{"baseUrl":"https://vh.example","apiKey":"k","projectIds":["p1"],"scopeGuard":true}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.ScopeGuard == nil || !*cfg.ScopeGuard || !cfg.ScopeGuardEnabled() {
		t.Fatalf("scopeGuard did not unmarshal: %+v", cfg.ScopeGuard)
	}
}
