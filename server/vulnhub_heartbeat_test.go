package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/db"
)

// --- fakes: no PostgreSQL, no network ---

type heartbeatStep struct {
	res *vulnhub.HeartbeatResult
	err error
}

// fakeHeartbeatAPI returns the configured steps in order and repeats the last
// one once the list is exhausted (so "keeps failing" / "keeps succeeding" are
// both easy to express).
type fakeHeartbeatAPI struct {
	mu       sync.Mutex
	steps    []heartbeatStep
	calls    int
	versions []string
	egress   []string
}

func (f *fakeHeartbeatAPI) Heartbeat(_ context.Context, version, egressIP string) (*vulnhub.HeartbeatResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.calls
	f.calls++
	f.versions = append(f.versions, version)
	f.egress = append(f.egress, egressIP)
	step := heartbeatStep{}
	if n := len(f.steps); n > 0 {
		if i < n {
			step = f.steps[i]
		} else {
			step = f.steps[n-1]
		}
	}
	if step.err != nil {
		return nil, step.err
	}
	if step.res != nil {
		cp := *step.res
		return &cp, nil
	}
	return &vulnhub.HeartbeatResult{OK: true, ClientID: "client-1", ClientName: "artex-1", ServerTime: "2026-12-23T10:00:00.000Z"}, nil
}

func (f *fakeHeartbeatAPI) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeHeartbeatAPI) args() (versions, egress []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.versions...), append([]string(nil), f.egress...)
}

type fakeHeartbeatStore struct {
	mu         sync.Mutex
	halt       *db.VulnhubHalt
	getCalls   int
	setCalls   int
	clearCalls int
	lastSet    db.VulnhubHalt
	setErr     error
	clearErr   error
	getErr     error
}

func (f *fakeHeartbeatStore) GetVulnhubHalt(context.Context) (*db.VulnhubHalt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.getCalls++
	if f.getErr != nil {
		return nil, f.getErr
	}
	if f.halt == nil {
		return nil, nil
	}
	cp := *f.halt
	return &cp, nil
}

func (f *fakeHeartbeatStore) SetVulnhubHalt(_ context.Context, halt db.VulnhubHalt) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.setCalls++
	if f.setErr != nil {
		return f.setErr
	}
	f.lastSet = halt
	cp := halt
	f.halt = &cp
	return nil
}

func (f *fakeHeartbeatStore) ClearVulnhubHalt(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.clearCalls++
	if f.clearErr != nil {
		return f.clearErr
	}
	f.halt = nil
	return nil
}

func (f *fakeHeartbeatStore) haltSnapshot() *db.VulnhubHalt {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.halt == nil {
		return nil
	}
	cp := *f.halt
	return &cp
}

func (f *fakeHeartbeatStore) counts() (get, set, clear int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.getCalls, f.setCalls, f.clearCalls
}

var hbTestNow = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func newHeartbeatTestLoop(api vulnhubHeartbeatAPI, store vulnhubHeartbeatStore, interval time.Duration, sleep func(context.Context, time.Duration) error) *vulnhubHeartbeatLoop {
	return newVulnhubHeartbeatLoop(api, store, vulnhubHeartbeatLoopOptions{
		interval: interval,
		version:  "0.3.43-vh-test",
		egressIP: "203.0.113.9",
		keyHash:  "key-hash-1",
		now:      func() time.Time { return hbTestNow },
		sleep:    sleep,
		logf:     func(string, ...any) {},
	})
}

// --- tests ---

func TestVulnhubHeartbeatSendsImmediatelyThenEveryInterval(t *testing.T) {
	api := &fakeHeartbeatAPI{}
	store := &fakeHeartbeatStore{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var sleeps []time.Duration
	loop := newHeartbeatTestLoop(api, store, 30*time.Second, func(_ context.Context, d time.Duration) error {
		if api.callCount() == 0 {
			t.Errorf("sleep called before the first heartbeat")
		}
		sleeps = append(sleeps, d)
		if len(sleeps) == 2 {
			cancel()
			return context.Canceled
		}
		return nil
	})
	loop.run(ctx)

	if got := api.callCount(); got != 2 {
		t.Fatalf("heartbeat calls = %d, want 2 (first immediately + one interval)", got)
	}
	if len(sleeps) != 2 || sleeps[0] != 30*time.Second || sleeps[1] != 30*time.Second {
		t.Fatalf("sleeps = %v, want [30s 30s]", sleeps)
	}
	versions, egress := api.args()
	for i := range versions {
		if versions[i] != "0.3.43-vh-test" || egress[i] != "203.0.113.9" {
			t.Fatalf("heartbeat args[%d] = %q/%q", i, versions[i], egress[i])
		}
	}
	st := loop.snapshot()
	if st.Running {
		t.Fatal("Running = true after run returned")
	}
	if !st.LastAttemptAt.Equal(hbTestNow) || !st.LastSuccessAt.Equal(hbTestNow) {
		t.Fatalf("attempt/success at = %v / %v", st.LastAttemptAt, st.LastSuccessAt)
	}
	if st.LastError != "" || !st.LastErrorAt.IsZero() || st.ConsecutiveFailures != 0 || st.Halted {
		t.Fatalf("success should clear error state: %+v", st)
	}
	if st.ClientID != "client-1" || st.ClientName != "artex-1" || st.ServerTime != "2026-12-23T10:00:00.000Z" {
		t.Fatalf("success should record response identity/time: %+v", st)
	}
	if st.Version != "0.3.43-vh-test" || st.EgressIP != "203.0.113.9" {
		t.Fatalf("status version/egress = %q/%q", st.Version, st.EgressIP)
	}
	if get, set, clear := store.counts(); set != 0 || clear != 0 || get == 0 {
		t.Fatalf("store calls on success: get=%d set=%d clear=%d", get, set, clear)
	}
}

func TestVulnhubHeartbeatAuthRejectionPersistsHaltAndStops(t *testing.T) {
	for _, tc := range []struct {
		name     string
		code     string
		wantCode string
	}{
		{"revoked", "ARTEX_KEY_REVOKED", "ARTEX_KEY_REVOKED"},
		{"expired", "ARTEX_KEY_EXPIRED", "ARTEX_KEY_EXPIRED"},
		{"revoked_empty_code_fallback", "", "ARTEX_KEY_REVOKED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: &vulnhub.APIError{
				Status: http.StatusUnauthorized, Code: tc.code, Message: "credential invalid",
			}}}}
			store := &fakeHeartbeatStore{}
			slept := 0
			loop := newHeartbeatTestLoop(api, store, time.Minute, func(context.Context, time.Duration) error {
				slept++
				return context.Canceled
			})
			loop.run(context.Background())

			if got := api.callCount(); got != 1 {
				t.Fatalf("heartbeat calls = %d, want 1 (loop must stop on 401)", got)
			}
			if slept != 0 {
				t.Fatalf("sleep called %d times after a fatal 401; loop should have stopped", slept)
			}
			get, set, clear := store.counts()
			if set != 1 || clear != 0 || get != 0 {
				t.Fatalf("store calls: get=%d set=%d clear=%d, want get=0 set=1 clear=0", get, set, clear)
			}
			halt := store.haltSnapshot()
			if halt == nil {
				t.Fatal("401 did not persist a submit halt")
			}
			if halt.Code != tc.wantCode || halt.Message != "credential invalid" || halt.KeyHash != "key-hash-1" || !halt.At.Equal(hbTestNow) {
				t.Fatalf("halt = %+v", halt)
			}
			st := loop.snapshot()
			if st.Running || !st.Halted || st.ConsecutiveFailures != 1 {
				t.Fatalf("status after 401 = %+v", st)
			}
			if !st.LastSuccessAt.IsZero() || !st.LastErrorAt.Equal(hbTestNow) {
				t.Fatalf("status times after 401 = %+v", st)
			}
			if !strings.Contains(st.LastError, "401") || (tc.code != "" && !strings.Contains(st.LastError, tc.code)) {
				t.Fatalf("LastError = %q, want HTTP status and code", st.LastError)
			}
		})
	}
}

func TestVulnhubHeartbeatBacksOffThenRecoversAndClearsStaleHalt(t *testing.T) {
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{
		{err: errors.New("dial tcp 203.0.113.1:443: connect: connection refused")},
		{err: &vulnhub.APIError{Status: http.StatusServiceUnavailable, Code: "TEMP", Message: "try later"}},
		{}, // third attempt succeeds
	}}
	store := &fakeHeartbeatStore{halt: &db.VulnhubHalt{
		Code: "ARTEX_KEY_REVOKED", Message: "old key", At: hbTestNow.Add(-time.Hour), KeyHash: "old-key-hash",
	}}
	var sleeps []time.Duration
	loop := newHeartbeatTestLoop(api, store, 10*time.Second, func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		if len(sleeps) == 3 {
			return context.Canceled
		}
		return nil
	})
	loop.run(context.Background())

	if got := api.callCount(); got != 3 {
		t.Fatalf("heartbeat calls = %d, want 3 (network error, 503, success)", got)
	}
	want := []time.Duration{10 * time.Second, 20 * time.Second, 10 * time.Second}
	if len(sleeps) != len(want) {
		t.Fatalf("sleeps = %v, want %v", sleeps, want)
	}
	for i := range want {
		if sleeps[i] != want[i] {
			t.Fatalf("sleeps = %v, want %v (backoff then reset to interval on success)", sleeps, want)
		}
	}
	get, set, clear := store.counts()
	if set != 0 || clear != 1 || get != 1 {
		t.Fatalf("store calls: get=%d set=%d clear=%d, want get=1 set=0 clear=1", get, set, clear)
	}
	if halt := store.haltSnapshot(); halt != nil {
		t.Fatalf("stale halt not cleared after successful heartbeat: %+v", halt)
	}
	st := loop.snapshot()
	if st.LastError != "" || !st.LastErrorAt.IsZero() || st.ConsecutiveFailures != 0 {
		t.Fatalf("success did not clear error state: %+v", st)
	}
	if !st.LastSuccessAt.Equal(hbTestNow) || st.Halted || st.Running || st.ClientID != "client-1" {
		t.Fatalf("status after recovery = %+v", st)
	}
}

func TestVulnhubHeartbeatForbiddenStopsWithoutHalt(t *testing.T) {
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: &vulnhub.APIError{
		Status: http.StatusForbidden, Message: "ARTEX 客户端已停用，请联系管理员在「API 管理」启用",
	}}}}
	store := &fakeHeartbeatStore{}
	slept := 0
	loop := newHeartbeatTestLoop(api, store, time.Minute, func(context.Context, time.Duration) error {
		slept++
		return context.Canceled
	})
	loop.run(context.Background())

	if got := api.callCount(); got != 1 || slept != 0 {
		t.Fatalf("calls=%d slept=%d, want 1/0 (403 must stop the loop)", got, slept)
	}
	if get, set, clear := store.counts(); get != 0 || set != 0 || clear != 0 {
		t.Fatalf("403 must not touch the halt store: get=%d set=%d clear=%d", get, set, clear)
	}
	st := loop.snapshot()
	if st.Halted || st.Running || st.ConsecutiveFailures != 1 || !strings.Contains(st.LastError, "403") {
		t.Fatalf("status after 403 = %+v", st)
	}
}

func TestVulnhubHeartbeatSuccessKeepsNewerHalt(t *testing.T) {
	store := &fakeHeartbeatStore{halt: &db.VulnhubHalt{
		Code: "ARTEX_KEY_REVOKED", Message: "newer halt", At: hbTestNow.Add(time.Second), KeyHash: "key-hash-1",
	}}
	api := &fakeHeartbeatAPI{}
	slept := 0
	loop := newHeartbeatTestLoop(api, store, time.Minute, func(context.Context, time.Duration) error {
		slept++
		return context.Canceled
	})
	loop.run(context.Background())

	if api.callCount() != 1 || slept != 1 {
		t.Fatalf("calls=%d slept=%d, want 1/1", api.callCount(), slept)
	}
	if _, _, clear := store.counts(); clear != 0 {
		t.Fatalf("clear called %d times; a halt newer than the attempt must be left in place", clear)
	}
	if store.haltSnapshot() == nil {
		t.Fatal("successful heartbeat erased a halt written after its attempt started")
	}
	st := loop.snapshot()
	if !st.Halted || st.LastError != "" {
		t.Fatalf("status after success with newer halt = %+v", st)
	}
}

func TestVulnhubHeartbeatServerStatusAndDoubleStartGuard(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	api := &fakeHeartbeatAPI{}
	store := &fakeHeartbeatStore{}
	loop := newHeartbeatTestLoop(api, store, 5*time.Second, sleepVulnhubHeartbeat)
	s := &Server{ctx: ctx}
	if !registerVulnhubHeartbeatLoop(s, loop) {
		t.Fatal("registerVulnhubHeartbeatLoop refused a fresh server")
	}
	done := make(chan struct{})
	go func() {
		loop.run(ctx)
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := s.VulnhubHeartbeatStatus()
		if st.Running && st.ClientID == "client-1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("server status did not reflect the running loop in time: %+v", st)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if registerVulnhubHeartbeatLoop(s, newHeartbeatTestLoop(&fakeHeartbeatAPI{}, &fakeHeartbeatStore{}, 0, nil)) {
		t.Fatal("a second loop was registered while the first was still running")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("heartbeat loop did not stop after context cancellation")
	}
	if st := s.VulnhubHeartbeatStatus(); st.Running {
		t.Fatalf("Running still true after cancellation: %+v", st)
	}
	if got := (&Server{}).VulnhubHeartbeatStatus(); got.Running || got.ClientID != "" {
		t.Fatalf("status for an unstarted server = %+v", got)
	}
	var nilServer *Server
	if got := nilServer.VulnhubHeartbeatStatus(); got.Running {
		t.Fatalf("nil server status = %+v", got)
	}
}

func TestVulnhubHeartbeatStartNoopWithoutServerRuntime(t *testing.T) {
	var nilServer *Server
	nilServer.startVulnhubHeartbeat()
	(&Server{}).startVulnhubHeartbeat()
	s := &Server{ctx: context.Background(), m: &Manager{}}
	s.startVulnhubHeartbeat()
	if st := s.VulnhubHeartbeatStatus(); st.Running || !st.LastSuccessAt.IsZero() || st.Version != "" {
		t.Fatalf("no-op start registered a loop: %+v", st)
	}
}

func TestVulnhubHeartbeatEnvAndVersionHelpers(t *testing.T) {
	if EnvVulnhubHeartbeatSeconds != "ARTEX_VULNHUB_HEARTBEAT_SECONDS" {
		t.Fatalf("EnvVulnhubHeartbeatSeconds = %q", EnvVulnhubHeartbeatSeconds)
	}
	if EnvVulnhubEgressIP != "ARTEX_VULNHUB_EGRESS_IP" {
		t.Fatalf("EnvVulnhubEgressIP = %q", EnvVulnhubEgressIP)
	}

	t.Setenv(EnvVulnhubHeartbeatSeconds, "")
	if got := vulnhubHeartbeatInterval(); got != 60*time.Second {
		t.Fatalf("default interval = %s, want 60s", got)
	}
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{"15", 15 * time.Second},
		{" 7 ", 7 * time.Second},
		{"0", 60 * time.Second},
		{"-5", 60 * time.Second},
		{"abc", 60 * time.Second},
		{"1.5", 60 * time.Second},
	} {
		t.Setenv(EnvVulnhubHeartbeatSeconds, tc.raw)
		if got := vulnhubHeartbeatInterval(); got != tc.want {
			t.Fatalf("interval for %q = %s, want %s", tc.raw, got, tc.want)
		}
	}

	t.Setenv(EnvVulnhubEgressIP, " 203.0.113.7 ")
	if got := vulnhubHeartbeatEgressIP(); got != "203.0.113.7" {
		t.Fatalf("egress IP = %q, want trimmed 203.0.113.7", got)
	}
	t.Setenv(EnvVulnhubEgressIP, "")
	if got := vulnhubHeartbeatEgressIP(); got != "" {
		t.Fatalf("egress IP = %q, want empty", got)
	}

	oldVersion, oldBuild := VulnhubVersion, BuildVersion
	t.Cleanup(func() { VulnhubVersion, BuildVersion = oldVersion, oldBuild })
	for _, tc := range []struct {
		vulnhub, build, want string
	}{
		{"0.3.43-vh", "0.3.43", "0.3.43-vh"},
		{" 0.3.43-vh ", "0.3.43", "0.3.43-vh"},
		{"dev", "0.3.43", "0.3.43"},
		{"", "0.3.43", "0.3.43"},
		{"dev", "dev", "dev"},
		{"dev", "", "dev"},
		{"", "  ", "dev"},
	} {
		VulnhubVersion, BuildVersion = tc.vulnhub, tc.build
		if got := vulnhubReportedVersion(); got != tc.want {
			t.Fatalf("vulnhubReportedVersion with VulnhubVersion=%q BuildVersion=%q = %q, want %q",
				tc.vulnhub, tc.build, got, tc.want)
		}
	}
}

func TestVulnhubHeartbeatBackoff(t *testing.T) {
	for _, tc := range []struct {
		interval time.Duration
		failures int
		want     time.Duration
	}{
		{60 * time.Second, 0, 60 * time.Second},
		{60 * time.Second, 1, 60 * time.Second},
		{60 * time.Second, 2, 120 * time.Second},
		{60 * time.Second, 3, 240 * time.Second},
		{60 * time.Second, 4, 480 * time.Second},
		{60 * time.Second, 5, 600 * time.Second},
		{60 * time.Second, 6, 600 * time.Second},
		{60 * time.Second, 100, 600 * time.Second},
		{5 * time.Second, 1, 5 * time.Second},
		{5 * time.Second, 7, 320 * time.Second},
		{5 * time.Second, 8, 600 * time.Second},
		{20 * time.Minute, 3, 20 * time.Minute},
		{0, 2, 120 * time.Second},
	} {
		if got := vulnhubHeartbeatBackoff(tc.interval, tc.failures); got != tc.want {
			t.Fatalf("backoff(%s, %d) = %s, want %s", tc.interval, tc.failures, got, tc.want)
		}
	}
}

func TestVulnhubHeartbeatHaltStoreErrorStillStops(t *testing.T) {
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: &vulnhub.APIError{
		Status: http.StatusUnauthorized, Code: "ARTEX_KEY_REVOKED", Message: "revoked",
	}}}}
	store := &fakeHeartbeatStore{setErr: errors.New("database unavailable")}
	slept := 0
	loop := newHeartbeatTestLoop(api, store, time.Minute, func(context.Context, time.Duration) error {
		slept++
		return context.Canceled
	})
	loop.run(context.Background())

	if api.callCount() != 1 || slept != 0 {
		t.Fatalf("calls=%d slept=%d, want 1/0", api.callCount(), slept)
	}
	if st := loop.snapshot(); !st.Halted || st.Running {
		t.Fatalf("status on halt-store failure = %+v", st)
	}
}
