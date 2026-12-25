package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
)

// v19 (P1-3): heartbeat backoff observability, challenge-class backoff,
// manual retry reset and the consecutive-failure alert threshold.

func TestHeartbeatBackoffSequenceAndCaps(t *testing.T) {
	interval := 60 * time.Second
	want := []time.Duration{60, 120, 240, 480, 600, 600, 600}
	for i, w := range want {
		got := vulnhubHeartbeatBackoff(interval, i+1)
		if got != w*time.Second {
			t.Fatalf("failures=%d backoff=%s want %s", i+1, got, w*time.Second)
		}
	}
	// Challenge class caps at 2 minutes and respects Retry-After within the cap.
	for i := 1; i <= 8; i++ {
		got := vulnhubHeartbeatChallengeBackoff(interval, i, 0)
		if got > 2*time.Minute {
			t.Fatalf("challenge backoff %s exceeds 2min cap (failures=%d)", got, i)
		}
	}
	if got := vulnhubHeartbeatChallengeBackoff(interval, 5, 30*time.Second); got != 30*time.Second {
		t.Fatalf("Retry-After 30s must be respected: %s", got)
	}
	if got := vulnhubHeartbeatChallengeBackoff(interval, 5, 10*time.Minute); got != 2*time.Minute {
		t.Fatalf("Retry-After 10min must clamp to 2min: %s", got)
	}
}

func v19ChallengeError(status int) error {
	return &vulnhub.APIError{Status: status, Code: vulnhub.CodeWAFChallenge, Message: "WAF 人机挑战", Retryable: true}
}

func TestHeartbeatFailureStatusFields(t *testing.T) {
	now := time.Date(2026, 12, 26, 1, 39, 0, 0, time.UTC)
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: errors.New("connection refused")}}}
	l := newVulnhubHeartbeatLoop(api, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: 60 * time.Second,
		now:      func() time.Time { return now },
		sleep:    func(context.Context, time.Duration) error { return nil },
	})
	stop, wait := l.tick(context.Background())
	if stop || wait != 60*time.Second {
		t.Fatalf("first failure: stop=%v wait=%s", stop, wait)
	}
	st := l.snapshot()
	if st.FailureClass != "transport" || st.ConsecutiveFailures != 1 {
		t.Fatalf("status = %+v", st)
	}
	if st.BackoffSeconds != 60 || !st.NextAttemptAt.Equal(now.Add(60*time.Second)) {
		t.Fatalf("next attempt not visible: %+v", st)
	}

	// A challenge failure (even with 403 status) never stops the loop and
	// uses the 2min-capped challenge backoff.
	apiCh := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: v19ChallengeError(http.StatusForbidden)}}}
	lCh := newVulnhubHeartbeatLoop(apiCh, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: 60 * time.Second,
		now:      func() time.Time { return now },
		sleep:    func(context.Context, time.Duration) error { return nil },
	})
	for i := 0; i < 6; i++ {
		stop, wait := lCh.tick(context.Background())
		if stop {
			t.Fatalf("challenge stopped the loop at failure %d", i+1)
		}
		if wait > 2*time.Minute {
			t.Fatalf("challenge wait %s exceeds 2min", wait)
		}
	}
	stCh := lCh.snapshot()
	if stCh.FailureClass != "challenge" || stCh.Halted {
		t.Fatalf("challenge status = %+v", stCh)
	}

	// A real 403 still stops; a real 401 still halts (semantics unchanged).
	api403 := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: &vulnhub.APIError{Status: 403, Message: "disabled"}}}}
	l403 := newVulnhubHeartbeatLoop(api403, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: time.Second, now: func() time.Time { return now },
		sleep: func(context.Context, time.Duration) error { return nil },
	})
	if stop, _ := l403.tick(context.Background()); !stop {
		t.Fatal("real 403 must stop the loop")
	}
	store401 := &fakeHeartbeatStore{}
	api401 := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: &vulnhub.APIError{Status: 401, Code: "ARTEX_KEY_REVOKED", Message: "revoked"}}}}
	l401 := newVulnhubHeartbeatLoop(api401, store401, vulnhubHeartbeatLoopOptions{
		interval: time.Second, now: func() time.Time { return now },
		sleep: func(context.Context, time.Duration) error { return nil },
	})
	if stop, _ := l401.tick(context.Background()); !stop || !l401.snapshot().Halted || store401.haltSnapshot() == nil {
		t.Fatal("real 401 must halt and persist")
	}
	// A 401 challenge page must NOT halt.
	api401ch := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: v19ChallengeError(http.StatusUnauthorized)}}}
	l401ch := newVulnhubHeartbeatLoop(api401ch, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: time.Second, now: func() time.Time { return now },
		sleep: func(context.Context, time.Duration) error { return nil },
	})
	if stop, _ := l401ch.tick(context.Background()); stop || l401ch.snapshot().Halted {
		t.Fatal("401 challenge must not halt")
	}
}

func TestHeartbeatSuccessResetsBackoffFields(t *testing.T) {
	now := time.Date(2026, 12, 26, 1, 39, 0, 0, time.UTC)
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{
		{err: errors.New("connection refused")},
		{res: &vulnhub.HeartbeatResult{OK: true, ClientID: "c1"}},
	}}
	l := newVulnhubHeartbeatLoop(api, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: time.Second, now: func() time.Time { return now },
		sleep: func(context.Context, time.Duration) error { return nil },
	})
	l.tick(context.Background())
	if l.snapshot().BackoffSeconds == 0 {
		t.Fatal("failure should set backoff")
	}
	l.tick(context.Background())
	st := l.snapshot()
	if st.ConsecutiveFailures != 0 || st.BackoffSeconds != 0 || !st.NextAttemptAt.IsZero() || st.FailureClass != "" || st.LastError != "" {
		t.Fatalf("success must reset backoff observability: %+v", st)
	}
}

func TestHeartbeatManualRetryResetsBackoff(t *testing.T) {
	now := time.Date(2026, 12, 26, 1, 39, 0, 0, time.UTC)
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: errors.New("connection refused")}}}
	l := newVulnhubHeartbeatLoop(api, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: 60 * time.Second,
		now:      func() time.Time { return now },
		sleep:    func(context.Context, time.Duration) error { return nil },
	})
	l.update(func(st *VulnhubHeartbeatStatus) { st.Running = true })
	// Build up a doubled backoff.
	for i := 0; i < 4; i++ {
		l.tick(context.Background())
	}
	if l.snapshot().BackoffSeconds != 480 {
		t.Fatalf("backoff = %d, want 480", l.snapshot().BackoffSeconds)
	}
	if !l.requestRetry() {
		t.Fatal("requestRetry on a running loop must succeed")
	}
	st := l.snapshot()
	if st.BackoffSeconds != 0 || !st.NextAttemptAt.Equal(now) {
		t.Fatalf("requestRetry must reset the visible backoff: %+v", st)
	}
	// The next failed attempt restarts from the base interval, not 960s.
	_, wait := l.tick(context.Background())
	if wait != 60*time.Second {
		t.Fatalf("post-retry wait = %s, want base interval 60s", wait)
	}
	// A stopped loop refuses manual retry.
	l.update(func(st *VulnhubHeartbeatStatus) { st.Running = false })
	if l.requestRetry() {
		t.Fatal("requestRetry on a stopped loop must fail")
	}
}

func TestHeartbeatRunImmediateRetryInterruptsBackoff(t *testing.T) {
	// Production loop (real timer wait): a manual retry must interrupt a long
	// backoff and attempt immediately.
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: errors.New("connection refused")}}}
	l := newVulnhubHeartbeatLoop(api, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: 5 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { l.run(ctx); close(done) }()

	deadline := time.Now().Add(2 * time.Second)
	for api.callCount() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if api.callCount() < 1 {
		t.Fatal("first heartbeat attempt never happened")
	}
	start := time.Now()
	if !l.requestRetry() {
		t.Fatal("requestRetry failed")
	}
	deadline = time.Now().Add(2 * time.Second)
	for api.callCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if api.callCount() < 2 {
		t.Fatal("manual retry did not trigger an immediate attempt")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("retry took %s, want immediate (< the 5s backoff)", elapsed)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop on cancel")
	}
}

func TestHeartbeatAlertThreshold(t *testing.T) {
	var mu sync.Mutex
	var alerts []int
	now := time.Date(2026, 12, 26, 1, 39, 0, 0, time.UTC)
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: errors.New("connection refused")}}}
	l := newVulnhubHeartbeatLoop(api, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: time.Second,
		now:      func() time.Time { return now },
		sleep:    func(context.Context, time.Duration) error { return nil },
		alert: func(_ context.Context, failures int, _ error) {
			mu.Lock()
			alerts = append(alerts, failures)
			mu.Unlock()
		},
	})
	for i := 0; i < 10; i++ {
		l.tick(context.Background())
	}
	// Alerts fire asynchronously; give them a moment.
	deadline := time.Now().Add(time.Second)
	for {
		mu.Lock()
		n := len(alerts)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	// Alerts fire asynchronously; order is not guaranteed, content is.
	sort.Ints(alerts)
	if len(alerts) != 2 || alerts[0] != 5 || alerts[1] != 10 {
		t.Fatalf("alerts = %v, want [5 10] (threshold 5, no alert at 4)", alerts)
	}
}

func TestHeartbeatRetryEndpoint(t *testing.T) {
	s := &Server{}
	// No loop registered → 409 with the stable code.
	rec := httptest.NewRecorder()
	s.vulnhubHeartbeatRetry(rec, httptest.NewRequest(http.MethodPost, "/api/vulnhub/heartbeat/retry", nil))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "VULNHUB_HEARTBEAT_NOT_RUNNING") {
		t.Fatalf("no-loop retry: %d %s", rec.Code, rec.Body.String())
	}

	// A running loop → 200 + heartbeat snapshot, backoff reset.
	api := &fakeHeartbeatAPI{steps: []heartbeatStep{{err: errors.New("down")}}}
	l := newVulnhubHeartbeatLoop(api, &fakeHeartbeatStore{}, vulnhubHeartbeatLoopOptions{
		interval: time.Minute,
		now:      func() time.Time { return time.Date(2026, 12, 26, 1, 39, 0, 0, time.UTC) },
		sleep:    func(context.Context, time.Duration) error { return nil },
	})
	l.update(func(st *VulnhubHeartbeatStatus) { st.Running = true })
	l.tick(context.Background())
	if !registerVulnhubHeartbeatLoop(s, l) {
		t.Fatal("register loop")
	}
	rec = httptest.NewRecorder()
	s.vulnhubHeartbeatRetry(rec, httptest.NewRequest(http.MethodPost, "/api/vulnhub/heartbeat/retry", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("running-loop retry: %d %s", rec.Code, rec.Body.String())
	}
	if l.snapshot().BackoffSeconds != 0 {
		t.Fatal("retry endpoint must reset the backoff")
	}
}
