package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// VulnhubVersion is the ARTEX client version reported to the VulnHub ARTEX
// center by the heartbeat loop (POST /artex/heartbeat → body.version).
//
// cmd/artex injects the build version into BuildVersion. When VulnhubVersion is
// left at its "dev" default the heartbeat reports BuildVersion instead, so the
// existing injection is enough; set VulnhubVersion explicitly to report a
// different string (e.g. "fh-artex/0.3.43").
var VulnhubVersion = "dev"

const (
	// EnvVulnhubHeartbeatSeconds overrides the heartbeat period, in seconds.
	// The default is 60s; an unparsable or non-positive value falls back to it.
	EnvVulnhubHeartbeatSeconds = "ARTEX_VULNHUB_HEARTBEAT_SECONDS"
	// EnvVulnhubEgressIP optionally reports a fixed egress IP in the heartbeat
	// body. Leave it empty to let the platform record the observed request IP:
	// the platform prefers req.ip and only falls back to body.egressIp.
	EnvVulnhubEgressIP = "ARTEX_VULNHUB_EGRESS_IP"

	defaultVulnhubHeartbeatInterval = 60 * time.Second
	maxVulnhubHeartbeatBackoff      = 10 * time.Minute
	// maxVulnhubHeartbeatChallengeBackoff is the dedicated WAF-challenge cap
	// (P1-2/P1-3): challenges recover quickly once the platform whitelist is
	// fixed, so they never wait the generic 10 minutes.
	maxVulnhubHeartbeatChallengeBackoff = vulnhub.MaxChallengeBackoff
	// vulnhubHeartbeatAlertThreshold fires a notify-channel alert every N
	// consecutive failures (5, 10, 15, ...).
	vulnhubHeartbeatAlertThreshold = 5
	// vulnhubHeartbeatPersistTimeout bounds DB reads/writes made from the loop.
	// They use a context detached from the loop ctx so a concurrent shutdown
	// cannot drop a halt that has to be persisted.
	vulnhubHeartbeatPersistTimeout = 5 * time.Second
)

// vulnhubHeartbeatAPI is the part of *vulnhub.Client the heartbeat loop uses.
type vulnhubHeartbeatAPI interface {
	Heartbeat(ctx context.Context, version, egressIP string) (*vulnhub.HeartbeatResult, error)
}

// vulnhubHeartbeatStore is the persisted-halt subset used by the heartbeat
// loop. *db.DB satisfies it.
type vulnhubHeartbeatStore interface {
	GetVulnhubHalt(ctx context.Context) (*db.VulnhubHalt, error)
	SetVulnhubHalt(ctx context.Context, halt db.VulnhubHalt) error
	ClearVulnhubHalt(ctx context.Context) error
}

// VulnhubHeartbeatStatus is a snapshot of the process-local heartbeat state,
// returned by (*Server).VulnhubHeartbeatStatus for diagnostics (for example a
// status endpoint can embed it). A successful heartbeat clears LastError and
// resets ConsecutiveFailures; Halted reports that the loop stopped on a
// revoked/expired credential and persisted the submit halt.
type VulnhubHeartbeatStatus struct {
	Running             bool      `json:"running"`
	Version             string    `json:"version,omitempty"`
	EgressIP            string    `json:"egress_ip,omitempty"`
	LastAttemptAt       time.Time `json:"last_attempt_at,omitempty"`
	LastSuccessAt       time.Time `json:"last_success_at,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
	LastErrorAt         time.Time `json:"last_error_at,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures"`
	Halted              bool      `json:"halted"`
	ClientID            string    `json:"client_id,omitempty"`
	ClientName          string    `json:"client_name,omitempty"`
	ServerTime          string    `json:"server_time,omitempty"`
	// NextAttemptAt is when the loop will retry after a failure (zero when
	// healthy). BackoffSeconds is the current wait rounded to seconds.
	// FailureClass buckets the last failure: challenge | auth | transport.
	NextAttemptAt  time.Time `json:"next_attempt_at,omitempty"`
	BackoffSeconds int       `json:"backoff_seconds"`
	FailureClass   string    `json:"failure_class,omitempty"`
}

// vulnhubHeartbeatLoopOptions are the injectable dependencies of the loop.
// Production code receives defaults from startVulnhubHeartbeat; tests fake
// api/store and the sleep/clock functions for deterministic runs.
type vulnhubHeartbeatLoopOptions struct {
	interval time.Duration
	version  string
	egressIP string
	keyHash  string
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
	logf     func(format string, args ...any)
	// alert is fired (async) every vulnhubHeartbeatAlertThreshold consecutive
	// failures. nil disables alerting (unit-test default).
	alert func(ctx context.Context, failures int, lastErr error)
}

// vulnhubHeartbeatLoop implements the periodic ARTEX center heartbeat. It is
// independent of Server so unit tests can drive it with fakes and an injected
// sleep function (no real 60s waits, no PostgreSQL, no network).
type vulnhubHeartbeatLoop struct {
	api      vulnhubHeartbeatAPI
	store    vulnhubHeartbeatStore
	interval time.Duration
	version  string
	egressIP string
	keyHash  string
	now      func() time.Time
	sleep    func(context.Context, time.Duration) error
	logf     func(format string, args ...any)
	alert    func(ctx context.Context, failures int, lastErr error)

	mu     sync.Mutex
	status VulnhubHeartbeatStatus
	// retryNow interrupts the current backoff wait (manual "立即重试" /
	// successful connectivity test). Only initialized for production loops
	// (no injected sleep) so deterministic unit tests keep their fake sleep.
	retryNow     chan struct{}
	retryPending bool
}

func newVulnhubHeartbeatLoop(api vulnhubHeartbeatAPI, store vulnhubHeartbeatStore, o vulnhubHeartbeatLoopOptions) *vulnhubHeartbeatLoop {
	interval := o.interval
	if interval <= 0 {
		interval = defaultVulnhubHeartbeatInterval
	}
	now := o.now
	if now == nil {
		now = time.Now
	}
	sleep := o.sleep
	if sleep == nil {
		sleep = sleepVulnhubHeartbeat
	}
	logf := o.logf
	if logf == nil {
		logf = log.Printf
	}
	version := strings.TrimSpace(o.version)
	if version == "" {
		version = vulnhubReportedVersion()
	}
	egressIP := strings.TrimSpace(o.egressIP)
	l := &vulnhubHeartbeatLoop{
		api: api, store: store, interval: interval,
		version: version, egressIP: egressIP, keyHash: o.keyHash,
		now: now, sleep: sleep, logf: logf, alert: o.alert,
		status: VulnhubHeartbeatStatus{Version: version, EgressIP: egressIP},
	}
	if o.sleep == nil {
		l.retryNow = make(chan struct{}, 1)
	}
	return l
}

func sleepVulnhubHeartbeat(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (l *vulnhubHeartbeatLoop) snapshot() VulnhubHeartbeatStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.status
}

func (l *vulnhubHeartbeatLoop) update(fn func(*VulnhubHeartbeatStatus)) {
	l.mu.Lock()
	fn(&l.status)
	l.mu.Unlock()
}

// run blocks until ctx is cancelled or the credential is rejected.
//
// The first heartbeat is sent immediately, before any sleep. After a success
// the next attempt is one interval later; after a transient failure (network,
// 429, 5xx, other non-auth 4xx) the delay doubles from the interval up to
// maxVulnhubHeartbeatBackoff and resets on the next success. A 401 (revoked or
// expired key) persists the submit halt and stops the loop; a 403 (disabled
// client / non-ARTEX key) also stops it without touching the halt.
func (l *vulnhubHeartbeatLoop) run(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	l.update(func(st *VulnhubHeartbeatStatus) { st.Running = true })
	defer l.update(func(st *VulnhubHeartbeatStatus) { st.Running = false })
	for {
		if ctx.Err() != nil {
			return
		}
		stop, wait := l.tick(ctx)
		if stop {
			return
		}
		if wait <= 0 {
			wait = l.interval
		}
		if err := l.waitNext(ctx, wait); err != nil {
			return
		}
	}
}

// waitNext sleeps until the next attempt, interruptible by requestRetry when
// the loop runs with the production timer (retryNow != nil).
func (l *vulnhubHeartbeatLoop) waitNext(ctx context.Context, wait time.Duration) error {
	if l.retryNow == nil {
		return l.sleep(ctx, wait)
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	case <-l.retryNow:
		return nil
	}
}

// requestRetry resets the visible backoff and asks the loop to attempt a
// heartbeat immediately. The next failure (if any) restarts the backoff from
// the base interval instead of continuing the doubled sequence. It returns
// false when the loop is not running.
func (l *vulnhubHeartbeatLoop) requestRetry() bool {
	l.mu.Lock()
	if !l.status.Running {
		l.mu.Unlock()
		return false
	}
	l.retryPending = true
	l.status.NextAttemptAt = l.now()
	l.status.BackoffSeconds = 0
	l.mu.Unlock()
	if l.retryNow != nil {
		select {
		case l.retryNow <- struct{}{}:
		default:
		}
	}
	return true
}

// tick performs exactly one heartbeat attempt and reports whether the loop
// must stop and how long to wait before the next attempt.
func (l *vulnhubHeartbeatLoop) tick(ctx context.Context) (stop bool, wait time.Duration) {
	if ctx == nil {
		ctx = context.Background()
	}
	started := l.now()
	res, err := l.api.Heartbeat(ctx, l.version, l.egressIP)
	if err == nil && res == nil {
		err = errors.New("vulnhub: heartbeat returned an empty response")
	}
	if err == nil {
		first, recovered := l.markSuccess(started, res)
		l.clearStaleHalt(ctx, started)
		switch {
		case first:
			l.logf("[vulnhub] heartbeat registered: clientId=%s clientName=%s serverTime=%s version=%s", res.ClientID, res.ClientName, res.ServerTime, l.version)
		case recovered:
			l.logf("[vulnhub] heartbeat recovered after transient failure")
		}
		return false, l.interval
	}
	if ctx.Err() != nil {
		return true, 0
	}
	failures := l.markFailure(started, err)
	var ae *vulnhub.APIError
	// WAF challenges are transport-class even when they carry a 401/403
	// status: never halt, never stop the loop (v19, P1-2).
	if errors.As(err, &ae) && !vulnhub.IsWAFChallenge(err) {
		if vulnhub.IsRevoked(err) {
			// 401 ARTEX_KEY_REVOKED / ARTEX_KEY_EXPIRED: the credential is
			// unusable. Persist the same global halt the submitter uses and
			// stop; one key rotation or a new key needs a restart so the loop
			// picks the new credential up (startVulnhubHeartbeat reads config).
			l.persistHalt(ctx, ae, started)
			return true, 0
		}
		if ae.Status == http.StatusForbidden {
			l.logf("[vulnhub] heartbeat rejected (HTTP 403): %v — the ARTEX client may be disabled or the key is not an ARTEX service key; heartbeat stopped until configuration is fixed", err)
			return true, 0
		}
	}
	if vulnhub.IsWAFChallenge(err) {
		var ra time.Duration
		if ae != nil {
			ra = ae.RetryAfter
		}
		wait = vulnhubHeartbeatChallengeBackoff(l.interval, failures, ra)
	} else {
		wait = vulnhubHeartbeatBackoff(l.interval, failures)
	}
	if l.consumeRetryPending() {
		// A manual retry resets the backoff growth: the next wait after a
		// failed immediate attempt starts from the base interval again.
		if vulnhub.IsWAFChallenge(err) {
			wait = minDuration(vulnhubHeartbeatChallengeBackoff(l.interval, 1, 0), wait)
		} else {
			wait = minDuration(l.interval, wait)
		}
	}
	nextAt := l.now().Add(wait)
	l.update(func(st *VulnhubHeartbeatStatus) {
		st.NextAttemptAt = nextAt
		st.BackoffSeconds = int(wait / time.Second)
	})
	if l.alert != nil && failures >= vulnhubHeartbeatAlertThreshold && failures%vulnhubHeartbeatAlertThreshold == 0 {
		go l.alert(ctx, failures, err)
	}
	l.logf("[vulnhub] heartbeat attempt %d failed: %v; retrying in %s", failures, err, wait)
	return false, wait
}

func (l *vulnhubHeartbeatLoop) consumeRetryPending() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.retryPending
	l.retryPending = false
	return p
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// markSuccess records a successful heartbeat and clears the previous error.
func (l *vulnhubHeartbeatLoop) markSuccess(at time.Time, res *vulnhub.HeartbeatResult) (first, recovered bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	first = l.status.LastSuccessAt.IsZero()
	recovered = l.status.LastError != "" || l.status.ConsecutiveFailures > 0
	l.status.LastAttemptAt = at
	l.status.LastSuccessAt = at
	l.status.LastError = ""
	l.status.LastErrorAt = time.Time{}
	l.status.ConsecutiveFailures = 0
	l.status.NextAttemptAt = time.Time{}
	l.status.BackoffSeconds = 0
	l.status.FailureClass = ""
	l.retryPending = false
	if res != nil {
		l.status.ClientID = res.ClientID
		l.status.ClientName = res.ClientName
		l.status.ServerTime = res.ServerTime
	}
	return first, recovered
}

// markFailure records a failed attempt and returns the consecutive failure
// count (1-based).
func (l *vulnhubHeartbeatLoop) markFailure(at time.Time, err error) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.status.LastAttemptAt = at
	l.status.LastErrorAt = at
	l.status.LastError = err.Error()
	l.status.ConsecutiveFailures++
	l.status.FailureClass = vulnhub.FailureClassOf(err)
	return l.status.ConsecutiveFailures
}

// persistHalt writes the global submit halt (the exact shape the submit path
// uses: code, message, at and the API-key hash) and marks the status halted.
func (l *vulnhubHeartbeatLoop) persistHalt(ctx context.Context, ae *vulnhub.APIError, at time.Time) {
	code := strings.TrimSpace(ae.Code)
	if code == "" {
		code = "ARTEX_KEY_REVOKED"
	}
	msg := strings.TrimSpace(ae.Message)
	if msg == "" {
		msg = ae.Error()
	}
	halt := db.VulnhubHalt{Code: code, Message: msg, At: at, KeyHash: l.keyHash}
	hctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vulnhubHeartbeatPersistTimeout)
	defer cancel()
	if l.store == nil {
		l.update(func(st *VulnhubHeartbeatStatus) { st.Halted = true })
		l.logf("[vulnhub] heartbeat rejected (HTTP %d %s): %v; no halt store available; heartbeat stopped", ae.Status, code, ae)
		return
	}
	if err := l.store.SetVulnhubHalt(hctx, halt); err != nil {
		// Still surface the auth failure in the status; the log spells out
		// that the halt could not be persisted so an operator can clear/retry.
		l.update(func(st *VulnhubHeartbeatStatus) { st.Halted = true })
		l.logf("[vulnhub] heartbeat rejected (HTTP %d %s): %v; FAILED to persist submit halt: %v; heartbeat stopped", ae.Status, code, ae, err)
		return
	}
	l.update(func(st *VulnhubHeartbeatStatus) { st.Halted = true })
	l.logf("[vulnhub] heartbeat rejected (HTTP %d %s): %v — credential revoked/expired; submit halt persisted and heartbeat stopped. Rotate or reissue the key in VulnHub「API 管理」, update the vulnHub config, then restart ARTEX.", ae.Status, code, ae)
}

// clearStaleHalt removes a persisted halt that predates this successful
// heartbeat (e.g. one left over after the key was rotated). A halt written
// after the attempt started — for example a concurrent submission that saw the
// key revoked — is left alone so a racing heartbeat cannot erase it.
func (l *vulnhubHeartbeatLoop) clearStaleHalt(ctx context.Context, started time.Time) {
	if l.store == nil {
		return
	}
	hctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vulnhubHeartbeatPersistTimeout)
	defer cancel()
	halt, err := l.store.GetVulnhubHalt(hctx)
	if err != nil {
		l.logf("[vulnhub] heartbeat ok; reading halt state failed: %v", err)
		return
	}
	if halt == nil {
		l.update(func(st *VulnhubHeartbeatStatus) { st.Halted = false })
		return
	}
	if !halt.At.IsZero() && halt.At.After(started) {
		l.update(func(st *VulnhubHeartbeatStatus) { st.Halted = true })
		l.logf("[vulnhub] heartbeat ok, but a newer halt (%s at %s) is in place; leaving it for the submit path", halt.Code, halt.At.Format(time.RFC3339))
		return
	}
	if err := l.store.ClearVulnhubHalt(hctx); err != nil {
		l.update(func(st *VulnhubHeartbeatStatus) { st.Halted = true })
		l.logf("[vulnhub] heartbeat ok; clearing stale halt %s failed: %v", halt.Code, err)
		return
	}
	l.update(func(st *VulnhubHeartbeatStatus) { st.Halted = false })
	l.logf("[vulnhub] heartbeat ok; cleared stale halt %s (credential is valid again)", halt.Code)
}

// vulnhubHeartbeatBackoff returns the delay before the next attempt after n
// consecutive failures: interval, 2×interval, 4×interval, … capped at
// maxVulnhubHeartbeatBackoff and never shorter than the configured interval.
func vulnhubHeartbeatBackoff(interval time.Duration, failures int) time.Duration {
	return vulnhubHeartbeatBackoffCapped(interval, failures, maxVulnhubHeartbeatBackoff)
}

// vulnhubHeartbeatBackoffCapped is the doubling sequence with an explicit cap.
func vulnhubHeartbeatBackoffCapped(interval time.Duration, failures int, cap time.Duration) time.Duration {
	if interval <= 0 {
		interval = defaultVulnhubHeartbeatInterval
	}
	if failures < 1 {
		return interval
	}
	d := interval
	for i := 1; i < failures; i++ {
		if d >= cap {
			break
		}
		d *= 2
	}
	if d > cap && interval <= cap {
		d = cap
	}
	return d
}

// vulnhubHeartbeatChallengeBackoff is the dedicated WAF-challenge sequence:
// the doubling backoff capped at 2 minutes, respecting Retry-After but never
// waiting longer than the cap.
func vulnhubHeartbeatChallengeBackoff(interval time.Duration, failures int, retryAfter time.Duration) time.Duration {
	d := vulnhubHeartbeatBackoffCapped(interval, failures, maxVulnhubHeartbeatChallengeBackoff)
	if retryAfter > 0 {
		d = retryAfter
	}
	if d > maxVulnhubHeartbeatChallengeBackoff {
		d = maxVulnhubHeartbeatChallengeBackoff
	}
	if d <= 0 {
		d = interval
	}
	return d
}

// vulnhubHeartbeatInterval resolves the heartbeat period: env
// ARTEX_VULNHUB_HEARTBEAT_SECONDS (a positive integer number of seconds) or
// the 60s default. Invalid values log a warning and fall back to the default.
func vulnhubHeartbeatInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv(EnvVulnhubHeartbeatSeconds))
	if raw == "" {
		return defaultVulnhubHeartbeatInterval
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		log.Printf("[vulnhub] invalid %s=%q (want positive integer seconds); using default %s", EnvVulnhubHeartbeatSeconds, raw, defaultVulnhubHeartbeatInterval)
		return defaultVulnhubHeartbeatInterval
	}
	return time.Duration(n) * time.Second
}

// vulnhubHeartbeatEgressIP returns the optional fixed egress IP sent in the
// heartbeat body. Empty means "not reported": the platform records the
// observed request IP (req.ip) and prefers it over body.egressIp anyway.
func vulnhubHeartbeatEgressIP() string {
	return strings.TrimSpace(os.Getenv(EnvVulnhubEgressIP))
}

// vulnhubReportedVersion returns the version string sent in the heartbeat.
// An explicitly set VulnhubVersion wins; while it is at its "dev" default (or
// empty) the build version injected by cmd/artex into BuildVersion is used.
func vulnhubReportedVersion() string {
	if v := strings.TrimSpace(VulnhubVersion); v != "" && !strings.EqualFold(v, "dev") {
		return v
	}
	if v := strings.TrimSpace(BuildVersion); v != "" {
		return v
	}
	return "dev"
}

var (
	vulnhubHeartbeatLoopsMu sync.Mutex
	vulnhubHeartbeatLoops   = map[*Server]*vulnhubHeartbeatLoop{}
)

// registerVulnhubHeartbeatLoop installs loop as s's heartbeat state. It
// refuses to replace a loop that is still running (double-start guard).
func registerVulnhubHeartbeatLoop(s *Server, loop *vulnhubHeartbeatLoop) bool {
	if s == nil || loop == nil {
		return false
	}
	vulnhubHeartbeatLoopsMu.Lock()
	defer vulnhubHeartbeatLoopsMu.Unlock()
	if cur := vulnhubHeartbeatLoops[s]; cur != nil && cur.snapshot().Running {
		return false
	}
	vulnhubHeartbeatLoops[s] = loop
	return true
}

// VulnhubHeartbeatStatus returns a snapshot of the heartbeat loop state for
// this server, or the zero value when the loop was never started. The returned
// value is a copy: a heartbeat success clears LastError and resets
// ConsecutiveFailures, and clears a stale persisted halt where applicable.
func (s *Server) VulnhubHeartbeatStatus() VulnhubHeartbeatStatus {
	if s == nil {
		return VulnhubHeartbeatStatus{}
	}
	vulnhubHeartbeatLoopsMu.Lock()
	loop := vulnhubHeartbeatLoops[s]
	vulnhubHeartbeatLoopsMu.Unlock()
	if loop == nil {
		return VulnhubHeartbeatStatus{}
	}
	return loop.snapshot()
}

// startVulnhubHeartbeat launches the ARTEX-center heartbeat loop in the
// background. It is a no-op when VulnHub is not configured (baseUrl+apiKey),
// when there is no server context/database (unit-test Server literals), or
// when a heartbeat loop is already running for this server.
//
// Wiring hook for server.New (server/server.go, which this file must not
// edit): add `s.startVulnhubHeartbeat()` right before the final `return s`,
// i.e. after `s.wireInterceptReviewer()`. The call is non-blocking.
func (s *Server) startVulnhubHeartbeat() {
	if s == nil || s.ctx == nil || s.m == nil || s.m.pg == nil {
		return
	}
	cfg, err := config.LoadVulnhub()
	if err != nil {
		log.Printf("[vulnhub] heartbeat not started: %v", err)
		return
	}
	if !cfg.Configured() {
		return
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	cli, err := vulnhub.New(vulnhub.Options{
		BaseURL: cfg.BaseURL, APIKey: cfg.APIKey, AuthHeader: cfg.AuthHeader,
		Timeout: timeout, UserAgent: "artex/" + vulnhubReportedVersion(),
		Proxy: cfg.Proxy,
	})
	if err != nil {
		log.Printf("[vulnhub] heartbeat not started: %v", err)
		return
	}
	loop := newVulnhubHeartbeatLoop(cli, s.m.pg, vulnhubHeartbeatLoopOptions{
		interval: vulnhubHeartbeatInterval(),
		version:  vulnhubReportedVersion(),
		egressIP: vulnhubHeartbeatEgressIP(),
		keyHash:  vulnhubKeyHash(cfg.APIKey),
		logf:     log.Printf,
		alert:    s.vulnhubHeartbeatAlert,
	})
	if !registerVulnhubHeartbeatLoop(s, loop) {
		return
	}
	go loop.run(s.ctx)
}

// VulnhubHeartbeatRetryNow resets the heartbeat backoff and triggers an
// immediate attempt ("立即重试" / a successful connectivity test). It returns
// false when no loop is running (not configured, halted on 401, or stopped on
// 403 — those semantics are unchanged and need a config fix / restart).
func (s *Server) VulnhubHeartbeatRetryNow() bool {
	if s == nil {
		return false
	}
	vulnhubHeartbeatLoopsMu.Lock()
	loop := vulnhubHeartbeatLoops[s]
	vulnhubHeartbeatLoopsMu.Unlock()
	if loop == nil {
		return false
	}
	return loop.requestRetry()
}

// vulnhubHeartbeatAlert pushes a consecutive-failure alert through every
// enabled notify channel (reusing the notify module, same direct-send path as
// the channel test endpoint). Best-effort: a channel failure is logged and
// never affects the heartbeat loop. Called asynchronously by the loop.
func (s *Server) vulnhubHeartbeatAlert(ctx context.Context, failures int, lastErr error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	channels, err := s.m.pg.ListNotificationChannels(actx)
	if err != nil {
		log.Printf("[vulnhub] heartbeat alert: read notify channels failed: %v", err)
		return
	}
	msg := notify.Message{
		Items: []notify.Item{{
			FindingID: 0,
			Name:      "VulnHub 心跳连败告警",
			VulnClass: "峰巢连接",
			Severity:  "high",
			Summary:   fmt.Sprintf("ARTEX → 峰巢心跳已连续失败 %d 次：%v", failures, lastErr),
		}},
		HomeURL: s.notifierBaseURL(s.m.pg),
	}
	for _, ch := range channels {
		if ch == nil || !ch.IsEnabled() {
			continue
		}
		channel, ok := notify.Get(ch.Kind)
		if !ok {
			continue
		}
		var cfg map[string]any
		if len(ch.Config) > 0 {
			_ = json.Unmarshal(ch.Config, &cfg)
		}
		if _, serr := channel.Send(actx, cfg, msg); serr != nil {
			log.Printf("[vulnhub] heartbeat alert via %s failed: %v", ch.Kind, serr)
		}
	}
}
