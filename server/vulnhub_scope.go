package server

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/guard"
)

// EnvVulnhubScopeRefreshSeconds overrides the project-scope refresh interval
// (integer seconds). The default is 5 minutes.
const EnvVulnhubScopeRefreshSeconds = "ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS"

const vulnhubScopeRefreshDefault = 5 * time.Minute

// EnvVulnhubScopeRequestIntervalMS adds a pause (milliseconds) before every
// project-scope targets/assets page request. Default 250 ms (~4 requests/sec)
// keeps an 18-project initial load from arriving as a >40 req/s burst that
// trips VulnHub/SafeLine "access too fast" human verification (HTTP 468).
// Set to 0 to disable pacing; negative/invalid values fall back to the default.
const EnvVulnhubScopeRequestIntervalMS = "ARTEX_VULNHUB_SCOPE_REQUEST_INTERVAL_MS"

const vulnhubScopeRequestIntervalDefault = 250 * time.Millisecond

// Test seams: production paths use config.LoadVulnhub and the real VulnHub
// client; tests swap these to avoid any network access.
var (
	vulnhubScopeConfig = config.LoadVulnhub
	vulnhubScopeLoad   = loadVulnhubProjectScope
	vulnhubScopeLogf   = log.Printf
)

// loadVulnhubProjectScope builds a VulnHub client from the current config and
// loads the flattened allowed-target list for the configured projects. It is
// the production value of vulnhubScopeLoad.
func loadVulnhubProjectScope(ctx context.Context, projectIDs []string) ([]string, error) {
	cfg, err := vulnhubScopeConfig()
	if err != nil {
		return nil, err
	}
	cli, err := newVulnhubScopeClient(cfg)
	if err != nil {
		return nil, err
	}
	return cli.LoadProjectScope(ctx, projectIDs)
}

func newVulnhubScopeClient(cfg config.Vulnhub) (*vulnhub.Client, error) {
	return vulnhub.New(vulnhub.Options{
		BaseURL: cfg.BaseURL, APIKey: cfg.APIKey, AuthHeader: cfg.AuthHeader,
		Timeout:              time.Duration(cfg.TimeoutSeconds) * time.Second,
		UserAgent:            "artex/" + BuildVersion,
		ScopeRequestInterval: vulnhubScopeRequestInterval(),
		Proxy:                cfg.Proxy,
	})
}

// vulnhubScopeRequestInterval returns the pacing delay for scope page requests.
// Default 250 ms; ARTEX_VULNHUB_SCOPE_REQUEST_INTERVAL_MS overrides it. Zero is
// explicitly allowed to disable pacing; invalid/negative values log and fall
// back to the default.
func vulnhubScopeRequestInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv(EnvVulnhubScopeRequestIntervalMS))
	if raw == "" {
		return vulnhubScopeRequestIntervalDefault
	}
	ms, err := strconv.Atoi(raw)
	if err != nil || ms < 0 {
		vulnhubScopeLogf("[vulnhub-scope] invalid %s=%q; using default %s", EnvVulnhubScopeRequestIntervalMS, raw, vulnhubScopeRequestIntervalDefault)
		return vulnhubScopeRequestIntervalDefault
	}
	return time.Duration(ms) * time.Millisecond
}

// vulnhubScopeRefreshInterval returns the configured scope refresh interval:
// 5 minutes by default, overridable with ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS
// (positive integer seconds). Invalid values log and fall back to the default.
func vulnhubScopeRefreshInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv(EnvVulnhubScopeRefreshSeconds))
	if raw == "" {
		return vulnhubScopeRefreshDefault
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs <= 0 {
		vulnhubScopeLogf("[vulnhub-scope] invalid %s=%q; using default %s", EnvVulnhubScopeRefreshSeconds, raw, vulnhubScopeRefreshDefault)
		return vulnhubScopeRefreshDefault
	}
	return time.Duration(secs) * time.Second
}

// startVulnhubScope installs the M4 project target scope hard guard (RoE) and
// starts its background load/refresh loop. It is non-blocking.
//
// Wiring (server/server.go, at the end of New, after s.wireInterceptReviewer()
// and before `return s`):
//
//	s.startVulnhubScope(s.ctx)
//
// Behavior:
//   - not configured, or vulnhub.scopeGuard=false: log and clear the policy;
//   - configured + enabled: synchronously install an empty (fail-closed) policy
//     so no out-of-scope request can slip through while the first scope load
//     is in flight, then load targets+assets for every vulnhub.projectIds entry
//     and refresh every 5 minutes (ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS can
//     override the interval);
//   - a refresh error keeps the previous policy;
//   - an empty loaded scope keeps an enabled empty policy (fail-closed: every
//     non-local network target is denied).
//
// A malformed config (LoadVulnhub error) is logged and does not install a
// policy, matching "guard only applies when configured".
func (s *Server) startVulnhubScope(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := vulnhubScopeConfig()
	if err != nil {
		vulnhubScopeLogf("[vulnhub-scope] config load failed; scope guard not installed: %v", err)
		return
	}
	if !cfg.Configured() {
		vulnhubScopeLogf("[vulnhub-scope] VulnHub not configured; project scope guard disabled")
		guard.ClearTargetPolicy()
		return
	}
	if !cfg.ScopeGuardEnabled() {
		vulnhubScopeLogf("[vulnhub-scope] disabled (vulnhub.scopeGuard=false or no projectIds); project scope guard off")
		guard.ClearTargetPolicy()
		return
	}
	// Fail closed while the first remote scope load is in flight.
	guard.SetTargetPolicy(guard.NewTargetPolicy(nil))
	if len(cfg.ProjectIDs) == 0 {
		vulnhubScopeLogf("[vulnhub-scope] WARNING scope guard enabled but vulnhub.projectIds is empty; empty allow-list installed (fail-closed: all non-local targets denied)")
		return
	}
	vulnhubScopeLogf("[vulnhub-scope] enabled for %d project(s); loading authorized targets (fail-closed until loaded)", len(cfg.ProjectIDs))
	go s.runVulnhubScope(ctx)
}

// runVulnhubScope is the blocking scope supervisor loop. It is launched by
// startVulnhubScope; it may also be wired directly as `go s.runVulnhubScope(s.ctx)`.
// It loads the scope immediately and then refreshes on the configured interval
// until ctx is cancelled.
func (s *Server) runVulnhubScope(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, err := vulnhubScopeConfig()
	if err != nil {
		vulnhubScopeLogf("[vulnhub-scope] config load failed; scope guard not running: %v", err)
		return
	}
	if !cfg.Configured() || !cfg.ScopeGuardEnabled() {
		guard.ClearTargetPolicy()
		return
	}
	// When wired directly (not via startVulnhubScope) make sure a failure of the
	// very first load still fails closed instead of leaving the guard disabled.
	if guard.CurrentTargetPolicy() == nil {
		guard.SetTargetPolicy(guard.NewTargetPolicy(nil))
	}
	runVulnhubScopeLoop(ctx, cfg, vulnhubScopeLoad, vulnhubScopeLogf, vulnhubScopeRefreshInterval())
}

// StartVulnhubScope is the exported, non-blocking entry point for callers
// outside package server. It is equivalent to startVulnhubScope.
func (s *Server) StartVulnhubScope(ctx context.Context) { s.startVulnhubScope(ctx) }

// runVulnhubScopeLoop performs the initial scope load and then refreshes on the
// given interval until ctx is done. The loader and logger are injectable so
// tests never touch the network.
//
// Error handling: a failed load leaves the previous policy untouched. If no
// policy was ever installed, an enabled empty (fail-closed) policy is installed
// instead. A successful load with an empty target list installs the empty
// policy and warns (fail-closed).
func runVulnhubScopeLoop(ctx context.Context, cfg config.Vulnhub, load func(context.Context, []string) ([]string, error), logf func(string, ...any), interval time.Duration) {
	if interval <= 0 {
		interval = vulnhubScopeRefreshDefault
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	installed := guard.CurrentTargetPolicy() != nil
	disabled := false
	apply := func() {
		scope, err := load(ctx, cfg.ProjectIDs)
		if err != nil {
			if ctx.Err() != nil {
				return // shutting down: do not log a cancellation as a refresh failure
			}
			// The platform has restricted ARTEX service keys to submission-only:
			// /projects/{id}/targets and /assets now return 403 (or a stale
			// project grant returns ARTEX_PROJECT_DENIED). Remote target scope
			// can no longer be loaded, so fail-closed would block all discovery.
			// Clear the guard and stop the loop instead of retrying a permanent
			// permission error; local task scope / agent safeguards still apply.
			if vulnhub.IsStatus(err, http.StatusForbidden) {
				guard.ClearTargetPolicy()
				installed = false
				disabled = true
				logf("[vulnhub-scope] scope API forbidden (submit-only key or revoked project grant); project scope guard disabled, discovery continues without remote scope: %v", err)
				return
			}
			if !installed {
				guard.SetTargetPolicy(guard.NewTargetPolicy(nil))
				installed = true
				logf("[vulnhub-scope] refresh failed and no previous policy exists; installed empty fail-closed policy: %v", err)
				return
			}
			logf("[vulnhub-scope] refresh failed (keeping previous policy): %v", err)
			return
		}
		policy := guard.NewTargetPolicy(scope)
		guard.SetTargetPolicy(policy)
		installed = true
		if policy.AllowedCount() == 0 {
			logf("[vulnhub-scope] WARNING loaded scope is EMPTY for project(s) %s; empty allow-list installed (fail-closed: all non-local targets denied)",
				strings.Join(cfg.ProjectIDs, ","))
			return
		}
		logf("[vulnhub-scope] installed target policy: %s (raw scope entries=%d, projects=%d)",
			policy.Summary(), len(scope), len(cfg.ProjectIDs))
	}
	apply()
	// A permanent permission denial cleared the policy and returned from apply;
	// stop instead of scheduling more doomed refreshes.
	if disabled {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			apply()
		}
	}
}
