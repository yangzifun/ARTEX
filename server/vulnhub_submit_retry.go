package server

import (
	"context"
	"encoding/json"
	"errors"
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
)

// Automatic retry for VulnHub submissions.
//
// Two layers:
//  1. In-request retry: transient upstream/network errors (429, 408, 5xx,
//     timeouts, truncated/HTML responses) are retried a few times with a short
//     backoff. Validation/auth/permission/gate errors are never retried.
//  2. Background sweeper: submissions left in state=failed by a retryable
//     error are retried later (default every 60s) until they succeed or reach
//     the total-attempt cap. Task↔project bindings, current project
//     authorization, halt state, and per-project sync rules are respected; the
//     binding/soft link is never deleted.

const (
	vulnhubSubmitRetryAttempts    = 3 // total attempts in one submission call
	vulnhubSubmitMaxTotalAttempts = 6 // total attempts before the sweeper gives up
	vulnhubSubmitRetryMinAge      = 15 * time.Second
	vulnhubSubmitRetryIntervalDef = 60 * time.Second
)

const EnvVulnhubRetryIntervalSeconds = "ARTEX_VULNHUB_RETRY_INTERVAL_SECONDS"

var vulnhubSubmitRetryBackoff = []time.Duration{2 * time.Second, 5 * time.Second}

// vulnhubFailedRetryRounds counts background sweeper rounds per submission.
// Failures during evidence upload happen before Attempts is incremented, so
// the attempts column alone cannot bound persistent WAF/permission failures.
var vulnhubFailedRetryRounds sync.Map // submissionID -> int

// vulnhubErrorLooksLikeHTMLChallenge identifies WAF/SafeLine challenge pages
// that are returned as HTML (sometimes with HTTP 403) and therefore surface as
// JSON decode errors or APIErrors with an HTML message. These are transient and
// retryable, unlike a real ARTEX_PROJECT_DENIED 403.
func vulnhubErrorLooksLikeHTMLChallenge(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, hint := range []string{"<!doctype html", "<html", "invalid character '<'", "safeline", "access too fast"} {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}

// vulnhubSubmitRetryable reports whether err is a transient failure that is
// safe to retry. The same externalId is reused on retries (idempotent replay).
func vulnhubSubmitRetryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	// Classified WAF challenges are transport-class: always retryable.
	if vulnhub.IsWAFChallenge(err) {
		return true
	}
	var se *vulnhubSubmitError
	if errors.As(err, &se) {
		if se.Halted {
			return false
		}
		if se.Code == vulnhub.CodeWAFChallenge {
			return true
		}
		// A WAF challenge can surface as HTTP 403 with an HTML body and get
		// labelled ARTEX_PROJECT_DENIED by the generic 403 branch. Detect the
		// challenge page from the underlying error before the non-retryable
		// code allowlist so it is still retried.
		if se.Err != nil && vulnhubErrorLooksLikeHTMLChallenge(se.Err) {
			return true
		}
		// Permanent / local outcomes: retrying cannot help.
		switch se.Code {
		case "LOCAL_GATE_FAILED", "FINDING_NOT_SUBMITTABLE", "FINDING_NOT_FOUND",
			"BAD_FINDING_ID", "VULNHUB_NOT_CONFIGURED", "PROJECT_REQUIRED",
			"PROJECT_TSF_LOCKED", "RETEST_NEW_VULN_FORBIDDEN", "ARTEX_PROJECT_DENIED",
			"ARTEX_KEY_REVOKED", "EXTERNAL_ID_CONFLICT", "TICKET_CALLBACK_REQUIRED",
			"VULNHUB_HALTED", "VULNHUB_CONFLICT", "STORE_ERROR", "BUILD_VIEW_FAILED":
			return false
		}
		if se.Err != nil {
			return vulnhubSubmitRetryableCause(se.Err)
		}
		return se.Code == "VULNHUB_UPSTREAM_ERROR" || se.Code == "RATE_LIMITED" ||
			se.Code == "REQUEST_TIMEOUT" || se.Code == "INTERNAL_SERVER_ERROR" ||
			se.Code == "BAD_GATEWAY" || se.Code == "SERVICE_UNAVAILABLE" || se.Code == "GATEWAY_TIMEOUT"
	}
	return vulnhubSubmitRetryableCause(err)
}

func vulnhubSubmitRetryableCause(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if vulnhub.IsWAFChallenge(err) {
		return true
	}
	if vulnhubErrorLooksLikeHTMLChallenge(err) {
		return true
	}
	var ae *vulnhub.APIError
	if errors.As(err, &ae) {
		return ae.Retryable || ae.Status == http.StatusRequestTimeout || ae.Status == http.StatusTooManyRequests || ae.Status >= 500
	}
	// Non-API failures (network errors, EOF, timeouts, HTML/WAF challenge pages
	// that fail JSON decoding) are transient by nature.
	return true
}

// runVulnhubSubmitWithRetry executes attempt with bounded retries for
// transient errors only. It is used by manual single submission, auto-submit,
// and the background failed-submission sweeper.
func (s *Server) runVulnhubSubmitWithRetry(ctx context.Context, findingID int64, attempt func(context.Context) (*vulnhubOutcome, error)) (*vulnhubOutcome, error) {
	return s.runVulnhubSubmitWithRetryLimit(ctx, findingID, vulnhubSubmitRetryAttempts, attempt)
}

// runVulnhubSubmitWithRetryLimit is the bounded variant used by the background
// sweeper so the remaining total-attempt budget is not exceeded.
func (s *Server) runVulnhubSubmitWithRetryLimit(ctx context.Context, findingID int64, maxAttempts int, attempt func(context.Context) (*vulnhubOutcome, error)) (*vulnhubOutcome, error) {
	if maxAttempts <= 0 {
		return nil, errors.New("no retry attempts remaining")
	}
	var lastErr error
	for i := 0; i < maxAttempts; i++ {
		if ctx != nil && ctx.Err() != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, ctx.Err()
		}
		out, err := attempt(ctx)
		if err == nil {
			return out, nil
		}
		lastErr = err
		if !vulnhubSubmitRetryable(err) || i >= maxAttempts-1 {
			return nil, err
		}
		delay := vulnhubSubmitRetryBackoff[len(vulnhubSubmitRetryBackoff)-1]
		if i < len(vulnhubSubmitRetryBackoff) {
			delay = vulnhubSubmitRetryBackoff[i]
		}
		log.Printf("[vulnhub] submit finding #%d attempt %d/%d failed (retryable): %v; auto-retry in %s", findingID, i+1, maxAttempts, err, delay)
		s.appendVulnhubAutoRetryEvent(ctx, findingID, err, i+1, delay)
		if delay <= 0 {
			continue
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, lastErr
		case <-timer.C:
		}
	}
	return nil, lastErr
}

func (s *Server) appendVulnhubAutoRetryEvent(ctx context.Context, findingID int64, err error, retryNo int, delay time.Duration) {
	if s == nil || s.m == nil || s.m.pg == nil || findingID <= 0 {
		return
	}
	var submissionID int64
	var se *vulnhubSubmitError
	if errors.As(err, &se) && se.Submission != nil {
		submissionID = se.Submission.ID
	}
	_ = s.m.pg.AppendVulnhubEvent(ctx, submissionID, findingID, "auto_retry_scheduled", map[string]any{
		"retry": retryNo, "delay_ms": delay.Milliseconds(), "error": err.Error(),
	})
}

// vulnhubFailedSubmissionRetryable inspects a persisted failed submission.
// Only transient upstream/network failures are eligible for the sweeper;
// blocked, halted, conflict, permission and validation outcomes stay manual.
func vulnhubFailedSubmissionRetryable(sub *db.VulnhubSubmission) bool {
	if sub == nil || sub.State != db.VulnhubStateFailed || strings.TrimSpace(sub.PlatformVulnID) != "" {
		return false
	}
	code := strings.ToUpper(strings.TrimSpace(sub.LastErrorCode))
	// Classified WAF challenge (v19): transport-class, retried by the sweeper.
	if code == vulnhub.CodeWAFChallenge {
		return true
	}
	// WAF/SafeLine HTML challenge pages (including 403 with an HTML body) are
	// transient and must be retried; the same text may be stored with an empty
	// code when upload_evidence fails before Attempts is incremented.
	text := strings.ToLower(sub.LastError + " " + string(sub.Receipt))
	for _, hint := range []string{"<!doctype html", "<html", "invalid character '<'", "safeline", "access too fast"} {
		if strings.Contains(text, hint) {
			return true
		}
	}
	if code == "" {
		return false
	}
	if code == "VULNHUB_UPSTREAM_ERROR" || code == "RATE_LIMITED" || code == "REQUEST_TIMEOUT" {
		return true
	}
	// API failures persist the error envelope in receipt (status/code).
	if len(sub.Receipt) > 0 {
		var receipt struct {
			Error struct {
				Status int    `json:"status"`
				Code   string `json:"code"`
			} `json:"error"`
		}
		if json.Unmarshal(sub.Receipt, &receipt) == nil {
			status := receipt.Error.Status
			if status == 0 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || status >= 500 {
				if status >= 500 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests {
					return true
				}
			}
			if strings.EqualFold(receipt.Error.Code, "VULNHUB_UPSTREAM_ERROR") || strings.EqualFold(receipt.Error.Code, "RATE_LIMITED") {
				return true
			}
		}
	}
	msg := strings.ToLower(sub.LastError)
	for _, hint := range []string{"timeout", "deadline exceeded", "connection reset", "connection refused", "eof", "invalid character '<'", "http 5", "http 429", "too many requests", "upstream"} {
		if strings.Contains(msg, hint) {
			return true
		}
	}
	return false
}

func vulnhubRetryInterval() time.Duration {
	raw := strings.TrimSpace(os.Getenv(EnvVulnhubRetryIntervalSeconds))
	if raw == "" {
		return vulnhubSubmitRetryIntervalDef
	}
	secs, err := strconv.Atoi(raw)
	if err != nil || secs < 5 {
		return vulnhubSubmitRetryIntervalDef
	}
	return time.Duration(secs) * time.Second
}

// startVulnhubFailedRetry starts the background retry sweeper. It is a no-op
// when the DB/config is unavailable; each tick re-checks config.
func (s *Server) startVulnhubFailedRetry(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	interval := vulnhubRetryInterval()
	log.Printf("[vulnhub-retry] failed-submission auto-retry loop started (interval=%s, immediate_attempts=%d, max_total_attempts=%d)", interval, vulnhubSubmitRetryAttempts, vulnhubSubmitMaxTotalAttempts)
	go s.runVulnhubFailedRetry(ctx, interval)
}

func (s *Server) runVulnhubFailedRetry(ctx context.Context, interval time.Duration) {
	if interval < 5*time.Second {
		interval = vulnhubSubmitRetryIntervalDef
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.retryFailedVulnhubSubmissions(ctx)
		}
	}
}

// retryFailedVulnhubSubmissions scans failed submissions once and retries
// eligible ones. Exposed for tests (using a fake/failed store is not required
// to exercise the pure predicate above).
func (s *Server) retryFailedVulnhubSubmissions(ctx context.Context) {
	if ctx == nil || ctx.Err() != nil || s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	cfg, err := config.LoadVulnhub()
	if err != nil || !cfg.Configured() {
		return
	}
	if halt, herr := s.m.pg.GetVulnhubHalt(ctx); herr == nil && halt != nil {
		return
	}
	subs, err := s.m.pg.ListVulnhubSubmissions(ctx, "", 200)
	if err != nil {
		return
	}
	for _, sub := range subs {
		if ctx.Err() != nil {
			return
		}
		if sub.Attempts >= vulnhubSubmitMaxTotalAttempts || time.Since(sub.UpdatedAt) < vulnhubSubmitRetryMinAge {
			continue
		}
		if !vulnhubFailedSubmissionRetryable(sub) {
			continue
		}
		// Usually one background round is enough; WAF/SafeLine HTML challenges
		// can linger for a while, so allow up to 3 spaced rounds for those.
		text := strings.ToLower(sub.LastError + " " + string(sub.Receipt))
		maxRounds := 1
		if strings.EqualFold(sub.LastErrorCode, vulnhub.CodeWAFChallenge) ||
			strings.Contains(text, "<!doctype html") || strings.Contains(text, "<html") || strings.Contains(text, "safeline") || strings.Contains(text, "access too fast") {
			maxRounds = 3
		}
		rounds := 0
		if prev, ok := vulnhubFailedRetryRounds.Load(sub.ID); ok {
			if n, ok := prev.(int); ok {
				rounds = n
			}
		}
		if rounds >= maxRounds {
			continue
		}
		vulnhubFailedRetryRounds.Store(sub.ID, rounds+1)
		projectID := s.vulnhubTaskProjectForFinding(ctx, sub.FindingID)
		if projectID == "" {
			continue
		}
		allowed, aerr := s.vulnhubProjectPushAuthorization(ctx, projectID)
		if aerr != nil || !allowed {
			continue
		}
		rule := s.vulnhubProjectSyncRuleFor(ctx, projectID)
		submitter, serr := s.newVulnhubSubmitterWithTimeout(rule.TimeoutSeconds)
		if serr != nil {
			continue
		}
		log.Printf("[vulnhub] auto-retry failed submission finding #%d (attempts=%d, code=%s, project=%s)", sub.FindingID, sub.Attempts, sub.LastErrorCode, projectID)
		remaining := vulnhubSubmitRetryAttempts
		if sub.Attempts > 0 {
			if budget := vulnhubSubmitMaxTotalAttempts - sub.Attempts; budget < remaining {
				remaining = budget
			}
		}
		if remaining <= 0 {
			continue
		}
		out, rerr := s.runVulnhubSubmitWithRetryLimit(ctx, sub.FindingID, remaining, func(c context.Context) (*vulnhubOutcome, error) {
			return submitter.Submit(c, sub.FindingID, projectID, false)
		})
		if rerr != nil {
			log.Printf("[vulnhub] auto-retry finding #%d still failed: %v", sub.FindingID, rerr)
			continue
		}
		if out != nil {
			vulnhubFailedRetryRounds.Delete(sub.ID)
			log.Printf("[vulnhub] auto-retry submitted finding #%d -> %s %s (idempotent=%v)", sub.FindingID, out.PlatformCode, out.PlatformVulnID, out.Idempotent)
		}
	}
}
