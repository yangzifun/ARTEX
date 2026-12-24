package server

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/db"
)

func TestVulnhubSubmitRetryable(t *testing.T) {
	upstream := &vulnhubSubmitError{
		Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
		Err: &vulnhub.APIError{Status: http.StatusServiceUnavailable, Retryable: true},
	}
	if !vulnhubSubmitRetryable(upstream) {
		t.Fatal("5xx upstream error must be retryable")
	}
	if !vulnhubSubmitRetryable(&vulnhubSubmitError{Code: "VULNHUB_UPSTREAM_ERROR"}) {
		t.Fatal("generic upstream error (network/decode) must be retryable")
	}
	if !vulnhubSubmitRetryable(errors.New("vulnhub: decode POST /vulns: invalid character '<'")) {
		t.Fatal("HTML/WAF decode error must be retryable")
	}
	if !vulnhubSubmitRetryable(&vulnhub.APIError{Status: http.StatusTooManyRequests, Retryable: true}) {
		t.Fatal("429 must be retryable")
	}
	if !vulnhubSubmitRetryable(&vulnhubSubmitError{
		Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
		Err: &vulnhub.APIError{Status: http.StatusForbidden, Message: "<!DOCTYPE html><html>challenge</html>"},
	}) {
		t.Fatal("WAF HTML 403 challenge must be retryable")
	}
	if !vulnhubSubmitRetryable(&vulnhubSubmitError{
		Status: http.StatusForbidden, Code: "ARTEX_PROJECT_DENIED",
		Err: &vulnhub.APIError{Status: http.StatusForbidden, Message: "<!DOCTYPE html><html>challenge</html>"},
	}) {
		t.Fatal("WAF HTML 403 mislabelled as project denied must still be retryable")
	}
	if vulnhubSubmitRetryable(&vulnhubSubmitError{Status: 422, Code: "LOCAL_GATE_FAILED"}) {
		t.Fatal("local gate failure must not be retried")
	}
	if vulnhubSubmitRetryable(&vulnhubSubmitError{
		Status: 403, Code: "ARTEX_PROJECT_DENIED",
		Err: &vulnhub.APIError{Status: 403},
	}) {
		t.Fatal("project denial must not be retried")
	}
	if vulnhubSubmitRetryable(&vulnhubSubmitError{Halted: true, Code: "ARTEX_KEY_REVOKED"}) {
		t.Fatal("halted/revoked submission must not be retried")
	}
	if vulnhubSubmitRetryable(context.Canceled) {
		t.Fatal("context cancellation must not be retried")
	}
}

func TestVulnhubSubmitRetryLoop(t *testing.T) {
	old := vulnhubSubmitRetryBackoff
	vulnhubSubmitRetryBackoff = []time.Duration{0, 0}
	t.Cleanup(func() { vulnhubSubmitRetryBackoff = old })

	s := &Server{}
	retryableErr := &vulnhubSubmitError{
		Status: http.StatusBadGateway, Code: "VULNHUB_UPSTREAM_ERROR",
		Err: &vulnhub.APIError{Status: http.StatusBadGateway, Retryable: true},
	}

	calls := 0
	out, err := s.runVulnhubSubmitWithRetry(context.Background(), 1, func(context.Context) (*vulnhubOutcome, error) {
		calls++
		if calls < 3 {
			return nil, retryableErr
		}
		return &vulnhubOutcome{PlatformCode: "V-1", PlatformVulnID: "v1"}, nil
	})
	if err != nil || out == nil || calls != 3 {
		t.Fatalf("retry success: out=%+v err=%v calls=%d, want success after 3 calls", out, err, calls)
	}

	calls = 0
	_, err = s.runVulnhubSubmitWithRetry(context.Background(), 2, func(context.Context) (*vulnhubOutcome, error) {
		calls++
		return nil, &vulnhubSubmitError{Status: 422, Code: "LOCAL_GATE_FAILED"}
	})
	if err == nil || calls != 1 {
		t.Fatalf("non-retryable must stop after 1 call: err=%v calls=%d", err, calls)
	}

	calls = 0
	_, err = s.runVulnhubSubmitWithRetry(context.Background(), 3, func(context.Context) (*vulnhubOutcome, error) {
		calls++
		return nil, retryableErr
	})
	if err == nil || calls != vulnhubSubmitRetryAttempts {
		t.Fatalf("exhausted retry: err=%v calls=%d, want %d attempts", err, calls, vulnhubSubmitRetryAttempts)
	}

	calls = 0
	_, err = s.runVulnhubSubmitWithRetryLimit(context.Background(), 4, 2, func(context.Context) (*vulnhubOutcome, error) {
		calls++
		return nil, retryableErr
	})
	if err == nil || calls != 2 {
		t.Fatalf("limited retry budget: err=%v calls=%d, want 2 attempts", err, calls)
	}
}

func TestVulnhubFailedSubmissionRetryable(t *testing.T) {
	cases := []struct {
		name string
		sub  *db.VulnhubSubmission
		want bool
	}{
		{"failed upstream generic", &db.VulnhubSubmission{State: db.VulnhubStateFailed, LastErrorCode: "VULNHUB_UPSTREAM_ERROR"}, true},
		{"failed 503 receipt", &db.VulnhubSubmission{State: db.VulnhubStateFailed, LastErrorCode: "SERVICE_UNAVAILABLE", Receipt: []byte(`{"error":{"status":503,"code":"SERVICE_UNAVAILABLE"}}`)}, true},
		{"failed 429 receipt", &db.VulnhubSubmission{State: db.VulnhubStateFailed, LastErrorCode: "RATE_LIMITED", Receipt: []byte(`{"error":{"status":429,"code":"RATE_LIMITED"}}`)}, true},
		{"failed 403 permission", &db.VulnhubSubmission{State: db.VulnhubStateFailed, LastErrorCode: "ARTEX_PROJECT_DENIED", Receipt: []byte(`{"error":{"status":403,"code":"ARTEX_PROJECT_DENIED"}}`)}, false},
		{"failed WAF HTML 403 (empty code, attempts before increment)", &db.VulnhubSubmission{State: db.VulnhubStateFailed, LastErrorCode: "", LastError: "<!DOCTYPE html><html><head><title>SafeLine</title></head></html>"}, true},
		{"failed WAF HTML 403 receipt", &db.VulnhubSubmission{State: db.VulnhubStateFailed, LastErrorCode: "", Receipt: []byte(`{"error":{"status":403,"code":"","message":"<!DOCTYPE html><html>challenge</html>"}}`)}, true},
		{"failed gate", &db.VulnhubSubmission{State: db.VulnhubStateFailed, LastErrorCode: "LOCAL_GATE_FAILED"}, false},
		{"failed phase locked", &db.VulnhubSubmission{State: db.VulnhubStateFailed, LastErrorCode: "PROJECT_TSF_LOCKED"}, false},
		{"blocked", &db.VulnhubSubmission{State: db.VulnhubStateBlocked, LastErrorCode: "VULNHUB_UPSTREAM_ERROR"}, false},
		{"halted", &db.VulnhubSubmission{State: db.VulnhubStateHalted, LastErrorCode: "ARTEX_KEY_REVOKED"}, false},
		{"submitted", &db.VulnhubSubmission{State: db.VulnhubStateSubmitted, LastErrorCode: "VULNHUB_UPSTREAM_ERROR", PlatformVulnID: "v1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := vulnhubFailedSubmissionRetryable(tc.sub); got != tc.want {
				t.Fatalf("retryable=%v, want %v", got, tc.want)
			}
		})
	}
}
