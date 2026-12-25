package vulnhub

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// v19 (P1-2): WAF/human-verification challenge pages must be classified as
// VULNHUB_WAF_CHALLENGE (transport-class), never as decode errors, credential
// revocation or project denial.

func challengeFixtureClient(t *testing.T, status int, contentType, body string, mutate ...func(*Options)) *Client {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if contentType != "" {
			w.Header().Set("Content-Type", contentType)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	o := Options{
		BaseURL: ts.URL, APIKey: "vh_artex_secret_value",
		MaxRetries: -1, RetryDelay: time.Millisecond,
		Sleep: func(context.Context, time.Duration) error { return nil },
	}
	for _, m := range mutate {
		m(&o)
	}
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWAFChallengeClassification(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		contentType string
		body        string
	}{
		{"aliyun acw_sc__v2 200 html", 200, "text/html; charset=utf-8", `<html><script>var acw_sc__v2="x";document.cookie=acw_sc__v2;</script></html>`},
		{"aliyun arg1 JS challenge", 200, "text/html", `<html><script>var arg1='abc';</script></html>`},
		{"aliyun_waf_aa marker", 200, "application/json", `{"aliyun_waf_aa":"challenge"}`},
		{"SafeLine 403 html", 403, "text/html", `<html><title>SafeLine</title>访问频率过高</html>`},
		{"SafeLine 468", 468, "text/html", `<html>human verification</html>`},
		{"468 without html", 468, "application/json", `{"msg":"too fast"}`},
		{"200 html without markers", 200, "text/html", `<html><body>login redirect</body></html>`},
		{"403 html doctype", 403, "", `<!DOCTYPE html><html>blocked</html>`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := challengeFixtureClient(t, tc.status, tc.contentType, tc.body)
			_, err := c.Heartbeat(context.Background(), "test", "")
			if err == nil {
				t.Fatal("challenge response must not succeed")
			}
			var ae *APIError
			if !errors.As(err, &ae) {
				t.Fatalf("error type = %T (%v), want APIError", err, err)
			}
			if ae.Code != CodeWAFChallenge {
				t.Fatalf("code = %q, want %s", ae.Code, CodeWAFChallenge)
			}
			if ae.Status != tc.status {
				t.Fatalf("status = %d, want original %d", ae.Status, tc.status)
			}
			if !strings.Contains(ae.Message, "WAF 人机挑战") || !strings.Contains(ae.Message, "白名单") {
				t.Fatalf("message not actionable: %q", ae.Message)
			}
			if !ae.Retryable {
				t.Fatal("challenge must be retryable (transport-class)")
			}
			if !IsWAFChallenge(err) {
				t.Fatal("IsWAFChallenge = false")
			}
			if IsRevoked(err) || IsProjectDenied(err) {
				t.Fatal("challenge must not be classified as auth failure")
			}
			if FailureClassOf(err) != "challenge" {
				t.Fatalf("FailureClassOf = %q", FailureClassOf(err))
			}
		})
	}
}

func TestWAFChallengeDoesNotHaltOrDeny(t *testing.T) {
	// A 401/403 challenge page keeps its status but stays transport-class.
	for _, status := range []int{401, 403} {
		c := challengeFixtureClient(t, status, "text/html", `<html>SafeLine challenge</html>`)
		_, err := c.Heartbeat(context.Background(), "test", "")
		if !IsWAFChallenge(err) {
			t.Fatalf("status %d: not a challenge: %v", status, err)
		}
		if IsRevoked(err) {
			t.Fatalf("status %d challenge would halt submissions", status)
		}
		if IsProjectDenied(err) {
			t.Fatalf("status %d challenge would be treated as project denial", status)
		}
	}
	// Real JSON auth errors keep their semantics.
	c := challengeFixtureClient(t, 401, "application/json", `{"code":"ARTEX_KEY_REVOKED","message":"revoked"}`)
	_, err := c.Heartbeat(context.Background(), "test", "")
	if !IsRevoked(err) || IsWAFChallenge(err) {
		t.Fatalf("real 401 JSON misclassified: %v", err)
	}
	c2 := challengeFixtureClient(t, 403, "application/json", `{"code":"ARTEX_PROJECT_DENIED","message":"denied"}`)
	_, err = c2.Heartbeat(context.Background(), "test", "")
	if !IsProjectDenied(err) || IsWAFChallenge(err) {
		t.Fatalf("real 403 JSON misclassified: %v", err)
	}
}

func TestWAFChallengeRetryRespectsRetryAfterCap(t *testing.T) {
	var sleeps []time.Duration
	var calls int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(468)
		_, _ = w.Write([]byte(`<html>SafeLine</html>`))
	}))
	defer ts.Close()
	c, err := New(Options{
		BaseURL: ts.URL, APIKey: "vh_artex_secret_value",
		MaxRetries: 2, RetryDelay: time.Millisecond,
		Sleep: func(_ context.Context, d time.Duration) error { sleeps = append(sleeps, d); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Heartbeat(context.Background(), "test", "")
	if !IsWAFChallenge(err) {
		t.Fatalf("expected challenge error: %v", err)
	}
	if calls != 3 {
		t.Fatalf("challenge must be retried in-request: calls=%d", calls)
	}
	for _, d := range sleeps {
		if d > MaxChallengeBackoff {
			t.Fatalf("challenge backoff %s exceeds the 2min cap", d)
		}
		if d != MaxChallengeBackoff {
			t.Fatalf("Retry-After 600s must be clamped to 2min, got %s", d)
		}
	}
}

func TestNormalJSONStillDecodes(t *testing.T) {
	c := challengeFixtureClient(t, 200, "application/json", `{"ok":true,"clientId":"c1","clientName":"n","serverTime":"t"}`)
	res, err := c.Heartbeat(context.Background(), "test", "")
	if err != nil || res == nil || !res.OK {
		t.Fatalf("normal JSON heartbeat broken: %v %+v", err, res)
	}
}
