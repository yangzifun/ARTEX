// Package vulnhub is the ARTEX client for the VulnHub / 峰巢 platform API.
//
// It contains a small HTTP client, pure payload builders and the local
// submission gate used before a finding is sent to the platform. The package
// never imports config or db so it can be unit-tested without PostgreSQL.
package vulnhub

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// APIError is a structured error returned by the VulnHub API.
//
// Error() never contains the configured API key; the client redacts it from
// every upstream message before returning an error.
type APIError struct {
	Status      int
	Code        string
	Message     string
	Missing     []Missing
	Details     string
	TicketID    string
	CallbackURL string
	RetryAfter  time.Duration
	Retryable   bool
}

func (e *APIError) Error() string {
	if e == nil {
		return "<nil>"
	}
	code := ""
	if e.Code != "" {
		code = " " + e.Code
	}
	msg := strings.TrimSpace(e.Message)
	if msg == "" {
		msg = http.StatusText(e.Status)
	}
	// Keep the message one line; callers may log it.
	msg = strings.ReplaceAll(msg, "\n", " ")
	if len(msg) > 600 {
		msg = msg[:600] + "…"
	}
	return fmt.Sprintf("vulnhub: HTTP %d%s: %s", e.Status, code, msg)
}

// Is reports whether err is an APIError with one of the given HTTP statuses.
func IsStatus(err error, status ...int) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	for _, s := range status {
		if ae.Status == s {
			return true
		}
	}
	return false
}

// CodeOf returns the platform error code carried by err, if any.
func CodeOf(err error) string {
	var ae *APIError
	if errors.As(err, &ae) {
		return ae.Code
	}
	return ""
}

// IsRevoked reports the platform's revoked-key signal. It also treats any
// unauthenticated response as a reason to halt automatic submissions.
func IsRevoked(err error) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	// A WAF challenge can arrive with a 401/403 status; it is a transport
	// failure, never a credential verdict (v19, P1-2).
	if strings.EqualFold(ae.Code, CodeWAFChallenge) {
		return false
	}
	return ae.Status == http.StatusUnauthorized || strings.EqualFold(ae.Code, "ARTEX_KEY_REVOKED")
}

// IsProjectDenied reports an API key that is not granted the target project.
func IsProjectDenied(err error) bool {
	var ae *APIError
	if !errors.As(err, &ae) {
		return false
	}
	if strings.EqualFold(ae.Code, CodeWAFChallenge) {
		return false
	}
	return ae.Status == http.StatusForbidden || strings.EqualFold(ae.Code, "ARTEX_PROJECT_DENIED")
}

// IsTicketCallbackRequired reports the active-ticket guard. Callers must go
// through the report-ticket callback instead of re-pushing the vulnerability.
func IsTicketCallbackRequired(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && strings.EqualFold(ae.Code, "TICKET_CALLBACK_REQUIRED")
}

func isRetryableStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusRequestTimeout || status >= 500
}
