package vulnhub

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// CodeWAFChallenge is the LOCAL error code for a WAF / human-verification
// challenge page returned in place of the platform JSON API (v19, P1-2).
// The original HTTP status is preserved on APIError.Status. Challenges are
// transport-class failures: heartbeat/submit/retry must not halt, must not
// record a gate failure, and retry with the dedicated challenge backoff.
const CodeWAFChallenge = "VULNHUB_WAF_CHALLENGE"

// MaxChallengeBackoff caps the dedicated WAF-challenge retry backoff
// (Retry-After is respected but never above this cap). It is deliberately
// shorter than the generic 10-minute heartbeat backoff so a WAF rule fix is
// picked up quickly.
const MaxChallengeBackoff = 2 * time.Minute

// challengeProbeLimit bounds the body scan: challenge markers always appear
// near the top of the page; scanning a 16 MiB body would be wasteful.
const challengeProbeLimit = 64 << 10

// wafArg1RE matches the Aliyun WAF JS-challenge variable `arg1` as a word so
// unrelated JSON containing e.g. "arg10" is not misclassified.
var wafArg1RE = regexp.MustCompile(`\barg1\b`)

// looksLikeWAFChallenge classifies a response as a WAF/human-verification
// challenge:
//   - HTTP 468 (SafeLine rate-limit human verification), or
//   - Content-Type text/html (any status — including 200 JS challenges), or
//   - body markers: acw_sc__v2 / arg1 / aliyun_waf_aa / SafeLine / HTML doctype.
func looksLikeWAFChallenge(status int, contentType string, body []byte) bool {
	if status == 468 {
		return true
	}
	if strings.Contains(strings.ToLower(contentType), "text/html") {
		return true
	}
	probe := body
	if len(probe) > challengeProbeLimit {
		probe = probe[:challengeProbeLimit]
	}
	lower := strings.ToLower(string(probe))
	for _, marker := range []string{
		"acw_sc__v2", "aliyun_waf_aa", "safeline", "access too fast",
		"<!doctype html", "<html",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return wafArg1RE.MatchString(lower)
}

// challengeMessage is the actionable operator-facing text. It deliberately
// does not echo the HTML body.
func challengeMessage(status int) string {
	return fmt.Sprintf("WAF 人机挑战（HTTP %d）：平台 WAF/人机验证拦截了本次请求，需平台侧白名单或规则放行；客户端按退避自动重试（封顶 2 分钟），不会熔断", status)
}

// IsWAFChallenge reports whether err is a classified WAF challenge.
func IsWAFChallenge(err error) bool {
	var ae *APIError
	return errors.As(err, &ae) && strings.EqualFold(ae.Code, CodeWAFChallenge)
}

// FailureClassOf buckets an upstream failure for observability:
//
//	challenge  WAF/human-verification page (transport-class, dedicated backoff)
//	auth       401 revoked/expired or 403 project/client denial
//	transport  everything else (network, 429, 5xx, decode, ...)
func FailureClassOf(err error) string {
	if err == nil {
		return ""
	}
	if IsWAFChallenge(err) {
		return "challenge"
	}
	if IsRevoked(err) || IsProjectDenied(err) {
		return "auth"
	}
	return "transport"
}
