package vulnhub

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultTimeout        = 30 * time.Second
	DefaultMaxResponse    = 16 << 20 // 16 MiB
	DefaultMaxRetries     = 2
	DefaultRetryDelay     = 500 * time.Millisecond
	DefaultUserAgent      = "artex-vulnhub-client/1"
	DefaultAuthHeader     = "x-api-token"
	VerificationHeader    = "X-ARTEX-Verification"
	AlternativeAuthHeader = "X-ARTEX-Key"
)

// Options configures a Client. HTTPClient, Sleep and Now are injectable for
// deterministic tests; production callers normally leave them nil.
type Options struct {
	BaseURL          string
	APIKey           string
	AuthHeader       string // default x-api-token; set X-ARTEX-Key or "bearer" if needed
	HTTPClient       *http.Client
	Timeout          time.Duration
	MaxResponseBytes int64
	MaxRetries       int
	RetryDelay       time.Duration
	Sleep            func(context.Context, time.Duration) error
	UserAgent        string
	// ScopeRequestInterval adds a small pause before every project-scope page
	// request (targets/assets). The scope loader is sequential; pacing keeps a
	// large 18-project load from arriving as one >40 req/s burst that trips
	// VulnHub's SafeLine rate-limit human-verification (HTTP 468) on shared
	// egress IPs. Zero disables pacing (unit-test default).
	ScopeRequestInterval time.Duration
	// Proxy is the explicit egress proxy for the VulnHub channel
	// (http/https/socks5/socks5h, optional credentials). Empty means DIRECT:
	// the client never inherits HTTP_PROXY/HTTPS_PROXY from the environment
	// (v0.3.43-vulnhub.19, P1-1). Ignored when HTTPClient is injected.
	Proxy string
}

// Client is a small, concurrency-safe VulnHub REST client.
type Client struct {
	baseURL              string
	apiKey               string
	authHeader           string
	httpClient           *http.Client
	maxResponseBytes     int64
	maxRetries           int
	retryDelay           time.Duration
	sleep                func(context.Context, time.Duration) error
	userAgent            string
	scopeRequestInterval time.Duration
	proxyDisplay         string
}

// New validates Options and returns a ready client. BaseURL should point at
// the API root, usually ending in /api/v1. A base URL without that suffix is
// accepted and the suffix is appended.
func New(o Options) (*Client, error) {
	base, err := NormalizeBaseURL(o.BaseURL)
	if err != nil {
		return nil, err
	}
	apiKey := strings.TrimSpace(o.APIKey)
	if apiKey == "" {
		return nil, errors.New("vulnhub: apiKey is required")
	}
	authHeader := strings.TrimSpace(o.AuthHeader)
	switch {
	case authHeader == "" || strings.EqualFold(authHeader, "x-api-token"):
		authHeader = DefaultAuthHeader
	case strings.EqualFold(authHeader, "bearer") || strings.EqualFold(authHeader, "authorization"):
		authHeader = "Authorization"
	default:
		// Header names are used verbatim (e.g. X-ARTEX-Key).
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxResp := o.MaxResponseBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxResponse
	}
	maxRetries := o.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	if o.MaxRetries == 0 {
		maxRetries = DefaultMaxRetries
	}
	delay := o.RetryDelay
	if delay <= 0 {
		delay = DefaultRetryDelay
	}
	sleep := o.Sleep
	if sleep == nil {
		sleep = sleepContext
	}
	ua := strings.TrimSpace(o.UserAgent)
	if ua == "" {
		ua = DefaultUserAgent
	}
	var proxyDisplay string
	if strings.TrimSpace(o.Proxy) != "" {
		pu, perr := ParseProxy(o.Proxy)
		if perr != nil {
			return nil, fmt.Errorf("vulnhub: proxy: %w", perr)
		}
		proxyDisplay = maskProxyURL(pu)
	}
	hc := o.HTTPClient
	if hc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		// Explicit egress only: DefaultTransport.Clone inherits
		// ProxyFromEnvironment, which silently picked up residual HTTP(S)_PROXY
		// values and broke every VulnHub call (12-26 incident). Default is
		// direct; a proxy must be configured via vulnhub.proxy /
		// ARTEX_VULNHUB_PROXY.
		tr.Proxy = nil
		if proxyDisplay != "" {
			pu, _ := ParseProxy(o.Proxy)
			tr.Proxy = http.ProxyURL(pu)
		}
		hc = &http.Client{
			Timeout:   timeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &Client{
		baseURL:              base,
		apiKey:               apiKey,
		authHeader:           authHeader,
		httpClient:           hc,
		maxResponseBytes:     maxResp,
		maxRetries:           maxRetries,
		retryDelay:           delay,
		sleep:                sleep,
		userAgent:            ua,
		scopeRequestInterval: o.ScopeRequestInterval,
		proxyDisplay:         proxyDisplay,
	}, nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// NormalizeBaseURL validates a VulnHub base url and appends /api/v1 when it is
// missing. Query strings and fragments are rejected.
func NormalizeBaseURL(raw string) (string, error) {
	base := strings.TrimSpace(raw)
	if base == "" {
		return "", errors.New("vulnhub: baseUrl is required")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("vulnhub: baseUrl must be an absolute http(s) URL")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("vulnhub: baseUrl must not contain credentials, query or fragment")
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, "/api/v1") {
		p += "/api/v1"
	}
	u.Path = p
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/"), nil
}

// CallOption customises one API call.
type CallOption func(*callOptions)

type callOptions struct {
	verification string
}

// WithVerification attaches the local ARTEX verification classification as
// monitoring metadata. It is sent as the X-ARTEX-Verification header and is
// never written into the request JSON.
func WithVerification(v string) CallOption {
	return func(o *callOptions) {
		if s := strings.TrimSpace(v); s != "" {
			o.verification = s
		}
	}
}

func applyCallOptions(opts []CallOption) callOptions {
	var out callOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&out)
		}
	}
	return out
}

func (c *Client) redact(s string) string {
	if c.apiKey == "" {
		return s
	}
	return strings.ReplaceAll(s, c.apiKey, "***")
}

func (c *Client) newRequest(ctx context.Context, method, path string, query url.Values, body any, co callOptions) (*http.Request, error) {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	target := c.baseURL + path
	if len(query) > 0 {
		target += "?" + query.Encode()
	}
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("vulnhub: encode request: %w", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rdr)
	if err != nil {
		return nil, fmt.Errorf("vulnhub: build request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if c.authHeader == "Authorization" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	} else {
		req.Header.Set(c.authHeader, c.apiKey)
	}
	if co.verification != "" {
		req.Header.Set(VerificationHeader, co.verification)
	}
	return req, nil
}

// do performs one logical request. idempotent controls whether transport
// errors, 429 and 5xx are retried; non-idempotent writes (retest, callback) are
// sent exactly once because a retry could create a second remote record.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any, idempotent bool, opts ...CallOption) ([]byte, error) {
	co := applyCallOptions(opts)
	maxAttempts := 1
	if idempotent {
		maxAttempts += c.maxRetries
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			delay := c.retryDelay * time.Duration(1<<(attempt-1))
			var ae *APIError
			if errors.As(lastErr, &ae) && ae.RetryAfter > 0 {
				delay = ae.RetryAfter
			}
			// WAF challenges use the dedicated backoff cap (Retry-After
			// respected, ≤2min); other transient errors keep the short cap.
			cap := 10 * time.Second
			if IsWAFChallenge(lastErr) {
				cap = MaxChallengeBackoff
			}
			if delay > cap {
				delay = cap
			}
			if err := c.sleep(ctx, delay); err != nil {
				return nil, err
			}
		}
		raw, err := c.once(ctx, method, path, query, body, co)
		if err == nil {
			return raw, nil
		}
		lastErr = err
		var ae *APIError
		retryable := false
		if errors.As(err, &ae) {
			retryable = ae.Retryable || isRetryableStatus(ae.Status)
		} else if ctx.Err() == nil {
			// Transport failure: only retry idempotent requests.
			retryable = idempotent
		}
		if !retryable || !idempotent {
			return nil, err
		}
	}
	return nil, lastErr
}

func (c *Client) once(ctx context.Context, method, path string, query url.Values, body any, co callOptions) ([]byte, error) {
	req, err := c.newRequest(ctx, method, path, query, body, co)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Surface the explicit proxy as the error source so operators can tell
		// a proxy failure from a direct-connect failure. Credentials are never
		// included (proxyDisplay is masked).
		via := ""
		if c.proxyDisplay != "" {
			via = " (via proxy " + c.proxyDisplay + ")"
		}
		// net/http errors can include the URL; never include headers or body.
		if unwrapped := errors.Unwrap(err); unwrapped != nil {
			return nil, fmt.Errorf("vulnhub: %s %s%s: %w", method, path, via, unwrapped)
		}
		return nil, fmt.Errorf("vulnhub: %s %s%s: %w", method, path, via, err)
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, c.maxResponseBytes+1))
	if readErr != nil {
		return nil, fmt.Errorf("vulnhub: read response: %w", readErr)
	}
	if int64(len(raw)) > c.maxResponseBytes {
		return nil, fmt.Errorf("vulnhub: response exceeds %d bytes", c.maxResponseBytes)
	}
	challenge := looksLikeWAFChallenge(resp.StatusCode, resp.Header.Get("Content-Type"), raw)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if challenge {
			// A 200 HTML/JS challenge is NOT a successful API response: it
			// used to surface as "decode POST ...: invalid character '<'".
			ae := &APIError{
				Status: resp.StatusCode, Code: CodeWAFChallenge,
				Message: challengeMessage(resp.StatusCode), Retryable: true,
			}
			applyRetryAfter(ae, resp)
			return nil, ae
		}
		return raw, nil
	}
	ae := &APIError{Status: resp.StatusCode, Retryable: isRetryableStatus(resp.StatusCode)}
	applyRetryAfter(ae, resp)
	if challenge {
		// Preserve the original status but replace the code/message with the
		// actionable challenge classification (transport-class, retryable).
		ae.Code = CodeWAFChallenge
		ae.Message = challengeMessage(resp.StatusCode)
		ae.Retryable = true
		return nil, ae
	}
	parseAPIError(ae, raw)
	ae.Message = c.redact(ae.Message)
	ae.Details = c.redact(ae.Details)
	if ae.Status >= 300 && ae.Status < 400 && ae.Message == "" {
		ae.Message = "redirect refused (check baseUrl)"
	}
	return nil, ae
}

// applyRetryAfter parses the platform's Retry-After header (seconds or
// HTTP-date) onto the APIError so retry loops can respect it.
func applyRetryAfter(ae *APIError, resp *http.Response) {
	if ra := resp.Header.Get("Retry-After"); ra != "" {
		if secs, e := strconv.Atoi(strings.TrimSpace(ra)); e == nil && secs > 0 {
			ae.RetryAfter = time.Duration(secs) * time.Second
		} else if t, e := http.ParseTime(ra); e == nil {
			if d := time.Until(t); d > 0 {
				ae.RetryAfter = d
			}
		}
	}
}

// parseAPIError accepts the platform's several error envelope shapes:
// {code,message,details:{missing}}, {error:"..."} and message arrays.
func parseAPIError(ae *APIError, raw []byte) {
	if len(raw) == 0 {
		return
	}
	var env struct {
		Code        string          `json:"code"`
		Message     json.RawMessage `json:"message"`
		Error       json.RawMessage `json:"error"`
		Missing     []Missing       `json:"missing"`
		Details     json.RawMessage `json:"details"`
		TicketID    string          `json:"ticketId"`
		CallbackURL string          `json:"callbackUrl"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		ae.Message = strings.TrimSpace(string(raw))
		if len(ae.Message) > 512 {
			ae.Message = ae.Message[:512] + "…"
		}
		return
	}
	ae.Code = strings.TrimSpace(env.Code)
	ae.Message = firstJSONString(env.Message)
	if ae.Message == "" {
		ae.Message = firstJSONString(env.Error)
	}
	ae.Missing = env.Missing
	ae.TicketID = env.TicketID
	ae.CallbackURL = env.CallbackURL
	if len(env.Details) > 0 {
		ae.Details = string(env.Details)
		var det struct {
			Missing     []Missing `json:"missing"`
			TicketID    string    `json:"ticketId"`
			CallbackURL string    `json:"callbackUrl"`
		}
		if json.Unmarshal(env.Details, &det) == nil {
			if len(det.Missing) > 0 {
				ae.Missing = det.Missing
			}
			if ae.TicketID == "" {
				ae.TicketID = det.TicketID
			}
			if ae.CallbackURL == "" {
				ae.CallbackURL = det.CallbackURL
			}
		}
	}
	if ae.Message == "" && ae.Code != "" {
		ae.Message = ae.Code
	}
	if len(ae.Message) > 1000 {
		ae.Message = ae.Message[:1000] + "…"
	}
	ae.Details = truncate(ae.Details, 2000)
}

func firstJSONString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return strings.Join(list, "; ")
	}
	return strings.TrimSpace(string(raw))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (c *Client) getJSON(ctx context.Context, path string, query url.Values, out any) error {
	raw, err := c.do(ctx, http.MethodGet, path, query, nil, true)
	if err != nil {
		return err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("vulnhub: decode GET %s: %w", path, err)
		}
	}
	return nil
}

func (c *Client) writeJSON(ctx context.Context, method, path string, body any, out any, idempotent bool, opts ...CallOption) error {
	raw, err := c.do(ctx, method, path, nil, body, idempotent, opts...)
	if err != nil {
		return err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("vulnhub: decode %s %s: %w", method, path, err)
		}
	}
	return nil
}
