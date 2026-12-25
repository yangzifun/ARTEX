package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/selfupdate"
)

// Vulnhub is the ARTEX → VulnHub (峰巢) client configuration. It is stored
// under the top-level "vulnhub" key of config.json and can be overridden by
// ARTEX_VULNHUB_* environment variables (environment wins, matching the rest
// of this package).
//
// The API key is a service credential issued by the ARTEX center on VulnHub.
// It is never written to logs, submission payloads or the status endpoint.
type Vulnhub struct {
	BaseURL          string   `json:"baseUrl"`
	APIKey           string   `json:"apiKey"`
	ProjectIDs       []string `json:"projectIds"`
	DefaultProjectID string   `json:"defaultProjectId,omitempty"`
	InstanceID       string   `json:"instanceId,omitempty"`
	AutoSubmit       bool     `json:"autoSubmit,omitempty"`
	// BlockNewInRetest defaults to FALSE since v0.3.43-vulnhub.19 (P2-4):
	// the platform relaxed the retest-phase rule (D26, retest-channel
	// predicate is always false), so new findings during retest are accepted
	// by the platform and must not be blocked locally by default. An explicit
	// saved true (or ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST=1) still opts into the
	// local guard for operators who want it stricter than the platform.
	BlockNewInRetest *bool `json:"blockNewInRetest,omitempty"`
	BulkAsync        *bool `json:"bulkAsync,omitempty"`
	// ScopeGuard enables the M4 project-target hard guard: tool calls that
	// target network resources outside the authorized VulnHub projects are
	// blocked locally with ARTEX_PROJECT_DENIED before any request is made.
	// Nil means "default": enabled when projectIds is non-empty. Set false to
	// explicitly opt out (or ARTEX_VULNHUB_SCOPE_GUARD=0).
	ScopeGuard     *bool  `json:"scopeGuard,omitempty"`
	TimeoutSeconds int    `json:"timeoutSeconds,omitempty"`
	AuthHeader     string `json:"authHeader,omitempty"`
	// Proxy is the explicit egress proxy for the VulnHub channel
	// (http/https/socks5/socks5h, optional credentials). Empty means DIRECT:
	// since v0.3.43-vulnhub.19 the client no longer inherits
	// HTTP_PROXY/HTTPS_PROXY from the process environment. Deployments that
	// relied on the environment proxy must set vulnhub.proxy or
	// ARTEX_VULNHUB_PROXY explicitly (see CHANGELOG migration note).
	Proxy string `json:"proxy,omitempty"`
}

const (
	EnvVulnhubBaseURL          = "ARTEX_VULNHUB_BASE_URL"
	EnvVulnhubAPIKey           = "ARTEX_VULNHUB_API_KEY"
	EnvVulnhubProjectIDs       = "ARTEX_VULNHUB_PROJECT_IDS"
	EnvVulnhubDefaultProject   = "ARTEX_VULNHUB_DEFAULT_PROJECT_ID"
	EnvVulnhubInstanceID       = "ARTEX_VULNHUB_INSTANCE_ID"
	EnvVulnhubAutoSubmit       = "ARTEX_VULNHUB_AUTO_SUBMIT"
	EnvVulnhubBlockNewInRetest = "ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST"
	EnvVulnhubBulkAsync        = "ARTEX_VULNHUB_BULK_ASYNC"
	EnvVulnhubScopeGuard       = "ARTEX_VULNHUB_SCOPE_GUARD"
	EnvVulnhubTimeoutSeconds   = "ARTEX_VULNHUB_TIMEOUT_SECONDS"
	EnvVulnhubAuthHeader       = "ARTEX_VULNHUB_AUTH_HEADER"
	EnvVulnhubProxy            = "ARTEX_VULNHUB_PROXY"
)

// Configured reports whether both the endpoint and credential are present.
func (v Vulnhub) Configured() bool {
	return strings.TrimSpace(v.BaseURL) != "" && strings.TrimSpace(v.APIKey) != ""
}

// BlockNewInRetestEnabled returns the D26 client-side guard. Default false
// (platform-aligned since v19); an explicit file/env value wins, including a
// saved true from older deployments (not force-migrated; the settings page
// hints it can be turned off).
func (v Vulnhub) BlockNewInRetestEnabled() bool {
	if v.BlockNewInRetest == nil {
		return false
	}
	return *v.BlockNewInRetest
}

// BulkAsyncEnabled reports whether bulk submission should be preferred for
// larger batches. It defaults to false; single submission is the P0 path.
func (v Vulnhub) BulkAsyncEnabled() bool {
	return v.BulkAsync != nil && *v.BulkAsync
}

// ScopeGuardEnabled reports whether the M4 project target scope hard guard is
// enabled. The default is true whenever at least one projectId is configured;
// an explicit scopeGuard value (file or ARTEX_VULNHUB_SCOPE_GUARD) wins,
// including an explicit false.
func (v Vulnhub) ScopeGuardEnabled() bool {
	if v.ScopeGuard != nil {
		return *v.ScopeGuard
	}
	return len(v.ProjectIDs) > 0
}

// MaskedAPIKey returns a display-safe hint (last 4 characters).
func (v Vulnhub) MaskedAPIKey() string {
	k := strings.TrimSpace(v.APIKey)
	if k == "" {
		return ""
	}
	if len(k) <= 8 {
		return "***"
	}
	return "…" + k[len(k)-4:]
}

// LoadVulnhub reads config.json (via Load) and applies env overrides, defaults
// and validation. It returns a zero config and nil error when neither baseUrl
// nor apiKey is configured, so callers can show "not configured" gracefully.
func LoadVulnhub() (Vulnhub, error) {
	v := Load().Vulnhub
	if s := strings.TrimSpace(os.Getenv(EnvVulnhubBaseURL)); s != "" {
		v.BaseURL = s
	}
	if s := strings.TrimSpace(os.Getenv(EnvVulnhubAPIKey)); s != "" {
		v.APIKey = s
	}
	if s := strings.TrimSpace(os.Getenv(EnvVulnhubProjectIDs)); s != "" {
		v.ProjectIDs = splitList(s)
	}
	if s := strings.TrimSpace(os.Getenv(EnvVulnhubDefaultProject)); s != "" {
		v.DefaultProjectID = s
	}
	if s := strings.TrimSpace(os.Getenv(EnvVulnhubInstanceID)); s != "" {
		v.InstanceID = s
	}
	if s := strings.TrimSpace(os.Getenv(EnvVulnhubAuthHeader)); s != "" {
		v.AuthHeader = s
	}
	if s := strings.TrimSpace(os.Getenv(EnvVulnhubProxy)); s != "" {
		v.Proxy = s
	}
	if s, ok := os.LookupEnv(EnvVulnhubAutoSubmit); ok && strings.TrimSpace(s) != "" {
		b, err := parseEnvBool(s)
		if err != nil {
			return Vulnhub{}, fmt.Errorf("config: %s: %w", EnvVulnhubAutoSubmit, err)
		}
		v.AutoSubmit = b
	}
	if s, ok := os.LookupEnv(EnvVulnhubBlockNewInRetest); ok && strings.TrimSpace(s) != "" {
		b, err := parseEnvBool(s)
		if err != nil {
			return Vulnhub{}, fmt.Errorf("config: %s: %w", EnvVulnhubBlockNewInRetest, err)
		}
		v.BlockNewInRetest = &b
	}
	if s, ok := os.LookupEnv(EnvVulnhubBulkAsync); ok && strings.TrimSpace(s) != "" {
		b, err := parseEnvBool(s)
		if err != nil {
			return Vulnhub{}, fmt.Errorf("config: %s: %w", EnvVulnhubBulkAsync, err)
		}
		v.BulkAsync = &b
	}
	if s, ok := os.LookupEnv(EnvVulnhubScopeGuard); ok && strings.TrimSpace(s) != "" {
		b, err := parseEnvBool(s)
		if err != nil {
			return Vulnhub{}, fmt.Errorf("config: %s: %w", EnvVulnhubScopeGuard, err)
		}
		v.ScopeGuard = &b
	}
	if s, ok := os.LookupEnv(EnvVulnhubTimeoutSeconds); ok && strings.TrimSpace(s) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return Vulnhub{}, fmt.Errorf("config: %s must be an integer", EnvVulnhubTimeoutSeconds)
		}
		v.TimeoutSeconds = n
	}
	v.BaseURL = strings.TrimSpace(v.BaseURL)
	v.APIKey = strings.TrimSpace(v.APIKey)
	v.DefaultProjectID = strings.TrimSpace(v.DefaultProjectID)
	v.InstanceID = strings.TrimSpace(v.InstanceID)
	v.AuthHeader = strings.TrimSpace(v.AuthHeader)
	v.Proxy = strings.TrimSpace(v.Proxy)
	if v.Proxy != "" {
		if _, err := selfupdate.ParseProxy(v.Proxy); err != nil {
			return Vulnhub{}, fmt.Errorf("config: vulnhub.proxy: %w", err)
		}
	}
	v.ProjectIDs = dedupeList(v.ProjectIDs)
	if v.BaseURL == "" && v.APIKey == "" {
		// Not configured: return defaults so status can report sanitized values.
		v.InstanceID = defaultString(v.InstanceID, "default")
		v.TimeoutSeconds = defaultTimeout(v.TimeoutSeconds)
		v.AuthHeader = defaultString(v.AuthHeader, "x-api-token")
		return v, nil
	}
	if v.BaseURL == "" {
		return Vulnhub{}, errors.New("config: vulnhub.baseUrl is required when vulnhub.apiKey is set")
	}
	if v.APIKey == "" {
		return Vulnhub{}, errors.New("config: vulnhub.apiKey is required when vulnhub.baseUrl is set")
	}
	base, err := normalizeVulnhubBaseURL(v.BaseURL)
	if err != nil {
		return Vulnhub{}, err
	}
	v.BaseURL = base
	v.InstanceID = defaultString(v.InstanceID, "default")
	v.TimeoutSeconds = defaultTimeout(v.TimeoutSeconds)
	if v.TimeoutSeconds > 600 {
		return Vulnhub{}, errors.New("config: vulnhub.timeoutSeconds must be ≤ 600")
	}
	v.AuthHeader = defaultString(v.AuthHeader, "x-api-token")
	switch {
	case strings.EqualFold(v.AuthHeader, "bearer"), strings.EqualFold(v.AuthHeader, "authorization"):
		v.AuthHeader = "Authorization"
	case strings.EqualFold(v.AuthHeader, "x-api-token"):
		v.AuthHeader = "x-api-token"
	}
	if v.DefaultProjectID != "" {
		if len(v.ProjectIDs) == 0 {
			v.ProjectIDs = []string{v.DefaultProjectID}
		} else if !containsString(v.ProjectIDs, v.DefaultProjectID) {
			return Vulnhub{}, errors.New("config: vulnhub.defaultProjectId must be one of vulnhub.projectIds")
		}
	}
	return v, nil
}

func defaultString(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func defaultTimeout(n int) int {
	if n <= 0 {
		return 30
	}
	return n
}

func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func dedupeList(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, p := range in {
		t := strings.TrimSpace(p)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func parseEnvBool(s string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean %q (use 1/0/true/false)", s)
	}
}

// normalizeVulnhubBaseURL mirrors client/vulnhub.NormalizeBaseURL without
// importing the client package into config.
func normalizeVulnhubBaseURL(raw string) (string, error) {
	base := strings.TrimSpace(raw)
	if base == "" {
		return "", errors.New("config: vulnhub.baseUrl is empty")
	}
	u, err := url.Parse(base)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("config: vulnhub.baseUrl must be an absolute http(s) URL")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errors.New("config: vulnhub.baseUrl must not contain credentials, query or fragment")
	}
	p := strings.TrimRight(u.Path, "/")
	if !strings.HasSuffix(p, "/api/v1") {
		p += "/api/v1"
	}
	u.Path = p
	u.RawPath = ""
	return strings.TrimRight(u.String(), "/"), nil
}
