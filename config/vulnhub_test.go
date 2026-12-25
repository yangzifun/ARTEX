package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var allVulnhubEnv = []string{
	EnvVulnhubBaseURL, EnvVulnhubAPIKey, EnvVulnhubProjectIDs,
	EnvVulnhubDefaultProject, EnvVulnhubInstanceID, EnvVulnhubAutoSubmit,
	EnvVulnhubBlockNewInRetest, EnvVulnhubBulkAsync, EnvVulnhubScopeGuard,
	EnvVulnhubTimeoutSeconds,
	EnvVulnhubAuthHeader,
	EnvVulnhubProxy,
}

func clearVulnhubEnv(t *testing.T) {
	t.Helper()
	for _, k := range allVulnhubEnv {
		t.Setenv(k, "")
	}
}

func writeVulnhubConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", p)
	return p
}

func TestLoadVulnhubFromFileAndDefaults(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example.com","apiKey":"vh_artex_abcdef123456","projectIds":["p1"," p1 ","p2"],"defaultProjectId":"p1","instanceId":"inst-1"}}`)
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatalf("LoadVulnhub: %v", err)
	}
	if v.BaseURL != "https://vh.example.com/api/v1" {
		t.Fatalf("baseUrl = %q, want normalized /api/v1", v.BaseURL)
	}
	if !v.Configured() {
		t.Fatal("expected configured")
	}
	if len(v.ProjectIDs) != 2 || v.ProjectIDs[0] != "p1" || v.ProjectIDs[1] != "p2" {
		t.Fatalf("projectIds = %v", v.ProjectIDs)
	}
	if v.DefaultProjectID != "p1" || v.InstanceID != "inst-1" {
		t.Fatalf("defaults: %+v", v)
	}
	if v.TimeoutSeconds != 30 || v.AuthHeader != "x-api-token" {
		t.Fatalf("defaults not applied: %+v", v)
	}
	// v19 (P2-4): blockNewInRetest defaults to FALSE (platform D26 relaxed).
	if v.BlockNewInRetestEnabled() || v.BulkAsyncEnabled() || v.AutoSubmit {
		t.Fatalf("boolean defaults wrong: %+v", v)
	}
	if v.MaskedAPIKey() != "…3456" {
		t.Fatalf("mask = %q", v.MaskedAPIKey())
	}
}

func TestLoadVulnhubEnvOverrides(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://file.example","apiKey":"file-key","projectIds":["fp"],"autoSubmit":false,"blockNewInRetest":true,"timeoutSeconds":30}}`)
	t.Setenv(EnvVulnhubBaseURL, "https://env.example/root/")
	t.Setenv(EnvVulnhubAPIKey, "env-key-123456")
	t.Setenv(EnvVulnhubProjectIDs, "p1, p2")
	t.Setenv(EnvVulnhubDefaultProject, "p2")
	t.Setenv(EnvVulnhubInstanceID, "env-inst")
	t.Setenv(EnvVulnhubAutoSubmit, "true")
	t.Setenv(EnvVulnhubBlockNewInRetest, "0")
	t.Setenv(EnvVulnhubBulkAsync, "1")
	t.Setenv(EnvVulnhubTimeoutSeconds, "45")
	t.Setenv(EnvVulnhubAuthHeader, "X-ARTEX-Key")
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatalf("LoadVulnhub: %v", err)
	}
	if v.BaseURL != "https://env.example/root/api/v1" || v.APIKey != "env-key-123456" {
		t.Fatalf("env base/key not applied: %+v", v)
	}
	if len(v.ProjectIDs) != 2 || v.DefaultProjectID != "p2" || v.InstanceID != "env-inst" {
		t.Fatalf("env projects: %+v", v)
	}
	if !v.AutoSubmit || v.BlockNewInRetestEnabled() || !v.BulkAsyncEnabled() || v.TimeoutSeconds != 45 || v.AuthHeader != "X-ARTEX-Key" {
		t.Fatalf("env bools/ints: %+v", v)
	}
}

func TestLoadVulnhubNotConfigured(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{}`)
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatalf("unconfigured should not error: %v", err)
	}
	if v.Configured() || v.BaseURL != "" || v.APIKey != "" {
		t.Fatalf("unexpected config: %+v", v)
	}
	// v19 (P2-4): unconfigured defaults also use blockNewInRetest=false.
	if v.InstanceID != "default" || v.TimeoutSeconds != 30 || v.BlockNewInRetestEnabled() {
		t.Fatalf("defaults: %+v", v)
	}
}

func TestLoadVulnhubValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"missing key", `{"vulnhub":{"baseUrl":"https://vh.example"}}`, "apiKey is required"},
		{"missing base", `{"vulnhub":{"apiKey":"k"}}`, "baseUrl is required"},
		{"bad scheme", `{"vulnhub":{"baseUrl":"ftp://vh.example","apiKey":"k"}}`, "http(s)"},
		{"query", `{"vulnhub":{"baseUrl":"https://vh.example/?x=1","apiKey":"k"}}`, "query"},
		{"default not allowed", `{"vulnhub":{"baseUrl":"https://vh.example","apiKey":"k","projectIds":["p1"],"defaultProjectId":"p2"}}`, "defaultProjectId"},
		{"bad timeout", `{"vulnhub":{"baseUrl":"https://vh.example","apiKey":"k","timeoutSeconds":900}}`, "timeoutSeconds"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearVulnhubEnv(t)
			writeVulnhubConfig(t, tc.body)
			_, err := LoadVulnhub()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want contains %q", err, tc.want)
			}
		})
	}
}

func TestLoadVulnhubDefaultProjectAutoListed(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example/api/v1","apiKey":"k","defaultProjectId":"p9"}}`)
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatal(err)
	}
	if len(v.ProjectIDs) != 1 || v.ProjectIDs[0] != "p9" {
		t.Fatalf("projectIds = %v", v.ProjectIDs)
	}
	if v.BaseURL != "https://vh.example/api/v1" {
		t.Fatalf("double suffix: %q", v.BaseURL)
	}
}

func TestMaskedAPIKeyShort(t *testing.T) {
	if got := (Vulnhub{APIKey: "short"}).MaskedAPIKey(); got != "***" {
		t.Fatalf("short mask = %q", got)
	}
	if got := (Vulnhub{}).MaskedAPIKey(); got != "" {
		t.Fatalf("empty mask = %q", got)
	}
}

func TestVulnhubScopeGuardDefaultAndExplicit(t *testing.T) {
	// Default: on when projectIds is non-empty, off when no project is authorized.
	if !(Vulnhub{ProjectIDs: []string{"p1"}}).ScopeGuardEnabled() {
		t.Fatal("default should enable scope guard when projectIds is non-empty")
	}
	if (Vulnhub{}).ScopeGuardEnabled() {
		t.Fatal("default should disable scope guard without projectIds")
	}
	off, on := false, true
	if (Vulnhub{ProjectIDs: []string{"p1"}, ScopeGuard: &off}).ScopeGuardEnabled() {
		t.Fatal("explicit scopeGuard=false must win over projectIds default")
	}
	if !(Vulnhub{ScopeGuard: &on}).ScopeGuardEnabled() {
		t.Fatal("explicit scopeGuard=true must enable the guard")
	}
	if (Vulnhub{ProjectIDs: []string{"p1"}, ScopeGuard: &on}).ScopeGuardEnabled() != true {
		t.Fatal("explicit scopeGuard=true with projectIds must stay enabled")
	}
}

func TestLoadVulnhubScopeGuardFromFile(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example","apiKey":"k","projectIds":["p1"],"scopeGuard":false}}`)
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatalf("LoadVulnhub: %v", err)
	}
	if v.ScopeGuard == nil || *v.ScopeGuard {
		t.Fatalf("scopeGuard = %v, want explicit false", v.ScopeGuard)
	}
	if v.ScopeGuardEnabled() {
		t.Fatal("scopeGuard:false in config must disable the guard")
	}

	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example","apiKey":"k","projectIds":["p1"]}}`)
	v, err = LoadVulnhub()
	if err != nil {
		t.Fatalf("LoadVulnhub: %v", err)
	}
	if v.ScopeGuard != nil {
		t.Fatalf("unset scopeGuard should remain nil, got %v", *v.ScopeGuard)
	}
	if !v.ScopeGuardEnabled() {
		t.Fatal("unset scopeGuard must default to enabled when projectIds is non-empty")
	}
}

func TestLoadVulnhubScopeGuardEnvOverride(t *testing.T) {
	clearVulnhubEnv(t)
	writeVulnhubConfig(t, `{"vulnhub":{"baseUrl":"https://vh.example","apiKey":"k","projectIds":["p1"],"scopeGuard":true}}`)
	t.Setenv(EnvVulnhubScopeGuard, "0")
	v, err := LoadVulnhub()
	if err != nil {
		t.Fatalf("LoadVulnhub: %v", err)
	}
	if v.ScopeGuardEnabled() {
		t.Fatal("ARTEX_VULNHUB_SCOPE_GUARD=0 must override config true")
	}

	t.Setenv(EnvVulnhubScopeGuard, "true")
	v, err = LoadVulnhub()
	if err != nil {
		t.Fatalf("LoadVulnhub: %v", err)
	}
	if !v.ScopeGuardEnabled() {
		t.Fatal("ARTEX_VULNHUB_SCOPE_GUARD=true must enable the guard")
	}

	t.Setenv(EnvVulnhubScopeGuard, "maybe")
	if _, err := LoadVulnhub(); err == nil || !strings.Contains(err.Error(), EnvVulnhubScopeGuard) {
		t.Fatalf("invalid scope guard env err = %v", err)
	}
}
