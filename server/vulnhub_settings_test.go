package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/config"
)

const (
	settingsTestOldKey = "vh_at_old_key_0123456789abcdef" // hint …cdef
	settingsTestNewKey = "vh_at_new_key_fedcba9876543210" // hint …3210

	settingsTestInitialConfig = `{
  "database": {"host": "127.0.0.1", "port": 5433, "dbname": "artex", "sslmode": "disable"},
  "task_user_agents": [{"match": "example", "ua": "CustomUA/1.0"}],
  "_comment": "keep this unknown top-level key",
  "unknown_top": {"nested": [1, 2, 3], "flag": false, "text": "保留"},
  "vulnhub": {
    "baseUrl": "https://vulnhub.example.com/api/v1",
    "apiKey": "` + settingsTestOldKey + `",
    "projectIds": ["p1", "p2"],
    "defaultProjectId": "p1",
    "instanceId": "artex-test",
    "autoSubmit": false,
    "blockNewInRetest": true,
    "bulkAsync": false,
    "scopeGuard": true,
    "timeoutSeconds": 45,
    "authHeader": "x-api-token",
    "futureSetting": {"keep": "me", "n": 7}
  }
}`

	// Same configured block without scopeGuard: effective ScopeGuardEnabled() is
	// true because projectIds is non-empty.
	settingsTestNoScopeGuardConfig = `{"vulnhub":{"baseUrl":"https://vulnhub.example.com/api/v1","apiKey":"` + settingsTestOldKey + `","projectIds":["p1","p2"],"defaultProjectId":"p1","instanceId":"artex-test","autoSubmit":false,"blockNewInRetest":true,"bulkAsync":false,"timeoutSeconds":45}}`

	// Explicit scopeGuard=false wins over the non-empty projectIds default.
	settingsTestGuardOffConfig = `{"vulnhub":{"baseUrl":"https://vulnhub.example.com/api/v1","apiKey":"` + settingsTestOldKey + `","projectIds":["p1","p2"],"defaultProjectId":"p1","instanceId":"artex-test","autoSubmit":false,"blockNewInRetest":true,"bulkAsync":false,"scopeGuard":false,"timeoutSeconds":45}}`
)

// clearVulnhubSettingsEnv neutralizes every ARTEX_VULNHUB_* variable inherited
// from the developer/CI environment so GET/effective values are deterministic.
// t.Setenv restores the original values at test cleanup.
func clearVulnhubSettingsEnv(t *testing.T) {
	t.Helper()
	var names []string
	for _, kv := range os.Environ() {
		name, _, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(name, "ARTEX_VULNHUB_") {
			names = append(names, name)
		}
	}
	for _, name := range names {
		t.Setenv(name, "")
	}
	// Also neutralize documented knobs that may not be present in this process.
	for _, name := range []string{
		config.EnvVulnhubBaseURL, config.EnvVulnhubAPIKey, config.EnvVulnhubProjectIDs,
		config.EnvVulnhubDefaultProject, config.EnvVulnhubInstanceID,
		config.EnvVulnhubAutoSubmit, config.EnvVulnhubBlockNewInRetest,
		config.EnvVulnhubBulkAsync, config.EnvVulnhubScopeGuard,
		config.EnvVulnhubTimeoutSeconds, config.EnvVulnhubAuthHeader,
		"ARTEX_VULNHUB_HEARTBEAT_SECONDS", "ARTEX_VULNHUB_EGRESS_IP",
		"ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS",
	} {
		t.Setenv(name, "")
	}
}

// writeVulnhubSettingsConfig creates a temp config file (or, when body is empty,
// leaves it missing), points ARTEX_CONFIG at it and clears VulnHub env overrides.
func writeVulnhubSettingsConfig(t *testing.T, body string) (path, dir string) {
	t.Helper()
	clearVulnhubSettingsEnv(t)
	dir = t.TempDir()
	path = filepath.Join(dir, "config.json")
	if body != "" {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	t.Setenv("ARTEX_CONFIG", path)
	return path, dir
}

func doVulnhubSettingsRequest(t *testing.T, s *Server, method, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/api/vulnhub/settings", strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	switch method {
	case http.MethodGet:
		s.vulnhubSettingsGet(rec, req)
	case http.MethodPut:
		s.vulnhubSettingsPut(rec, req)
	default:
		t.Fatalf("unsupported method %s", method)
	}
	return rec
}

func decodeVulnhubSettingsView(t *testing.T, rec *httptest.ResponseRecorder) vulnhubSettingsView {
	t.Helper()
	var view vulnhubSettingsView
	if err := json.Unmarshal(rec.Body.Bytes(), &view); err != nil {
		t.Fatalf("decode settings view %q: %v", rec.Body.String(), err)
	}
	return view
}

func decodeVulnhubSettingsPutResponse(t *testing.T, rec *httptest.ResponseRecorder) vulnhubSettingsPutResponse {
	t.Helper()
	var resp vulnhubSettingsPutResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode put response %q: %v", rec.Body.String(), err)
	}
	return resp
}

func decodeVulnhubJSONObject(t *testing.T, raw []byte, what string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("decode %s %q: %v", what, string(raw), err)
	}
	return m
}

func settingsJSONEqual(t *testing.T, label string, got, want json.RawMessage) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("%s: decode got: %v", label, err)
	}
	if err := json.Unmarshal(want, &w); err != nil {
		t.Fatalf("%s: decode want: %v", label, err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("%s changed: got %s, want %s", label, string(got), string(want))
	}
}

func assertNoSettingsTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read config dir: %v", err)
	}
	for _, e := range entries {
		if e.Name() != "config.json" {
			t.Fatalf("unexpected leftover file in config dir: %q", e.Name())
		}
	}
}

// --- GET ---------------------------------------------------------------------

func TestVulnhubSettingsGetShapeAndMasking(t *testing.T) {
	path, _ := writeVulnhubSettingsConfig(t, settingsTestInitialConfig)
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, settingsTestOldKey) {
		t.Fatalf("GET leaked the API key: %s", body)
	}

	m := decodeVulnhubJSONObject(t, rec.Body.Bytes(), "GET settings")
	expected := []string{
		"ok", "configured", "config_path", "base_url", "api_key_set", "api_key_hint",
		"project_ids", "default_project_id", "instance_id", "auto_submit",
		"block_new_in_retest", "bulk_async", "scope_guard", "timeout_seconds",
		"env_overrides", "auth_header_set", "proxy",
	}
	for _, k := range expected {
		if _, ok := m[k]; !ok {
			t.Errorf("missing field %q in GET response: %s", k, body)
		}
	}
	allowed := map[string]bool{"config_error": true}
	for _, k := range expected {
		allowed[k] = true
	}
	for k := range m {
		if !allowed[k] {
			t.Errorf("unexpected extra field %q in GET response", k)
		}
	}
	if _, ok := m["api_key"]; ok {
		t.Fatal("GET response must not contain api_key")
	}
	if _, ok := m["config_error"]; ok {
		t.Fatalf("unexpected config_error: %v", m["config_error"])
	}
	// Arrays must be JSON arrays, not null.
	if _, ok := m["project_ids"].([]any); !ok {
		t.Fatalf("project_ids is not a JSON array: %T %v", m["project_ids"], m["project_ids"])
	}
	if _, ok := m["env_overrides"].([]any); !ok {
		t.Fatalf("env_overrides is not a JSON array: %T %v", m["env_overrides"], m["env_overrides"])
	}

	view := decodeVulnhubSettingsView(t, rec)
	if !view.OK || !view.Configured {
		t.Fatalf("ok/configured = %v/%v, want true/true", view.OK, view.Configured)
	}
	if filepath.Clean(view.ConfigPath) != filepath.Clean(path) || !filepath.IsAbs(view.ConfigPath) {
		t.Fatalf("config_path = %q, want absolute %q", view.ConfigPath, path)
	}
	if view.BaseURL != "https://vulnhub.example.com/api/v1" {
		t.Fatalf("base_url = %q", view.BaseURL)
	}
	if !view.APIKeySet || view.APIKeyHint != "…cdef" {
		t.Fatalf("api_key_set/hint = %v/%q, want true/…cdef", view.APIKeySet, view.APIKeyHint)
	}
	if !reflect.DeepEqual(view.ProjectIDs, []string{"p1", "p2"}) {
		t.Fatalf("project_ids = %v", view.ProjectIDs)
	}
	if view.DefaultProjectID != "p1" || view.InstanceID != "artex-test" {
		t.Fatalf("default/instance = %q/%q", view.DefaultProjectID, view.InstanceID)
	}
	if view.AutoSubmit || !view.BlockNewInRetest || view.BulkAsync || !view.ScopeGuard {
		t.Fatalf("booleans: auto=%v block=%v bulk=%v scope=%v", view.AutoSubmit, view.BlockNewInRetest, view.BulkAsync, view.ScopeGuard)
	}
	if view.TimeoutSeconds != 45 {
		t.Fatalf("timeout_seconds = %d, want 45", view.TimeoutSeconds)
	}
	if len(view.EnvOverrides) != 0 {
		t.Fatalf("env_overrides = %v, want empty", view.EnvOverrides)
	}
	if view.AuthHeaderSet {
		t.Fatal("auth_header_set = true for the default x-api-token header, want false")
	}
	if view.ConfigError != "" {
		t.Fatalf("config_error = %q", view.ConfigError)
	}
	if view.APIKeyHint == settingsTestOldKey || view.APIKeyHint == "" {
		t.Fatalf("api_key_hint = %q", view.APIKeyHint)
	}
}

func TestVulnhubSettingsGetMissingConfigDefaults(t *testing.T) {
	path, _ := writeVulnhubSettingsConfig(t, "") // file does not exist
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected missing config file, stat err = %v", err)
	}
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	view := decodeVulnhubSettingsView(t, rec)
	if !view.OK || view.Configured || view.APIKeySet || view.APIKeyHint != "" {
		t.Fatalf("missing-config view = %+v", view)
	}
	if view.BaseURL != "" || view.DefaultProjectID != "" || view.InstanceID != "default" {
		t.Fatalf("missing-config strings = %+v", view)
	}
	if view.ProjectIDs == nil || len(view.ProjectIDs) != 0 {
		t.Fatalf("project_ids = %#v, want non-nil empty slice", view.ProjectIDs)
	}
	if view.EnvOverrides == nil || len(view.EnvOverrides) != 0 {
		t.Fatalf("env_overrides = %#v, want non-nil empty slice", view.EnvOverrides)
	}
	// v19 (P2-4): missing-config default blockNewInRetest=false.
	if view.AutoSubmit || view.BlockNewInRetest || view.BulkAsync || view.ScopeGuard {
		t.Fatalf("default booleans = %+v", view)
	}
	if view.TimeoutSeconds != 30 || view.AuthHeaderSet || view.ConfigError != "" {
		t.Fatalf("defaults = %+v", view)
	}
	if filepath.IsAbs(view.ConfigPath) == false {
		t.Fatalf("config_path should be absolute even when missing: %q", view.ConfigPath)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("GET must not create the missing config file, stat err = %v", err)
	}
}

func TestVulnhubSettingsGetEnvOverrides(t *testing.T) {
	_, _ = writeVulnhubSettingsConfig(t, settingsTestInitialConfig)
	t.Setenv(config.EnvVulnhubBaseURL, "https://env.example.com/root/")
	t.Setenv(config.EnvVulnhubAPIKey, "vh_at_env_key_zzzz9999")
	t.Setenv(config.EnvVulnhubProjectIDs, "p9, p8, p9")
	t.Setenv(config.EnvVulnhubDefaultProject, "p9")
	t.Setenv(config.EnvVulnhubAutoSubmit, "true")
	t.Setenv(config.EnvVulnhubBlockNewInRetest, "0")
	t.Setenv(config.EnvVulnhubBulkAsync, "1")
	t.Setenv(config.EnvVulnhubScopeGuard, "0")
	t.Setenv(config.EnvVulnhubTimeoutSeconds, "75")
	t.Setenv(config.EnvVulnhubAuthHeader, "X-ARTEX-Key")
	t.Setenv("ARTEX_VULNHUB_EGRESS_IP", "203.0.113.9")
	// A whitespace-only value is not "set" for override reporting.
	t.Setenv("ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS", "   ")

	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, secret := range []string{"vh_at_env_key_zzzz9999", "203.0.113.9"} {
		if strings.Contains(body, secret) {
			t.Fatalf("GET leaked env value %q: %s", secret, body)
		}
	}
	view := decodeVulnhubSettingsView(t, rec)
	if !view.Configured || !view.APIKeySet || view.APIKeyHint != "…9999" {
		t.Fatalf("env key state: %+v", view)
	}
	if view.BaseURL != "https://env.example.com/root/api/v1" {
		t.Fatalf("base_url = %q", view.BaseURL)
	}
	if !reflect.DeepEqual(view.ProjectIDs, []string{"p9", "p8"}) {
		t.Fatalf("project_ids = %v", view.ProjectIDs)
	}
	if view.DefaultProjectID != "p9" || view.InstanceID != "artex-test" || view.TimeoutSeconds != 75 {
		t.Fatalf("effective strings/timeout = %+v", view)
	}
	if !view.AutoSubmit || view.BlockNewInRetest || !view.BulkAsync || view.ScopeGuard {
		t.Fatalf("effective booleans = auto:%v block:%v bulk:%v scope:%v", view.AutoSubmit, view.BlockNewInRetest, view.BulkAsync, view.ScopeGuard)
	}
	if !view.AuthHeaderSet {
		t.Fatal("auth_header_set = false with custom X-ARTEX-Key env override")
	}
	wantOverrides := []string{
		"ARTEX_VULNHUB_API_KEY",
		"ARTEX_VULNHUB_AUTH_HEADER",
		"ARTEX_VULNHUB_AUTO_SUBMIT",
		"ARTEX_VULNHUB_BASE_URL",
		"ARTEX_VULNHUB_BLOCK_NEW_IN_RETEST",
		"ARTEX_VULNHUB_BULK_ASYNC",
		"ARTEX_VULNHUB_DEFAULT_PROJECT_ID",
		"ARTEX_VULNHUB_EGRESS_IP",
		"ARTEX_VULNHUB_PROJECT_IDS",
		"ARTEX_VULNHUB_SCOPE_GUARD",
		"ARTEX_VULNHUB_TIMEOUT_SECONDS",
	}
	if !reflect.DeepEqual(view.EnvOverrides, wantOverrides) {
		t.Fatalf("env_overrides = %v, want %v", view.EnvOverrides, wantOverrides)
	}
}

func TestVulnhubSettingsGetInvalidEffectiveConfig(t *testing.T) {
	_, _ = writeVulnhubSettingsConfig(t, settingsTestInitialConfig)
	t.Setenv(config.EnvVulnhubScopeGuard, "maybe")
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	view := decodeVulnhubSettingsView(t, rec)
	if !view.OK || view.Configured {
		t.Fatalf("ok/configured = %v/%v, want true/false", view.OK, view.Configured)
	}
	if !strings.Contains(view.ConfigError, config.EnvVulnhubScopeGuard) {
		t.Fatalf("config_error = %q, want mention of %s", view.ConfigError, config.EnvVulnhubScopeGuard)
	}
	if view.BaseURL != "" || view.APIKeySet || view.APIKeyHint != "" {
		t.Fatalf("invalid config leaked effective values: %+v", view)
	}
	if view.ProjectIDs == nil || view.EnvOverrides == nil {
		t.Fatalf("arrays must not be null: %+v", view)
	}
	// v19 (P2-4): fallback default blockNewInRetest=false (platform D26).
	if view.BlockNewInRetest || view.TimeoutSeconds != 30 || view.InstanceID != "default" {
		t.Fatalf("fallback defaults = %+v", view)
	}
	if rec.Body.Len() == 0 || strings.Contains(rec.Body.String(), settingsTestOldKey) {
		t.Fatal("invalid-config GET must stay non-empty and never leak the file API key")
	}
}

// --- PUT: round trip / persistence / masking ---------------------------------

func TestVulnhubSettingsPutRoundTripPreservesFile(t *testing.T) {
	path, dir := writeVulnhubSettingsConfig(t, settingsTestInitialConfig)
	beforeBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	beforeMap := map[string]json.RawMessage{}
	if err := json.Unmarshal(beforeBytes, &beforeMap); err != nil {
		t.Fatal(err)
	}

	putBody := `{
      "base_url": "  https://vulnhub-new.example.com  ",
      "api_key": "",
      "project_ids": [" p2 ", "p1", "p2", "", "p3"],
      "default_project_id": "p2",
      "instance_id": "artex-renamed",
      "auto_submit": true,
      "block_new_in_retest": false,
      "bulk_async": true,
      "scope_guard": true,
      "timeout_seconds": 120,
      "auth_header": "X-ARTEX-Key",
      "restart": false
    }`
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, putBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), settingsTestOldKey) {
		t.Fatalf("PUT response leaked the API key: %s", rec.Body.String())
	}
	resp := decodeVulnhubSettingsPutResponse(t, rec)
	if !resp.OK || !resp.Saved {
		t.Fatalf("ok/saved = %v/%v, want true/true", resp.OK, resp.Saved)
	}
	// base_url and project_ids changed in the file.
	if !resp.RestartRequired {
		t.Fatal("restart_required = false, want true after base_url/project_ids change")
	}
	if resp.RestartRequested {
		t.Fatal("restart_requested = true with restart=false")
	}
	view := resp.Settings
	if !view.Configured || view.BaseURL != "https://vulnhub-new.example.com/api/v1" {
		t.Fatalf("settings base_url = %q configured=%v", view.BaseURL, view.Configured)
	}
	if !reflect.DeepEqual(view.ProjectIDs, []string{"p2", "p1", "p3"}) {
		t.Fatalf("settings project_ids = %v", view.ProjectIDs)
	}
	if view.DefaultProjectID != "p2" || view.InstanceID != "artex-renamed" {
		t.Fatalf("settings strings = %q/%q", view.DefaultProjectID, view.InstanceID)
	}
	if !view.AutoSubmit || view.BlockNewInRetest || !view.BulkAsync || !view.ScopeGuard {
		t.Fatalf("settings booleans = %+v", view)
	}
	if view.TimeoutSeconds != 120 || !view.AuthHeaderSet {
		t.Fatalf("settings timeout/auth = %d/%v", view.TimeoutSeconds, view.AuthHeaderSet)
	}
	if !view.APIKeySet || view.APIKeyHint != "…cdef" {
		t.Fatalf("blank api_key must keep the old key: set=%v hint=%q", view.APIKeySet, view.APIKeyHint)
	}

	// --- file assertions ---
	afterBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	var afterMap map[string]json.RawMessage
	if err := json.Unmarshal(afterBytes, &afterMap); err != nil {
		t.Fatalf("saved config is not a JSON object: %v\n%s", err, afterBytes)
	}
	if len(afterMap) != len(beforeMap) {
		t.Fatalf("top-level key count changed: before=%d after=%d", len(beforeMap), len(afterMap))
	}
	for _, key := range []string{"database", "task_user_agents", "_comment", "unknown_top"} {
		got, ok := afterMap[key]
		if !ok {
			t.Fatalf("unknown top-level key %q was dropped", key)
		}
		settingsJSONEqual(t, "top-level "+key, got, beforeMap[key])
	}
	if _, ok := afterMap["vulnhub"]; !ok {
		t.Fatal("vulnhub block missing after save")
	}

	var saved struct {
		BaseURL          string   `json:"baseUrl"`
		APIKey           string   `json:"apiKey"`
		ProjectIDs       []string `json:"projectIds"`
		DefaultProjectID string   `json:"defaultProjectId"`
		InstanceID       string   `json:"instanceId"`
		AutoSubmit       bool     `json:"autoSubmit"`
		BlockNewInRetest *bool    `json:"blockNewInRetest"`
		BulkAsync        *bool    `json:"bulkAsync"`
		ScopeGuard       *bool    `json:"scopeGuard"`
		TimeoutSeconds   int      `json:"timeoutSeconds"`
		AuthHeader       string   `json:"authHeader"`
	}
	if err := json.Unmarshal(afterMap["vulnhub"], &saved); err != nil {
		t.Fatalf("decode saved vulnhub block: %v", err)
	}
	if saved.BaseURL != "https://vulnhub-new.example.com" {
		t.Fatalf("saved baseUrl = %q, want trimmed as provided (no normalized suffix)", saved.BaseURL)
	}
	if saved.APIKey != settingsTestOldKey {
		t.Fatalf("blank api_key did not preserve the saved key (got %q)", saved.APIKey)
	}
	if !reflect.DeepEqual(saved.ProjectIDs, []string{"p2", "p1", "p3"}) {
		t.Fatalf("saved projectIds = %v, want trimmed/deduped order p2,p1,p3", saved.ProjectIDs)
	}
	if saved.DefaultProjectID != "p2" || saved.InstanceID != "artex-renamed" || saved.TimeoutSeconds != 120 || saved.AuthHeader != "X-ARTEX-Key" {
		t.Fatalf("saved scalar fields: %+v", saved)
	}
	if !saved.AutoSubmit || saved.BlockNewInRetest == nil || *saved.BlockNewInRetest || saved.BulkAsync == nil || !*saved.BulkAsync || saved.ScopeGuard == nil || !*saved.ScopeGuard {
		t.Fatalf("saved booleans not applied: %+v", saved)
	}

	// Unknown nested fields in the vulnhub block also survive.
	var beforeVH, afterVH map[string]json.RawMessage
	if err := json.Unmarshal(beforeMap["vulnhub"], &beforeVH); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(afterMap["vulnhub"], &afterVH); err != nil {
		t.Fatal(err)
	}
	if got, ok := afterVH["futureSetting"]; !ok {
		t.Fatal("unknown nested vulnhub.futureSetting was dropped")
	} else {
		settingsJSONEqual(t, "vulnhub.futureSetting", got, beforeVH["futureSetting"])
	}

	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := st.Mode().Perm(); got != 0o600 {
			t.Fatalf("saved config mode = %#o, want 0600", got)
		}
	} else if st, err := os.Stat(path); err != nil || st.Mode().Perm()&0o200 == 0 {
		t.Fatalf("saved config must remain writable on Windows: %v %v", st, err)
	}
	assertNoSettingsTempFiles(t, dir)

	// A fresh GET reflects the same view and still never exposes the key.
	getRec := doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET after save status = %d", getRec.Code)
	}
	if strings.Contains(getRec.Body.String(), settingsTestOldKey) {
		t.Fatalf("GET after save leaked API key: %s", getRec.Body.String())
	}
	afterView := decodeVulnhubSettingsView(t, getRec)
	if afterView.APIKeyHint != "…cdef" || afterView.BaseURL != "https://vulnhub-new.example.com/api/v1" {
		t.Fatalf("GET after save = %+v", afterView)
	}

	// A second save with only auto_submit and timeout_seconds=0 (keep existing):
	// no restart, all other fields stay, no temp files.
	second := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"auto_submit": false, "timeout_seconds": 0}`)
	if second.Code != http.StatusOK {
		t.Fatalf("second save status = %d body=%s", second.Code, second.Body.String())
	}
	secondResp := decodeVulnhubSettingsPutResponse(t, second)
	if secondResp.RestartRequired || secondResp.RestartRequested || !secondResp.Saved {
		t.Fatalf("second save flags = %+v", secondResp)
	}
	if secondResp.Settings.TimeoutSeconds != 120 {
		t.Fatalf("timeout_seconds=0 should keep existing 120, got %d", secondResp.Settings.TimeoutSeconds)
	}
	if secondResp.Settings.AutoSubmit {
		t.Fatal("auto_submit=false was not applied")
	}
	if secondResp.Settings.APIKeyHint != "…cdef" || !reflect.DeepEqual(secondResp.Settings.ProjectIDs, []string{"p2", "p1", "p3"}) {
		t.Fatalf("second save lost unrelated fields: %+v", secondResp.Settings)
	}
	assertNoSettingsTempFiles(t, dir)
}

func TestVulnhubSettingsPutAPIKeyRotation(t *testing.T) {
	path, dir := writeVulnhubSettingsConfig(t, settingsTestInitialConfig)

	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"api_key":"`+settingsTestNewKey+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), settingsTestNewKey) || strings.Contains(rec.Body.String(), settingsTestOldKey) {
		t.Fatalf("PUT response leaked an API key: %s", rec.Body.String())
	}
	resp := decodeVulnhubSettingsPutResponse(t, rec)
	if !resp.RestartRequired {
		t.Fatal("restart_required = false after API key change, want true")
	}
	if !resp.Settings.APIKeySet || resp.Settings.APIKeyHint != "…3210" {
		t.Fatalf("settings key state = set:%v hint:%q", resp.Settings.APIKeySet, resp.Settings.APIKeyHint)
	}
	// Other fields are kept (the request omitted them).
	if resp.Settings.BaseURL != "https://vulnhub.example.com/api/v1" || !reflect.DeepEqual(resp.Settings.ProjectIDs, []string{"p1", "p2"}) {
		t.Fatalf("omitted fields not kept: %+v", resp.Settings)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vulnhub struct {
			APIKey string `json:"apiKey"`
		} `json:"vulnhub"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if file.Vulnhub.APIKey != settingsTestNewKey {
		t.Fatalf("file apiKey not updated (got %q)", file.Vulnhub.APIKey)
	}
	if !bytes.Contains(data, []byte(settingsTestNewKey)) {
		t.Fatal("new key should be persisted to the config file")
	}

	getRec := doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET status = %d", getRec.Code)
	}
	body := getRec.Body.String()
	if strings.Contains(body, settingsTestNewKey) || strings.Contains(body, settingsTestOldKey) {
		t.Fatalf("GET leaked an API key: %s", body)
	}
	view := decodeVulnhubSettingsView(t, getRec)
	if view.APIKeyHint != "…3210" || !view.APIKeySet {
		t.Fatalf("GET key state = set:%v hint:%q", view.APIKeySet, view.APIKeyHint)
	}
	if _, ok := decodeVulnhubJSONObject(t, getRec.Body.Bytes(), "GET settings")["api_key"]; ok {
		t.Fatal("GET must not expose an api_key field")
	}

	// Saving the same key again is a no-op for restart purposes.
	again := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"api_key":"`+settingsTestNewKey+`"}`)
	if again.Code != http.StatusOK {
		t.Fatalf("repeat save status = %d body=%s", again.Code, again.Body.String())
	}
	if decodeVulnhubSettingsPutResponse(t, again).RestartRequired {
		t.Fatal("restart_required = true when saving the same key again")
	}
	assertNoSettingsTempFiles(t, dir)
}

func TestVulnhubSettingsPutValidation(t *testing.T) {
	tooManyProjects := func(n int) string {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf("project-%03d", i)
		}
		b, _ := json.Marshal(map[string]any{"project_ids": ids})
		return string(b)
	}
	longKey := "vh_at_" + strings.Repeat("x", 251) // 257 bytes > 256
	cases := []struct {
		name    string
		body    string
		field   string
		wantMsg string
		secret  string // must never be echoed in the error response
	}{
		{"empty base_url", `{"base_url":""}`, "base_url", "required", ""},
		{"base_url wrong scheme", `{"base_url":"ftp://vulnhub.example.com"}`, "base_url", "http(s)", ""},
		{"base_url no host", `{"base_url":"https:///api/v1"}`, "base_url", "http(s)", ""},
		{"base_url query string", `{"base_url":"https://vulnhub.example.com/api/v1?x=1"}`, "base_url", "query", ""},
		{"base_url credentials", `{"base_url":"https://user:pass@vulnhub.example.com"}`, "base_url", "credentials", ""},
		{"api_key wrong prefix", `{"api_key":"bad_key_0123456789abcdef"}`, "api_key", "vh_at_", "bad_key_0123456789abcdef"},
		{"api_key too short", `{"api_key":"vh_at_123456789"}`, "api_key", "16-256", "vh_at_123456789"},
		{"api_key too long", `{"api_key":"` + longKey + `"}`, "api_key", "16-256", longKey},
		{"default project not in list", `{"project_ids":["p1"],"default_project_id":"p9"}`, "default_project_id", "one of project_ids", ""},
		{"default project with empty list", `{"project_ids":[],"default_project_id":"p1"}`, "default_project_id", "one of project_ids", ""},
		{"timeout too high", `{"timeout_seconds":301}`, "timeout_seconds", "between 1 and 300", ""},
		{"timeout negative", `{"timeout_seconds":-1}`, "timeout_seconds", "between 1 and 300", ""},
		{"instance id too long", `{"instance_id":"` + strings.Repeat("i", 201) + `"}`, "instance_id", "at most 200", ""},
		{"too many project ids", tooManyProjects(501), "project_ids", "at most 500", ""},
		{"bad auth header", `{"auth_header":"bad header"}`, "auth_header", "valid HTTP header", ""},
		{"malformed json", `{"auto_submit":`, "body", "invalid JSON", ""},
		{"wrong field type", `{"auto_submit":"yes"}`, "body", "invalid JSON", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, dir := writeVulnhubSettingsConfig(t, settingsTestInitialConfig)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
			body := rec.Body.String()
			if tc.secret != "" && strings.Contains(body, tc.secret) {
				t.Fatalf("validation error echoed submitted api_key: %s", body)
			}
			var e struct {
				Error   string         `json:"error"`
				Code    string         `json:"code"`
				Details map[string]any `json:"details"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
				t.Fatalf("decode error body %q: %v", body, err)
			}
			if e.Code != "INVALID_SETTINGS" {
				t.Fatalf("code = %q, want INVALID_SETTINGS", e.Code)
			}
			if e.Error == "" || !strings.Contains(strings.ToLower(e.Error), strings.ToLower(tc.wantMsg)) {
				t.Fatalf("error = %q, want it to mention %q", e.Error, tc.wantMsg)
			}
			if got, _ := e.Details["field"].(string); got != tc.field {
				t.Fatalf("details.field = %q, want %q (body=%s)", got, tc.field, body)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("failed validation must not modify config.json")
			}
			assertNoSettingsTempFiles(t, dir)
		})
	}
}

func TestVulnhubSettingsPutRequiresAPIKeyOrEnvOverride(t *testing.T) {
	path, dir := writeVulnhubSettingsConfig(t, `{}`)
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"base_url":"https://vulnhub.example.com"}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var e struct {
		Error   string         `json:"error"`
		Code    string         `json:"code"`
		Details map[string]any `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatal(err)
	}
	if e.Code != "INVALID_SETTINGS" || e.Details["field"] != "api_key" {
		t.Fatalf("error = %+v", e)
	}
	if strings.TrimSpace(e.Error) == "" {
		t.Fatal("missing api_key error message")
	}
	if b, _ := os.ReadFile(path); string(bytes.TrimSpace(b)) != "{}" {
		t.Fatalf("rejected save changed config file: %s", b)
	}
	assertNoSettingsTempFiles(t, dir)

	// When the key comes from ARTEX_VULNHUB_API_KEY, a blank file key is valid:
	// the resulting effective config is configured and the secret is still never
	// returned.
	t.Setenv(config.EnvVulnhubAPIKey, "vh_at_env_only_key_5678")
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"base_url":"https://vulnhub.example.com"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("env-key save status = %d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "vh_at_env_only_key_5678") {
		t.Fatalf("PUT response leaked env API key: %s", rec.Body.String())
	}
	resp := decodeVulnhubSettingsPutResponse(t, rec)
	if !resp.Saved {
		t.Fatal("saved = false")
	}
	if resp.Settings.BaseURL != "https://vulnhub.example.com/api/v1" || !resp.Settings.Configured {
		t.Fatalf("effective settings = %+v", resp.Settings)
	}
	if !resp.Settings.APIKeySet || resp.Settings.APIKeyHint != "…5678" {
		t.Fatalf("env-key state = set:%v hint:%q", resp.Settings.APIKeySet, resp.Settings.APIKeyHint)
	}
	if !reflect.DeepEqual(resp.Settings.EnvOverrides, []string{config.EnvVulnhubAPIKey}) {
		t.Fatalf("env_overrides = %v", resp.Settings.EnvOverrides)
	}
	if !resp.RestartRequired {
		t.Fatal("restart_required = false after base_url change, want true")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Vulnhub struct {
			BaseURL string `json:"baseUrl"`
			APIKey  string `json:"apiKey"`
		} `json:"vulnhub"`
	}
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Vulnhub.BaseURL != "https://vulnhub.example.com" || saved.Vulnhub.APIKey != "" {
		t.Fatalf("saved file = %+v, want trimmed baseUrl and no file key", saved.Vulnhub)
	}
	assertNoSettingsTempFiles(t, dir)
}

func TestVulnhubSettingsPutCreatesMissingConfigFile(t *testing.T) {
	path, dir := writeVulnhubSettingsConfig(t, "") // no file yet
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected missing file, stat err=%v", err)
	}
	body := `{
      "base_url": "https://vulnhub.example.com",
      "api_key": "` + settingsTestOldKey + `",
      "project_ids": ["p1", "p2"],
      "default_project_id": "p2",
      "instance_id": "artex-new",
      "auto_submit": true,
      "block_new_in_retest": false,
      "bulk_async": true,
      "scope_guard": false,
      "timeout_seconds": 60
    }`
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeVulnhubSettingsPutResponse(t, rec)
	if !resp.Saved || !resp.RestartRequired || resp.RestartRequested {
		t.Fatalf("flags = %+v", resp)
	}
	if !resp.Settings.Configured || resp.Settings.BaseURL != "https://vulnhub.example.com/api/v1" {
		t.Fatalf("settings = %+v", resp.Settings)
	}
	if resp.Settings.APIKeyHint != "…cdef" || !resp.Settings.APIKeySet {
		t.Fatalf("settings key = %+v", resp.Settings)
	}
	if !reflect.DeepEqual(resp.Settings.ProjectIDs, []string{"p1", "p2"}) || resp.Settings.DefaultProjectID != "p2" {
		t.Fatalf("settings projects = %+v", resp.Settings)
	}
	if !resp.Settings.AutoSubmit || resp.Settings.BlockNewInRetest || !resp.Settings.BulkAsync || resp.Settings.ScopeGuard || resp.Settings.TimeoutSeconds != 60 || resp.Settings.InstanceID != "artex-new" {
		t.Fatalf("settings values = %+v", resp.Settings)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("missing config file was not created: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("created config is not JSON: %v\n%s", err, data)
	}
	if len(raw) != 1 {
		t.Fatalf("fresh config should contain only the vulnhub block, got %d keys: %s", len(raw), data)
	}
	if _, ok := raw["vulnhub"]; !ok {
		t.Fatalf("created config has no vulnhub block: %s", data)
	}
	if strings.Contains(string(data), settingsTestOldKey) == false {
		t.Fatal("created config should contain the newly supplied key")
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("created config mode = %#o, want 0600", st.Mode().Perm())
		}
	}
	assertNoSettingsTempFiles(t, dir)

	// GET on the freshly created file yields the same effective settings.
	getRec := doVulnhubSettingsRequest(t, &Server{}, http.MethodGet, "")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET status = %d", getRec.Code)
	}
	view := decodeVulnhubSettingsView(t, getRec)
	if !view.Configured || view.BaseURL != "https://vulnhub.example.com/api/v1" || view.APIKeyHint != "…cdef" {
		t.Fatalf("GET after create = %+v", view)
	}
	if view.ScopeGuard || view.BlockNewInRetest || !view.AutoSubmit || !view.BulkAsync {
		t.Fatalf("GET after create booleans = %+v", view)
	}
	if strings.Contains(getRec.Body.String(), settingsTestOldKey) {
		t.Fatal("GET after create leaked API key")
	}
}

// --- PUT: restart semantics ---------------------------------------------------

func TestVulnhubSettingsRestartRequired(t *testing.T) {
	cases := []struct {
		name      string
		config    string
		body      string
		want      bool
		alsoCheck func(t *testing.T, resp vulnhubSettingsPutResponse)
	}{
		{
			name: "auto_submit only", config: settingsTestInitialConfig,
			body: `{"auto_submit": true}`, want: false,
			alsoCheck: func(t *testing.T, resp vulnhubSettingsPutResponse) {
				if !resp.Settings.AutoSubmit {
					t.Fatal("auto_submit=true was not applied")
				}
			},
		},
		{name: "block_new_in_retest only", config: settingsTestInitialConfig, body: `{"block_new_in_retest": false}`, want: false},
		{name: "bulk_async only", config: settingsTestInitialConfig, body: `{"bulk_async": true}`, want: false},
		{name: "timeout only", config: settingsTestInitialConfig, body: `{"timeout_seconds": 90}`, want: false},
		{name: "instance id only", config: settingsTestInitialConfig, body: `{"instance_id": "artex-2"}`, want: false},
		{name: "default project only", config: settingsTestInitialConfig, body: `{"default_project_id": "p2"}`, want: false},
		{name: "auth header only", config: settingsTestInitialConfig, body: `{"auth_header": "X-ARTEX-Key"}`, want: false},
		{name: "identical save", config: settingsTestInitialConfig, body: `{"base_url": "https://vulnhub.example.com/api/v1", "project_ids": ["p1", "p2"], "scope_guard": true, "auto_submit": false}`, want: false},
		{name: "base_url changed", config: settingsTestInitialConfig, body: `{"base_url": "https://vulnhub2.example.com/api/v1"}`, want: true},
		{name: "api_key changed", config: settingsTestInitialConfig, body: `{"api_key": "` + settingsTestNewKey + `"}`, want: true},
		{name: "project id added", config: settingsTestInitialConfig, body: `{"project_ids": ["p1", "p2", "p3"]}`, want: true},
		{name: "project ids reordered", config: settingsTestInitialConfig, body: `{"project_ids": ["p2", "p1"]}`, want: true},
		{name: "scope_guard toggled off", config: settingsTestInitialConfig, body: `{"scope_guard": false}`, want: true},
		{
			name: "scope_guard explicit same as default", config: settingsTestNoScopeGuardConfig,
			body: `{"scope_guard": true}`, want: false,
			alsoCheck: func(t *testing.T, resp vulnhubSettingsPutResponse) {
				if !resp.Settings.ScopeGuard {
					t.Fatal("scope_guard=true was not applied")
				}
			},
		},
		{name: "project id added with guard off", config: settingsTestGuardOffConfig, body: `{"project_ids": ["p1", "p2", "p3"]}`, want: true},
		// Env overrides do not hide a file change: restart_required is computed
		// from the on-disk values before env is applied.
		{name: "base_url file change under env override", config: settingsTestInitialConfig, body: `{"base_url": "https://vulnhub-file2.example.com/api/v1"}`, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _ = writeVulnhubSettingsConfig(t, tc.config)
			if tc.name == "base_url file change under env override" {
				t.Setenv(config.EnvVulnhubBaseURL, "https://env-wins.example.com/api/v1")
			}
			rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, tc.body)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			resp := decodeVulnhubSettingsPutResponse(t, rec)
			if !resp.OK || !resp.Saved {
				t.Fatalf("ok/saved = %v/%v", resp.OK, resp.Saved)
			}
			if resp.RestartRequired != tc.want {
				t.Fatalf("restart_required = %v, want %v (body=%s)", resp.RestartRequired, tc.want, rec.Body.String())
			}
			if resp.RestartRequested {
				t.Fatal("restart_requested = true without restart:true")
			}
			if tc.alsoCheck != nil {
				tc.alsoCheck(t, resp)
			}
		})
	}
}

func TestVulnhubSettingsRestartRequested(t *testing.T) {
	path, dir := writeVulnhubSettingsConfig(t, settingsTestInitialConfig)
	oldHook := vulnhubScheduleRestart
	var mu sync.Mutex
	calls := 0
	vulnhubScheduleRestart = func() {
		mu.Lock()
		calls++
		mu.Unlock()
	}
	t.Cleanup(func() { vulnhubScheduleRestart = oldHook })
	callCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return calls
	}

	// restart:true + saved, even when no restart-required field changed: the
	// request is honoured and the scheduler is invoked exactly once.
	rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"auto_submit": true, "restart": true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeVulnhubSettingsPutResponse(t, rec)
	if !resp.Saved || resp.RestartRequired || !resp.RestartRequested {
		t.Fatalf("flags = saved:%v required:%v requested:%v, want true/false/true", resp.Saved, resp.RestartRequired, resp.RestartRequested)
	}
	if got := callCount(); got != 1 {
		t.Fatalf("restart scheduler calls = %d, want 1", got)
	}

	beforeBad, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Validation failure + restart:true must not schedule and must not save.
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"base_url": "ftp://bad.example.com", "restart": true}`)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid restart save status = %d body=%s", rec.Code, rec.Body.String())
	}
	if got := callCount(); got != 1 {
		t.Fatalf("scheduler called on failed save: calls=%d", got)
	}
	afterBad, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBad, afterBad) {
		t.Fatal("failed restart save modified config.json")
	}

	// Valid save without restart:true: no restart even if a restart-required
	// field changed.
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"base_url": "https://vulnhub2.example.com/api/v1"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp = decodeVulnhubSettingsPutResponse(t, rec)
	if !resp.RestartRequired || resp.RestartRequested {
		t.Fatalf("flags = required:%v requested:%v, want true/false", resp.RestartRequired, resp.RestartRequested)
	}
	if got := callCount(); got != 1 {
		t.Fatalf("scheduler calls after non-restart save = %d, want 1", got)
	}

	// Per-request field + restart:true: requested, not required, scheduled.
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"instance_id": "artex-restart", "restart": true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp = decodeVulnhubSettingsPutResponse(t, rec)
	if resp.RestartRequired || !resp.RestartRequested {
		t.Fatalf("instance-only restart flags = required:%v requested:%v, want false/true", resp.RestartRequired, resp.RestartRequested)
	}
	if got := callCount(); got != 2 {
		t.Fatalf("scheduler calls = %d, want 2", got)
	}

	// Restart-required change + restart:true: both flags true and scheduled.
	rec = doVulnhubSettingsRequest(t, &Server{}, http.MethodPut, `{"base_url": "https://vulnhub3.example.com/api/v1", "restart": true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp = decodeVulnhubSettingsPutResponse(t, rec)
	if !resp.RestartRequired || !resp.RestartRequested {
		t.Fatalf("restart flags = required:%v requested:%v, want true/true", resp.RestartRequired, resp.RestartRequested)
	}
	if got := callCount(); got != 3 {
		t.Fatalf("scheduler calls = %d, want 3", got)
	}
	assertNoSettingsTempFiles(t, dir)
}

func TestVulnhubSettingsPutInvalidConfigFile(t *testing.T) {
	cases := []struct {
		name   string
		config string
	}{
		{name: "malformed json", config: `{"database": {}, "vulnhub": {`},
		{name: "vulnhub block is not an object", config: `{"database": {}, "vulnhub": "oops"}`},
		{name: "top-level is not an object", config: `[1, 2, 3]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, dir := writeVulnhubSettingsConfig(t, tc.config)
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			rec := doVulnhubSettingsRequest(t, &Server{}, http.MethodPut,
				`{"base_url":"https://vulnhub.example.com","api_key":"`+settingsTestOldKey+`"}`)
			if rec.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d, want 500; body=%s", rec.Code, rec.Body.String())
			}
			m := decodeVulnhubJSONObject(t, rec.Body.Bytes(), "invalid-config error")
			if m["code"] != "CONFIG_INVALID" {
				t.Fatalf("code = %v, want CONFIG_INVALID (body=%s)", m["code"], rec.Body.String())
			}
			if e, _ := m["error"].(string); strings.TrimSpace(e) == "" {
				t.Fatalf("missing error message: %s", rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), settingsTestOldKey) {
				t.Fatalf("error response echoed the API key: %s", rec.Body.String())
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("unparseable config must not be overwritten")
			}
			assertNoSettingsTempFiles(t, dir)
		})
	}
}

// --- routing ------------------------------------------------------------------

func TestVulnhubSettingsRoutesRegistered(t *testing.T) {
	mux := http.NewServeMux()
	(&Server{}).registerVulnhub(mux)
	cases := []struct{ method, path, want string }{
		{http.MethodGet, "/api/vulnhub/settings", "GET /api/vulnhub/settings"},
		{http.MethodPut, "/api/vulnhub/settings", "PUT /api/vulnhub/settings"},
		{http.MethodGet, "/api/vulnhub/projects", "GET /api/vulnhub/projects"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern != tc.want {
			t.Errorf("%s %s matched %q, want %q", tc.method, tc.path, pattern, tc.want)
		}
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/api/vulnhub/settings"},
		{http.MethodDelete, "/api/vulnhub/settings"},
		{http.MethodPost, "/api/vulnhub/projects"},
		{http.MethodGet, "/api/vulnhub/projects/extra"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern != "" {
			t.Errorf("%s %s unexpectedly matched %q", tc.method, tc.path, pattern)
		}
	}
	// Existing VulnHub routes remain registered alongside the new ones.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/vulnhub/status"},
		{http.MethodPost, "/api/vulnhub/test"},
		{http.MethodPost, "/api/vulnhub/halt/clear"},
		{http.MethodGet, "/api/vulnhub/retest/pending"},
		{http.MethodGet, "/api/vulnhub/tickets"},
		{http.MethodGet, "/api/vulnhub/chains"},
		{http.MethodGet, "/api/vulnhub/evidences"},
		{http.MethodGet, "/api/vulnhub/vulns"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		if _, pattern := mux.Handler(req); pattern == "" {
			t.Errorf("%s %s is no longer registered", tc.method, tc.path)
		}
	}
}

// --- GET /api/vulnhub/projects ------------------------------------------------

func vulnhubProjectsTestConfig(baseURL string) string {
	b, _ := json.Marshal(map[string]any{
		"vulnhub": map[string]any{
			"baseUrl":        baseURL,
			"apiKey":         "vh_at_projects_key_1234",
			"timeoutSeconds": 5,
			"instanceId":     "artex-projects-test",
		},
	})
	return string(b)
}

func doVulnhubProjectsRequest(s *Server) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/vulnhub/projects", nil)
	rec := httptest.NewRecorder()
	s.vulnhubProjects(rec, req)
	return rec
}

func TestVulnhubProjectsListPaginationAndShape(t *testing.T) {
	var mu sync.Mutex
	var pages, sizes, tokens, uas []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/projects" {
			t.Errorf("unexpected upstream request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		pages = append(pages, r.URL.Query().Get("page"))
		sizes = append(sizes, r.URL.Query().Get("pageSize"))
		tokens = append(tokens, r.Header.Get("x-api-token"))
		uas = append(uas, r.Header.Get("User-Agent"))
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("page") {
		case "1":
			fmt.Fprint(w, `{"items":[{"id":"p1","code":"PJ-000001","name":"Alpha","status":"first_test","projectPhase":"first_test","ignoredExtra":"x"},{"id":"p2","code":"PJ-000002","name":"Beta","status":"in_progress"}],"total":3,"page":1,"pageSize":100}`)
		case "2":
			fmt.Fprint(w, `{"items":[{"id":"p3","code":"PJ-000003","name":"Gamma","status":"retest"}],"total":3,"page":2,"pageSize":100}`)
		default:
			t.Errorf("unexpected upstream page %q", r.URL.Query().Get("page"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(upstream.Close)
	_, _ = writeVulnhubSettingsConfig(t, vulnhubProjectsTestConfig(upstream.URL))

	rec := doVulnhubProjectsRequest(&Server{})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	m := decodeVulnhubJSONObject(t, rec.Body.Bytes(), "projects response")
	if m["ok"] != true {
		t.Fatalf("ok = %v, want true", m["ok"])
	}
	if got, ok := m["total"].(float64); !ok || got != 3 {
		t.Fatalf("total = %v (%T), want 3", m["total"], m["total"])
	}
	itemsAny, ok := m["items"].([]any)
	if !ok {
		t.Fatalf("items is not an array: %T", m["items"])
	}
	if len(itemsAny) != 3 {
		t.Fatalf("items len = %d, want 3", len(itemsAny))
	}
	wantKeys := map[string]bool{"id": true, "code": true, "name": true, "status": true, "project_phase": true, "phase": true}
	type item struct {
		ID           string `json:"id"`
		Code         string `json:"code"`
		Name         string `json:"name"`
		Status       string `json:"status"`
		ProjectPhase string `json:"project_phase"`
		Phase        string `json:"phase"`
	}
	wantItems := []item{
		{ID: "p1", Code: "PJ-000001", Name: "Alpha", Status: "first_test", ProjectPhase: "first_test", Phase: "first_test"},
		{ID: "p2", Code: "PJ-000002", Name: "Beta", Status: "in_progress", ProjectPhase: "", Phase: "in_progress"},
		{ID: "p3", Code: "PJ-000003", Name: "Gamma", Status: "retest", ProjectPhase: "", Phase: "retest"},
	}
	for i, raw := range itemsAny {
		obj, ok := raw.(map[string]any)
		if !ok {
			t.Fatalf("items[%d] is not an object: %T", i, raw)
		}
		if len(obj) != len(wantKeys) {
			t.Fatalf("items[%d] keys = %v, want exactly %v", i, obj, wantKeys)
		}
		for k := range wantKeys {
			if _, ok := obj[k]; !ok {
				t.Errorf("items[%d] missing key %q", i, k)
			}
		}
		var got item
		if err := json.Unmarshal(vulnhubSettingsMustJSON(t, raw), &got); err != nil {
			t.Fatalf("decode item %d: %v", i, err)
		}
		if got != wantItems[i] {
			t.Errorf("items[%d] = %+v, want %+v", i, got, wantItems[i])
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(pages) != 2 || pages[0] != "1" || pages[1] != "2" {
		t.Fatalf("pages queried = %v, want [1 2]", pages)
	}
	for i, s := range sizes {
		if s != "100" {
			t.Fatalf("page %d pageSize = %q, want 100", i+1, s)
		}
	}
	for i, tok := range tokens {
		if tok != "vh_at_projects_key_1234" {
			t.Fatalf("page %d x-api-token = %q", i+1, tok)
		}
	}
	for i, ua := range uas {
		if ua != "artex/"+BuildVersion {
			t.Fatalf("page %d User-Agent = %q, want %q", i+1, ua, "artex/"+BuildVersion)
		}
	}
}

func vulnhubSettingsMustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestVulnhubProjectsUnconfigured(t *testing.T) {
	cases := []struct {
		name   string
		config string
		env    map[string]string
	}{
		{name: "empty config", config: `{}`},
		{name: "missing config file", config: ""},
		{name: "base_url without api_key", config: `{"vulnhub":{"baseUrl":"https://vulnhub.example.com/api/v1"}}`},
		{name: "invalid env override", config: settingsTestInitialConfig, env: map[string]string{config.EnvVulnhubScopeGuard: "not-a-bool"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _ = writeVulnhubSettingsConfig(t, tc.config)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			rec := doVulnhubProjectsRequest(&Server{})
			if rec.Code != http.StatusServiceUnavailable {
				t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
			}
			m := decodeVulnhubJSONObject(t, rec.Body.Bytes(), "unconfigured response")
			if m["code"] != "VULNHUB_NOT_CONFIGURED" {
				t.Fatalf("code = %v, want VULNHUB_NOT_CONFIGURED (body=%s)", m["code"], rec.Body.String())
			}
			if e, _ := m["error"].(string); strings.TrimSpace(e) == "" {
				t.Fatalf("missing error message: %s", rec.Body.String())
			}
			if _, ok := m["items"]; ok {
				t.Fatalf("unconfigured response must not include items: %s", rec.Body.String())
			}
		})
	}
}

func TestVulnhubProjectsUpstreamErrors(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		body       string
		wantCode   string
		wantErrSub string
	}{
		{
			name: "401 revoked key", status: http.StatusUnauthorized,
			body: `{"code":"ARTEX_KEY_REVOKED","message":"key revoked"}`, wantCode: "ARTEX_KEY_REVOKED", wantErrSub: "key revoked",
		},
		{
			name: "403 project denied", status: http.StatusForbidden,
			body: `{"code":"ARTEX_PROJECT_DENIED","message":"project not allowed"}`, wantCode: "ARTEX_PROJECT_DENIED", wantErrSub: "project not allowed",
		},
		{
			name: "500 without code", status: http.StatusInternalServerError,
			body: `{"message":"upstream exploded"}`, wantCode: "VULNHUB_UPSTREAM_ERROR", wantErrSub: "upstream exploded",
		},
		{
			name: "403 without code", status: http.StatusForbidden,
			body: `{"message":"forbidden"}`, wantCode: "VULNHUB_UPSTREAM_ERROR", wantErrSub: "forbidden",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var mu sync.Mutex
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				calls++
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			t.Cleanup(upstream.Close)
			_, _ = writeVulnhubSettingsConfig(t, vulnhubProjectsTestConfig(upstream.URL))

			rec := doVulnhubProjectsRequest(&Server{})
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502; body=%s", rec.Code, rec.Body.String())
			}
			m := decodeVulnhubJSONObject(t, rec.Body.Bytes(), "upstream error response")
			if m["code"] != tc.wantCode {
				t.Fatalf("code = %v, want %q (body=%s)", m["code"], tc.wantCode, rec.Body.String())
			}
			if got, ok := m["upstream_status"].(float64); !ok || int(got) != tc.status {
				t.Fatalf("upstream_status = %v, want %d", m["upstream_status"], tc.status)
			}
			if e, _ := m["error"].(string); !strings.Contains(e, tc.wantErrSub) {
				t.Fatalf("error = %q, want it to contain %q", e, tc.wantErrSub)
			}
			if _, ok := m["halted"]; ok {
				t.Fatalf("projects read must not report/persist a halt: %s", rec.Body.String())
			}
			if _, ok := m["items"]; ok {
				t.Fatalf("error response must not include items: %s", rec.Body.String())
			}
			// 401/403 are not retried; 500 is retried twice by the client.
			mu.Lock()
			gotCalls := calls
			mu.Unlock()
			wantCalls := 1
			if tc.status >= 500 {
				wantCalls = 3
			}
			if gotCalls != wantCalls {
				t.Fatalf("upstream calls = %d, want %d", gotCalls, wantCalls)
			}
		})
	}
}
