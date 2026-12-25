package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/config"
)

// 峰巢对接 settings API.
//
// Unlike the rest of the application settings (stored in PostgreSQL), the
// VulnHub client block lives in config.json because the heartbeat and scope
// loops read it directly at startup. These handlers therefore edit
// config.Path() in place:
//
//   - unknown top-level keys (database, task_user_agents, extra tool settings…)
//     are preserved verbatim; only the top-level "vulnhub" block is replaced;
//   - the write is temp-file + fsync + rename in the same directory with mode
//     0600 (POSIX; Windows has no Unix permission bits);
//   - the API key is never returned, echoed or logged;
//   - env overrides are only reported by name, never by value;
//   - fields that the startup loops cache (base_url, api_key, project_ids,
//     effective scope_guard) report restart_required when the on-disk value
//     changes. Everything else is read per request and takes effect at once.
//
// The local admin JWT middleware already wraps every /api/* route.

const (
	vulnhubSettingsMaxBody       = 1 << 20
	vulnhubMaxProjectIDs         = 500
	vulnhubMaxInstanceIDLen      = 200
	vulnhubMinTimeoutSeconds     = 1
	vulnhubMaxTimeoutSeconds     = 300
	vulnhubAPIKeyPrefix          = "vh_at_"
	vulnhubMinAPIKeyLen          = 16
	vulnhubMaxAPIKeyLen          = 256
	vulnhubMaxAuthHeaderLen      = 128
	vulnhubDefaultTimeoutSeconds = 30
	vulnhubDefaultInstanceID     = "default"
	vulnhubRestartDelay          = 300 * time.Millisecond

	// vulnhubConfigTmpPattern leaves no stray temp files in the config dir.
	vulnhubConfigTmpPattern = ".config.json.vulnhub-*.tmp"
)

// vulnhubSettingsMu serializes read-merge-write cycles so two concurrent saves
// cannot lose each other's fields. GETs rely on the atomic rename instead.
var vulnhubSettingsMu sync.Mutex

// vulnhubScheduleRestart is the restart side effect of PUT restart=true. It is
// a package variable so tests can observe scheduling without closing the
// process-wide RestartRequested() channel (which is sync.Once and cannot be
// reset). Production uses the same channel as one-click updates; cmd/artex
// listens and exits with selfupdate.ExitRestart (75), and the supervisor
// relaunches the process.
var vulnhubScheduleRestart = func() {
	go func() {
		time.Sleep(vulnhubRestartDelay)
		requestRestart()
	}()
}

// vulnhubSettingsView is the exact GET /api/vulnhub/settings shape and the
// "settings" object of PUT. The API key is deliberately absent: only
// api_key_set/api_key_hint are exposed. ConfigError is additive and appears
// only when the effective configuration cannot be loaded (e.g. a malformed env
// boolean); GET still answers 200 with safe defaults so the settings page can
// render a fixable error instead of an empty screen.
type vulnhubSettingsView struct {
	OK               bool     `json:"ok"`
	Configured       bool     `json:"configured"`
	ConfigPath       string   `json:"config_path"`
	BaseURL          string   `json:"base_url"`
	APIKeySet        bool     `json:"api_key_set"`
	APIKeyHint       string   `json:"api_key_hint"`
	ProjectIDs       []string `json:"project_ids"`
	DefaultProjectID string   `json:"default_project_id"`
	InstanceID       string   `json:"instance_id"`
	AutoSubmit       bool     `json:"auto_submit"`
	BlockNewInRetest bool     `json:"block_new_in_retest"`
	BulkAsync        bool     `json:"bulk_async"`
	ScopeGuard       bool     `json:"scope_guard"`
	TimeoutSeconds   int      `json:"timeout_seconds"`
	EnvOverrides     []string `json:"env_overrides"`
	AuthHeaderSet    bool     `json:"auth_header_set"`
	ConfigError      string   `json:"config_error,omitempty"`
	// Proxy is the masked effective egress proxy (scheme://host:port, no
	// credentials). Empty means direct connect (the default since v19).
	Proxy string `json:"proxy"`
}

// vulnhubSettingsPutRequest mirrors the snake_case PUT body. Every field is a
// pointer so an omitted/null field is distinguishable from an explicit zero
// (false, "", [], 0): omitted keeps the on-disk value; explicit zero is applied
// where the field allows it. api_key is the exception — blank/omitted always
// keeps the current key (there is no clear_api_key operation).
type vulnhubSettingsPutRequest struct {
	BaseURL          *string   `json:"base_url"`
	APIKey           *string   `json:"api_key"`
	ProjectIDs       *[]string `json:"project_ids"`
	DefaultProjectID *string   `json:"default_project_id"`
	InstanceID       *string   `json:"instance_id"`
	AutoSubmit       *bool     `json:"auto_submit"`
	BlockNewInRetest *bool     `json:"block_new_in_retest"`
	BulkAsync        *bool     `json:"bulk_async"`
	ScopeGuard       *bool     `json:"scope_guard"`
	TimeoutSeconds   *int      `json:"timeout_seconds"`
	AuthHeader       *string   `json:"auth_header"`
	Restart          *bool     `json:"restart"`
	Proxy            *string   `json:"proxy"`
}

type vulnhubSettingsPutResponse struct {
	OK               bool                `json:"ok"`
	Saved            bool                `json:"saved"`
	RestartRequired  bool                `json:"restart_required"`
	RestartRequested bool                `json:"restart_requested"`
	Settings         vulnhubSettingsView `json:"settings"`
}

type vulnhubProjectItem struct {
	ID           string `json:"id"`
	Code         string `json:"code"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	ProjectPhase string `json:"project_phase"`
	Phase        string `json:"phase"`
}

// vulnhubSettingsValidationError is the reason a PUT body was rejected. Field
// is the snake_case request field rendered in details.field; Message is safe to
// show to the admin (it never contains a submitted api_key).
type vulnhubSettingsValidationError struct {
	Field   string
	Message string
}

func (e *vulnhubSettingsValidationError) Error() string { return e.Message }

// vulnhubConfigInvalidError marks a config file that exists but cannot be
// parsed as a JSON object. It is separate from I/O failures so the handler can
// answer CONFIG_INVALID instead of blaming the filesystem.
type vulnhubConfigInvalidError struct{ Detail string }

func (e *vulnhubConfigInvalidError) Error() string { return e.Detail }

func invalidVulnhubSetting(field, message string) error {
	return &vulnhubSettingsValidationError{Field: field, Message: message}
}

// --- GET /api/vulnhub/settings ------------------------------------------------

func (s *Server) vulnhubSettingsGet(w http.ResponseWriter, r *http.Request) {
	cfg, err := config.LoadVulnhub()
	writeJSON(w, http.StatusOK, vulnhubSettingsFromEffective(cfg, err, vulnhubConfigAbsPath()))
}

// vulnhubSettingsFromEffective turns the effective config (file + env + defaults
// from config.LoadVulnhub) into the API shape. On a load error it returns safe
// defaults plus config_error: no partial env/file value is presented as
// effective, and the API key is still never exposed.
func vulnhubSettingsFromEffective(cfg config.Vulnhub, cfgErr error, configPath string) vulnhubSettingsView {
	view := vulnhubSettingsView{
		OK:               true,
		ConfigPath:       configPath,
		ProjectIDs:       []string{},
		EnvOverrides:     vulnhubEnvOverrides(),
		InstanceID:       vulnhubDefaultInstanceID,
		BlockNewInRetest: false,
		TimeoutSeconds:   vulnhubDefaultTimeoutSeconds,
	}
	if cfgErr != nil {
		view.ConfigError = cfgErr.Error()
		return view
	}
	if ids, err := normalizeVulnhubProjectIDs(cfg.ProjectIDs); err == nil {
		view.ProjectIDs = ids
	} else {
		// LoadVulnhub dedupes already; a too-long list is still best reported
		// as-is so the page can show what is in the file and let the admin trim it.
		view.ProjectIDs = append(view.ProjectIDs, cfg.ProjectIDs...)
	}
	view.Configured = cfg.Configured()
	view.BaseURL = strings.TrimSpace(cfg.BaseURL)
	view.APIKeySet = strings.TrimSpace(cfg.APIKey) != ""
	view.APIKeyHint = cfg.MaskedAPIKey()
	view.DefaultProjectID = strings.TrimSpace(cfg.DefaultProjectID)
	view.InstanceID = strings.TrimSpace(cfg.InstanceID)
	view.AutoSubmit = cfg.AutoSubmit
	view.BlockNewInRetest = cfg.BlockNewInRetestEnabled()
	view.BulkAsync = cfg.BulkAsyncEnabled()
	view.ScopeGuard = cfg.ScopeGuardEnabled()
	view.TimeoutSeconds = cfg.TimeoutSeconds
	if view.TimeoutSeconds <= 0 {
		view.TimeoutSeconds = vulnhubDefaultTimeoutSeconds
	}
	view.AuthHeaderSet = vulnhubAuthHeaderIsCustom(cfg.AuthHeader)
	view.Proxy = vulnhub.MaskProxy(cfg.Proxy)
	return view
}

// vulnhubAuthHeaderIsCustom reports whether a non-default auth header is in
// effect. LoadVulnhub defaults every successful config to "x-api-token", so a
// plain non-empty check would always be true; the useful signal for the UI (and
// for compatibility debugging with older VulnHub builds) is whether the operator
// configured something else, e.g. X-ARTEX-Key or Authorization/bearer.
func vulnhubAuthHeaderIsCustom(header string) bool {
	h := strings.TrimSpace(header)
	return h != "" && !strings.EqualFold(h, "x-api-token")
}

// vulnhubEnvOverrides lists the names (never values) of ARTEX_VULNHUB_* env
// vars that are actually set to a non-empty value. It scans the environment
// rather than a hand-maintained list so documented optional knobs such as
// ARTEX_VULNHUB_HEARTBEAT_SECONDS / ARTEX_VULNHUB_EGRESS_IP /
// ARTEX_VULNHUB_SCOPE_REFRESH_SECONDS are reported too.
func vulnhubEnvOverrides() []string {
	out := make([]string, 0)
	seen := map[string]struct{}{}
	for _, kv := range os.Environ() {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, "ARTEX_VULNHUB_") {
			continue
		}
		if strings.TrimSpace(value) == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func vulnhubConfigAbsPath() string {
	p := config.Path()
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// --- PUT /api/vulnhub/settings ------------------------------------------------

func (s *Server) vulnhubSettingsPut(w http.ResponseWriter, r *http.Request) {
	var req vulnhubSettingsPutRequest
	if r.Body != nil {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, vulnhubSettingsMaxBody))
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			// Never include the request body (it may carry an api_key) in the
			// response, logs, or the error text beyond the decoder's position.
			writeVulnhubSettingsInvalid(w, "body", "invalid JSON request body: "+err.Error())
			return
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			writeVulnhubSettingsInvalid(w, "body", "invalid JSON request body: expected a single JSON object")
			return
		}
	}
	restart := req.Restart != nil && *req.Restart

	vulnhubSettingsMu.Lock()
	defer vulnhubSettingsMu.Unlock()

	path := vulnhubConfigAbsPath()
	raw, exists, err := readVulnhubConfigFile(path)
	if err != nil {
		var ce *vulnhubConfigInvalidError
		if errors.As(err, &ce) {
			writeVulnhubSettingsIOError(w, "CONFIG_INVALID", "配置文件格式无效: "+err.Error())
		} else {
			writeVulnhubSettingsIOError(w, "CONFIG_IO_ERROR", "读取配置文件失败: "+err.Error())
		}
		return
	}
	before, err := parseVulnhubFileBlock(raw)
	if err != nil {
		writeVulnhubSettingsIOError(w, "CONFIG_INVALID", "配置文件中的 vulnhub 配置块格式无效: "+err.Error())
		return
	}
	after, err := applyVulnhubSettingsPut(before, req)
	if err != nil {
		var ve *vulnhubSettingsValidationError
		if errors.As(err, &ve) {
			writeVulnhubSettingsInvalid(w, ve.Field, ve.Message)
			return
		}
		writeVulnhubSettingsInvalid(w, "", err.Error())
		return
	}

	restartRequired := vulnhubRestartRequired(before, after)

	nextRaw := make(map[string]json.RawMessage, len(raw)+1)
	for k, v := range raw {
		nextRaw[k] = v
	}
	block, err := encodeVulnhubFileBlock(after, raw["vulnhub"])
	if err != nil {
		writeVulnhubSettingsIOError(w, "CONFIG_IO_ERROR", "编码 vulnhub 配置失败: "+err.Error())
		return
	}
	nextRaw["vulnhub"] = block
	_ = exists // a missing file is treated as an empty object and created here

	if err := writeVulnhubConfigFile(path, nextRaw); err != nil {
		writeVulnhubSettingsIOError(w, "CONFIG_IO_ERROR", "写入配置文件失败: "+err.Error())
		return
	}

	// Report effective values (env overrides + normalization + defaults) so the
	// caller can immediately re-render the form from the response.
	effCfg, effErr := config.LoadVulnhub()
	resp := vulnhubSettingsPutResponse{
		OK:               true,
		Saved:            true,
		RestartRequired:  restartRequired,
		RestartRequested: restart,
		Settings:         vulnhubSettingsFromEffective(effCfg, effErr, path),
	}
	writeJSON(w, http.StatusOK, resp)
	if restart {
		vulnhubScheduleRestart()
	}
}

// applyVulnhubSettingsPut merges the request into the on-disk block and
// validates the result. Omitted fields keep their file value; explicit values
// (including false, "", [] and 0 where meaningful) are applied.
func applyVulnhubSettingsPut(before config.Vulnhub, req vulnhubSettingsPutRequest) (config.Vulnhub, error) {
	after := before

	// base_url: trimmed as provided (with or without /api/v1) and validated with
	// the same rules config.LoadVulnhub applies. It cannot be cleared.
	base := strings.TrimSpace(after.BaseURL)
	if req.BaseURL != nil {
		base = strings.TrimSpace(*req.BaseURL)
	}
	if base == "" {
		return after, invalidVulnhubSetting("base_url", "base_url is required: provide an absolute http(s) VulnHub URL")
	}
	if _, err := vulnhub.NormalizeBaseURL(base); err != nil {
		msg := strings.TrimPrefix(err.Error(), "vulnhub: ")
		return after, invalidVulnhubSetting("base_url", "base_url is invalid: "+msg)
	}
	after.BaseURL = base

	// api_key: blank/omitted keeps the current file key. A supplied key must
	// look like a VulnHub ARTEX service key; the value is never echoed.
	if req.APIKey != nil {
		if key := strings.TrimSpace(*req.APIKey); key != "" {
			if len(key) < vulnhubMinAPIKeyLen || len(key) > vulnhubMaxAPIKeyLen || !strings.HasPrefix(key, vulnhubAPIKeyPrefix) {
				return after, invalidVulnhubSetting("api_key", fmt.Sprintf("api_key must start with %q and be %d-%d characters long", vulnhubAPIKeyPrefix, vulnhubMinAPIKeyLen, vulnhubMaxAPIKeyLen))
			}
			after.APIKey = key
		}
	}
	after.APIKey = strings.TrimSpace(after.APIKey)
	if after.APIKey == "" && strings.TrimSpace(os.Getenv(config.EnvVulnhubAPIKey)) == "" {
		return after, invalidVulnhubSetting("api_key", "api_key is required: provide a vh_at_ key (or set ARTEX_VULNHUB_API_KEY)")
	}

	// project_ids: trim, drop blanks, dedupe preserving order, max 500.
	ids := after.ProjectIDs
	if req.ProjectIDs != nil {
		ids = *req.ProjectIDs
	}
	normalized, err := normalizeVulnhubProjectIDs(ids)
	if err != nil {
		return after, err
	}
	after.ProjectIDs = normalized

	// default_project_id: empty or a member of the final project_ids list.
	def := strings.TrimSpace(after.DefaultProjectID)
	if req.DefaultProjectID != nil {
		def = strings.TrimSpace(*req.DefaultProjectID)
	}
	if def != "" && !slices.Contains(after.ProjectIDs, def) {
		return after, invalidVulnhubSetting("default_project_id", "default_project_id must be one of project_ids")
	}
	after.DefaultProjectID = def

	// instance_id: trimmed, at most 200 characters (empty means default).
	inst := strings.TrimSpace(after.InstanceID)
	if req.InstanceID != nil {
		inst = strings.TrimSpace(*req.InstanceID)
	}
	if utf8.RuneCountInString(inst) > vulnhubMaxInstanceIDLen {
		return after, invalidVulnhubSetting("instance_id", fmt.Sprintf("instance_id must be at most %d characters", vulnhubMaxInstanceIDLen))
	}
	after.InstanceID = inst

	if req.AutoSubmit != nil {
		after.AutoSubmit = *req.AutoSubmit
	}
	if req.BlockNewInRetest != nil {
		v := *req.BlockNewInRetest
		after.BlockNewInRetest = &v
	}
	if req.BulkAsync != nil {
		v := *req.BulkAsync
		after.BulkAsync = &v
	}
	if req.ScopeGuard != nil {
		v := *req.ScopeGuard
		after.ScopeGuard = &v
	}

	// timeout_seconds: 0/omitted keeps the current value/default (30s);
	// explicit values must be 1..300.
	if req.TimeoutSeconds != nil && *req.TimeoutSeconds != 0 {
		if *req.TimeoutSeconds < vulnhubMinTimeoutSeconds || *req.TimeoutSeconds > vulnhubMaxTimeoutSeconds {
			return after, invalidVulnhubSetting("timeout_seconds", fmt.Sprintf("timeout_seconds must be between %d and %d", vulnhubMinTimeoutSeconds, vulnhubMaxTimeoutSeconds))
		}
		after.TimeoutSeconds = *req.TimeoutSeconds
	}
	if after.TimeoutSeconds != 0 && (after.TimeoutSeconds < vulnhubMinTimeoutSeconds || after.TimeoutSeconds > vulnhubMaxTimeoutSeconds) {
		return after, invalidVulnhubSetting("timeout_seconds", fmt.Sprintf("timeout_seconds must be between %d and %d", vulnhubMinTimeoutSeconds, vulnhubMaxTimeoutSeconds))
	}

	// auth_header: blank/omitted preserves the current header; a non-empty
	// value replaces it. Known aliases (bearer/authorization) are normalized by
	// config.LoadVulnhub on the next read; the raw value is saved trimmed.
	header := strings.TrimSpace(after.AuthHeader)
	if req.AuthHeader != nil {
		if h := strings.TrimSpace(*req.AuthHeader); h != "" {
			if len(h) > vulnhubMaxAuthHeaderLen || !isVulnhubHeaderName(h) {
				return after, invalidVulnhubSetting("auth_header", "auth_header must be a valid HTTP header name (at most 128 characters)")
			}
			header = h
		}
	}
	after.AuthHeader = header

	// proxy: omitted keeps the file value; an explicit empty string clears it
	// (direct connect). A non-empty value must pass the shared proxy grammar
	// (http/https/socks5/socks5h, optional credentials). The value is saved
	// verbatim (trimmed); only masked forms are ever returned by GET/status.
	if req.Proxy != nil {
		p := strings.TrimSpace(*req.Proxy)
		if p != "" {
			if _, err := vulnhub.ParseProxy(p); err != nil {
				return after, invalidVulnhubSetting("proxy", "proxy is invalid: "+err.Error())
			}
		}
		after.Proxy = p
	}

	return after, nil
}

func normalizeVulnhubProjectIDs(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		if len(out) >= vulnhubMaxProjectIDs {
			return nil, invalidVulnhubSetting("project_ids", fmt.Sprintf("project_ids supports at most %d entries", vulnhubMaxProjectIDs))
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out, nil
}

// isVulnhubHeaderName accepts an RFC 7230 token (the characters net/http allows
// in a header field name) so a saved header can always be sent.
func isVulnhubHeaderName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
		default:
			return false
		}
	}
	return true
}

// vulnhubRestartRequired compares the on-disk (pre-env) config before and after
// a save. Only values read once at startup force a restart: base_url, api_key,
// project_ids and the *effective* scope_guard (explicit value, else non-empty
// project list). Heartbeat/scope loops cache these at startup; everything else
// is read per request. Env overrides are deliberately not considered here —
// restart_required describes whether the saved file needs a restart.
func vulnhubRestartRequired(before, after config.Vulnhub) bool {
	// Compare normalized endpoints: GET returns the effective base URL (which
	// usually carries /api/v1) while config.json may store it without the
	// suffix. Saving an unchanged form must not report restart_required.
	normBase := func(s string) string {
		if n, err := vulnhub.NormalizeBaseURL(strings.TrimSpace(s)); err == nil {
			return n
		}
		return strings.TrimSpace(s)
	}
	if normBase(before.BaseURL) != normBase(after.BaseURL) {
		return true
	}
	if strings.TrimSpace(before.APIKey) != strings.TrimSpace(after.APIKey) {
		return true
	}
	beforeIDs, _ := normalizeVulnhubProjectIDs(before.ProjectIDs)
	afterIDs, _ := normalizeVulnhubProjectIDs(after.ProjectIDs)
	if !slices.Equal(beforeIDs, afterIDs) {
		return true
	}
	if vulnhubFileScopeGuard(before) != vulnhubFileScopeGuard(after) {
		return true
	}
	// The heartbeat and scope loops cache the egress proxy at startup.
	if strings.TrimSpace(before.Proxy) != strings.TrimSpace(after.Proxy) {
		return true
	}
	return false
}

// vulnhubFileScopeGuard evaluates ScopeGuardEnabled semantics on a file block
// only (ignoring env overrides): explicit value wins, otherwise enabled when
// project_ids is non-empty.
func vulnhubFileScopeGuard(cfg config.Vulnhub) bool {
	if cfg.ScopeGuard != nil {
		return *cfg.ScopeGuard
	}
	ids, _ := normalizeVulnhubProjectIDs(cfg.ProjectIDs)
	return len(ids) > 0
}

// --- config.json read / merge / atomic write ---------------------------------

// readVulnhubConfigFile reads the top-level JSON object as raw keyed values so
// unknown keys survive a settings save. A missing or whitespace-only file is an
// empty object (saving creates it). Any other error is returned to the caller
// and the file is left untouched.
func readVulnhubConfigFile(path string) (map[string]json.RawMessage, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return map[string]json.RawMessage{}, false, nil
		}
		return nil, false, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]json.RawMessage{}, true, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, true, &vulnhubConfigInvalidError{Detail: fmt.Sprintf("existing config file is not valid JSON: %v", err)}
	}
	if raw == nil {
		raw = map[string]json.RawMessage{}
	}
	return raw, true, nil
}

func parseVulnhubFileBlock(raw map[string]json.RawMessage) (config.Vulnhub, error) {
	var cfg config.Vulnhub
	block, ok := raw["vulnhub"]
	if !ok {
		return cfg, nil
	}
	trimmed := bytes.TrimSpace(block)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return cfg, nil
	}
	if err := json.Unmarshal(block, &cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// encodeVulnhubFileBlock marshals the updated block over the previous one,
// preserving unknown keys inside the vulnhub object as well as unknown
// top-level keys. Known keys come only from config.Vulnhub's camelCase tags.
func encodeVulnhubFileBlock(cfg config.Vulnhub, previous json.RawMessage) (json.RawMessage, error) {
	fresh, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(previous)) == 0 || bytes.Equal(bytes.TrimSpace(previous), []byte("null")) {
		return fresh, nil
	}
	var prevMap map[string]json.RawMessage
	if err := json.Unmarshal(previous, &prevMap); err != nil {
		// The caller parsed this block successfully before; be conservative and
		// fail instead of silently discarding unknown nested settings.
		return nil, fmt.Errorf("previous vulnhub block is not a JSON object: %w", err)
	}
	if len(prevMap) == 0 {
		return fresh, nil
	}
	var nextMap map[string]json.RawMessage
	if err := json.Unmarshal(fresh, &nextMap); err != nil {
		return nil, err
	}
	known := map[string]struct{}{
		"baseUrl": {}, "apiKey": {}, "projectIds": {}, "defaultProjectId": {},
		"instanceId": {}, "autoSubmit": {}, "blockNewInRetest": {}, "bulkAsync": {},
		"scopeGuard": {}, "timeoutSeconds": {}, "authHeader": {}, "proxy": {},
	}
	for k, v := range prevMap {
		if _, ok := known[k]; ok {
			continue
		}
		if _, exists := nextMap[k]; exists {
			continue
		}
		nextMap[k] = v
	}
	return json.Marshal(nextMap)
}

// writeVulnhubConfigFile atomically replaces path with the encoded raw object:
// create a 0600 temp file in the same directory, write, fsync, close, rename,
// then re-assert 0600 (and best-effort fsync the directory on POSIX). The temp
// file is removed on every failure path.
func writeVulnhubConfigFile(path string, raw map[string]json.RawMessage) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, vulnhubConfigTmpPattern)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	committed = true
	// On POSIX the temp file was already 0600; re-asserting also documents and
	// guarantees the final mode if a platform's CreateTemp differs. Windows
	// has no Unix permission bits (Chmod only toggles read-only there).
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync() // best effort; directories cannot be fsynced on Windows
		_ = d.Close()
	}
	return nil
}

// --- error helpers ------------------------------------------------------------

func writeVulnhubSettingsInvalid(w http.ResponseWriter, field, message string) {
	details := map[string]any{}
	if field != "" {
		details["field"] = field
	}
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"error":   message,
		"code":    "INVALID_SETTINGS",
		"details": details,
	})
}

func writeVulnhubSettingsIOError(w http.ResponseWriter, code, message string) {
	writeJSON(w, http.StatusInternalServerError, map[string]any{
		"error": message,
		"code":  code,
	})
}

// --- GET /api/vulnhub/projects ------------------------------------------------

// vulnhubProjects lists the projects visible to the configured ARTEX API key so
// the settings page can offer a multiselect. It is a read-only call: an
// upstream 401/403/5xx is reported to the caller and never persisted as a halt.
func (s *Server) vulnhubProjects(w http.ResponseWriter, r *http.Request) {
	cfg, err := config.LoadVulnhub()
	if err != nil || !cfg.Configured() {
		msg := "VulnHub 未配置：请设置 vulnhub.baseUrl 与 vulnhub.apiKey"
		if err != nil {
			msg = err.Error()
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{
			"error": msg,
			"code":  "VULNHUB_NOT_CONFIGURED",
		})
		return
	}
	cli, err := newVulnhubReadClient(cfg)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": err.Error(),
			"code":  "VULNHUB_CLIENT_ERROR",
		})
		return
	}
	projects, err := cli.ListProjects(r.Context())
	if err != nil {
		body := map[string]any{
			"error": err.Error(),
			"code":  "VULNHUB_UPSTREAM_ERROR",
		}
		var ae *vulnhub.APIError
		if errors.As(err, &ae) {
			if strings.TrimSpace(ae.Code) != "" {
				body["code"] = ae.Code
			}
			body["upstream_status"] = ae.Status
			if strings.TrimSpace(ae.Message) != "" {
				body["error"] = ae.Message
			}
		}
		writeJSON(w, http.StatusBadGateway, body)
		return
	}
	items := make([]vulnhubProjectItem, 0, len(projects))
	for _, p := range projects {
		items = append(items, vulnhubProjectItem{
			ID:           p.ID,
			Code:         p.Code,
			Name:         p.Name,
			Status:       p.Status,
			ProjectPhase: p.ProjectPhase,
			Phase:        p.Phase(),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"items": items,
		"total": len(items),
	})
}

// newVulnhubReadClient mirrors newVulnhubSubmitter's client construction so the
// settings page talks to exactly the same endpoint with the same auth header,
// timeout and User-Agent. Built per request: it is cheap and always reflects the
// latest config.json/env values.
func newVulnhubReadClient(cfg config.Vulnhub) (*vulnhub.Client, error) {
	return vulnhub.New(vulnhub.Options{
		BaseURL:    cfg.BaseURL,
		APIKey:     cfg.APIKey,
		AuthHeader: cfg.AuthHeader,
		Timeout:    time.Duration(cfg.TimeoutSeconds) * time.Second,
		UserAgent:  "artex/" + BuildVersion,
		Proxy:      cfg.Proxy,
	})
}
