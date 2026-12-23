package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/selfupdate"
)

// trackUpdateFetch 把全局 releaseCache 的取数函数换成计数器，用来断言禁用态
// 绝不会访问 GitHub。测试结束恢复原函数，不清理缓存内容（禁用路径不读缓存）。
func trackUpdateFetch(t *testing.T) *int {
	t.Helper()
	calls := 0
	relCache.mu.Lock()
	old := relCache.fetch
	relCache.fetch = func(context.Context, *http.Client) (*selfupdate.Release, error) {
		calls++
		return &selfupdate.Release{TagName: "v9.9.9"}, nil
	}
	relCache.mu.Unlock()
	t.Cleanup(func() {
		relCache.mu.Lock()
		relCache.fetch = old
		relCache.mu.Unlock()
	})
	return &calls
}

func decodeUpdateBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("响应不是合法 JSON（status=%d, content-type=%q）: %v; body=%q",
			rec.Code, rec.Header().Get("Content-Type"), err, rec.Body.String())
	}
	return out
}

func TestSelfUpdateDisabledEnvValues(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"1", true},
		{"true", true},
		{" TRUE ", true},
		{"yes", true},
		{"on", true},
		{"", false},
		{"0", false},
		{"false", false},
		{"no", false},
		{"off", false},
		{"enabled", false},
	} {
		t.Setenv("ARTEX_SELFUPDATE_DISABLED", tc.raw)
		if got := selfUpdateDisabled(); got != tc.want {
			t.Errorf("ARTEX_SELFUPDATE_DISABLED=%q: disabled=%v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestUpdateCheckDisabledServesLocalResponseWithoutGitHub(t *testing.T) {
	t.Setenv("ARTEX_SELFUPDATE_DISABLED", "1")
	calls := trackUpdateFetch(t)
	oldVersion := BuildVersion
	BuildVersion = "vulnhub-test-1.2.3"
	t.Cleanup(func() { BuildVersion = oldVersion })

	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/update/check?force=1", nil)
	s.updateCheck(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("disabled check status=%d, want 200: %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("disabled check content-type=%q", ct)
	}
	out := decodeUpdateBody(t, rec)
	if out["disabled"] != true {
		t.Errorf("disabled check must expose disabled:true, got %v", out["disabled"])
	}
	if out["current"] != "vulnhub-test-1.2.3" {
		t.Errorf("current=%v, want vulnhub-test-1.2.3", out["current"])
	}
	if out["has_update"] != false {
		t.Errorf("has_update=%v, want false", out["has_update"])
	}
	if out["comparable"] != false {
		t.Errorf("comparable=%v, want false", out["comparable"])
	}
	if _, ok := out["latest"]; ok {
		t.Errorf("disabled check must not advertise a latest release, got %v", out["latest"])
	}
	// 前端会把 error 渲染成「GitHub 不可达」红框，禁用态不能设置 error；
	// 说明放 boot_notice（琥珀色提示条）。
	if _, ok := out["error"]; ok {
		t.Errorf("disabled check must not set error: %v", out["error"])
	}
	notice, _ := out["boot_notice"].(string)
	if !strings.Contains(notice, "ARTEX_SELFUPDATE_DISABLED") || !strings.Contains(notice, "禁用") {
		t.Errorf("boot_notice does not explain the managed disable: %q", notice)
	}
	if out["has_backup"] != false {
		t.Errorf("has_backup=%v, want false while disabled", out["has_backup"])
	}
	if *calls != 0 {
		t.Fatalf("disabled check performed %d GitHub release fetch(es), want 0", *calls)
	}
}

func TestUpdateMutatingEndpointsDisabledReturn403(t *testing.T) {
	t.Setenv("ARTEX_SELFUPDATE_DISABLED", "1")
	calls := trackUpdateFetch(t)

	cases := []struct {
		name   string
		method string
		path   string
		call   func(*Server, http.ResponseWriter, *http.Request)
	}{
		{"apply", http.MethodPost, "/api/update/apply", (*Server).updateApply},
		{"rollback", http.MethodPost, "/api/update/rollback", (*Server).updateRollback},
		{"stream", http.MethodGet, "/api/update/stream", (*Server).updateStream},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{}
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, nil)
			tc.call(s, rec, req)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("status=%d, want 403: %s", rec.Code, rec.Body.String())
			}
			if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
				t.Fatalf("content-type=%q, want JSON (stream must not open SSE while disabled)", ct)
			}
			out := decodeUpdateBody(t, rec)
			if out["disabled"] != true {
				t.Errorf("disabled=%v, want true", out["disabled"])
			}
			msg, _ := out["error"].(string)
			if !strings.Contains(msg, "ARTEX_SELFUPDATE_DISABLED") {
				t.Errorf("error=%q does not name the disable switch", msg)
			}
		})
	}
	select {
	case <-restartCh:
		t.Fatal("disabled update endpoints must not request a process restart")
	default:
	}
	if *calls != 0 {
		t.Fatalf("disabled endpoints performed %d GitHub release fetch(es), want 0", *calls)
	}
}

func TestUpdateSettingsDisabledCannotBeChanged(t *testing.T) {
	t.Setenv("ARTEX_SELFUPDATE_DISABLED", "1")
	// s.m 为 nil：如果禁用分支不小心走到数据库读写会直接 panic，本用例即失败。
	s := &Server{}

	rec := httptest.NewRecorder()
	s.getUpdateSettings(rec, httptest.NewRequest(http.MethodGet, "/api/update/settings", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET settings status=%d, want 200: %s", rec.Code, rec.Body.String())
	}
	out := decodeUpdateBody(t, rec)
	if out["disabled"] != true {
		t.Errorf("GET settings disabled=%v, want true", out["disabled"])
	}
	if out["proxy"] != "" {
		t.Errorf("GET settings proxy=%v, want empty while disabled", out["proxy"])
	}

	rec = httptest.NewRecorder()
	body := strings.NewReader(`{"proxy":"http://127.0.0.1:7897"}`)
	s.putUpdateSettings(rec, httptest.NewRequest(http.MethodPut, "/api/update/settings", body))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("PUT settings status=%d, want 403: %s", rec.Code, rec.Body.String())
	}
	out = decodeUpdateBody(t, rec)
	if out["disabled"] != true {
		t.Errorf("PUT settings disabled=%v, want true", out["disabled"])
	}
	msg, _ := out["error"].(string)
	if !strings.Contains(msg, "ARTEX_SELFUPDATE_DISABLED") {
		t.Errorf("PUT settings error=%q does not explain the disable", msg)
	}

	if client, _, err := s.updateClient(); err == nil || client != nil {
		t.Fatalf("updateClient() while disabled = (%v, %v), want (nil, error)", client, err)
	}
}
