package vulnhub

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestClient(t *testing.T, h http.HandlerFunc, mutate ...func(*Options)) (*Client, *httptest.Server) {
	t.Helper()
	ts := httptest.NewServer(h)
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
		t.Fatalf("New: %v", err)
	}
	return c, ts
}

func TestPushVulnHeadersPayloadAndNoVerificationField(t *testing.T) {
	var gotPath, gotMethod, gotToken, gotVerif string
	var rawBody []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		gotToken = r.Header.Get("x-api-token")
		gotVerif = r.Header.Get("X-ARTEX-Verification")
		rawBody, _ = ioReadAll(r)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"v1","code":"R-01","externalId":"artex:inst:finding:7","idempotent":false,"dedup":"created","title":"x"}`))
	}))
	defer ts.Close()
	c, err := New(Options{BaseURL: ts.URL, APIKey: "vh_artex_secret_value", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	in := PushVulnInput{
		Title: "SQL注入漏洞", Severity: "high", Location: "https://t/a?id=1",
		Description: "用户输入进入 SQL 查询，可读取任意数据。", Reproduction: "curl 'https://t/a?id=1' 返回数据库报错",
		Remediation: "使用参数化查询并限制数据库账号权限", VulnType: "injection",
		ExternalID: "artex:inst:finding:7",
		TestCases:  []VulnTestCase{{Order: 1, Request: strings.Repeat("R", 30), Response: strings.Repeat("S", 30)}},
	}
	got, err := c.PushVuln(context.Background(), "p1", in, WithVerification("reproduced"))
	if err != nil {
		t.Fatalf("PushVuln: %v", err)
	}
	if got.ID != "v1" || got.Code != "R-01" || got.Dedup != "created" || got.Idempotent {
		t.Fatalf("result = %+v", got)
	}
	if gotPath != "/api/v1/projects/p1/vulns" || gotMethod != http.MethodPost {
		t.Fatalf("path/method = %s %s", gotMethod, gotPath)
	}
	if gotToken != "vh_artex_secret_value" {
		t.Fatalf("token header = %q", gotToken)
	}
	if gotVerif != "reproduced" {
		t.Fatalf("verification header = %q", gotVerif)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawBody, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, exists := decoded["verification"]; exists {
		t.Fatal("verification must not be sent as a JSON field")
	}
	if decoded["externalId"] != "artex:inst:finding:7" || decoded["vulnType"] != "injection" {
		t.Fatalf("payload = %v", decoded)
	}
}

func TestValidateVulnMissingAndOK(t *testing.T) {
	var body map[string]any
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/api/v1/projects/p1/vulns/validate" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"valid":false,"missing":[{"key":"pocPackets","label":"完整报文","hint":"补报文"}],"warnings":["短"]}`))
	})
	res, err := c.ValidateVuln(context.Background(), "p1", PushVulnInput{Title: "SQL注入漏洞"})
	if err != nil {
		t.Fatalf("ValidateVuln: %v", err)
	}
	if res.Passed() || len(res.Missing) != 1 || res.Missing[0].Key != "pocPackets" || len(res.Warnings) != 1 {
		t.Fatalf("result = %+v", res)
	}
	if body["title"] != "SQL注入漏洞" {
		t.Fatalf("request body = %v", body)
	}
}

func TestRetry429And500ThenSuccess(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError} {
		var calls atomic.Int32
		c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				if status == http.StatusTooManyRequests {
					w.Header().Set("Retry-After", "0")
				}
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"code":"TEMP","message":"try later"}`))
				return
			}
			_, _ = w.Write([]byte(`{"id":"v1","code":"R-01","externalId":"e"}`))
		}, func(o *Options) { o.MaxRetries = 2 })
		if _, err := c.PushVuln(context.Background(), "p1", PushVulnInput{Title: "t", ExternalID: "e"}); err != nil {
			t.Fatalf("status %d: %v", status, err)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("status %d: calls = %d, want 2", status, got)
		}
	}
}

func Test4xxNoRetryAndStructuredErrorRedaction(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":"VULN_ELEMENTS_MISSING","message":"bad key vh_artex_secret_value","details":{"missing":[{"key":"title","label":"名称","hint":"至少4字"}]}}`))
	}, func(o *Options) { o.MaxRetries = 3 })
	_, err := c.PushVuln(context.Background(), "p1", PushVulnInput{Title: "x"})
	if err == nil {
		t.Fatal("expected error")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
	var ae *APIError
	if !errors.As(err, &ae) {
		t.Fatalf("error type = %T", err)
	}
	if ae.Status != 400 || ae.Code != "VULN_ELEMENTS_MISSING" || len(ae.Missing) != 1 || ae.Missing[0].Key != "title" {
		t.Fatalf("api error = %+v", ae)
	}
	if strings.Contains(ae.Error(), "vh_artex_secret_value") {
		t.Fatal("API key leaked in error")
	}
}

func TestRevokedKeyDetectionAndNoRetry(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"ARTEX_KEY_REVOKED","message":"API Key 已吊销"}`))
	}, func(o *Options) { o.MaxRetries = 3 })
	_, err := c.PushVuln(context.Background(), "p1", PushVulnInput{Title: "x"})
	if err == nil || !IsRevoked(err) || CodeOf(err) != "ARTEX_KEY_REVOKED" {
		t.Fatalf("err = %v revoked=%v code=%q", err, IsRevoked(err), CodeOf(err))
	}
	if calls.Load() != 1 {
		t.Fatalf("401 retried: calls = %d", calls.Load())
	}
}

func TestRedirectRefused(t *testing.T) {
	var hits atomic.Int32
	var target *httptest.Server
	target = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"id":"should-not-follow"}`))
	}))
	defer target.Close()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/x", http.StatusFound)
	}))
	defer ts.Close()
	c, err := New(Options{BaseURL: ts.URL, APIKey: "k", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.PushVuln(context.Background(), "p1", PushVulnInput{Title: "x"})
	if err == nil || hits.Load() != 0 {
		t.Fatalf("redirect followed? err=%v hits=%d", err, hits.Load())
	}
	if !IsStatus(err, http.StatusFound) {
		t.Fatalf("expected 302 APIError, got %v", err)
	}
}

func TestAlternateAuthHeaderAndNoPlaintextURL(t *testing.T) {
	var gotKey, gotAuth string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("X-ARTEX-Key")
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{"id":"p1","status":"first_test"}`))
	}, func(o *Options) { o.AuthHeader = "X-ARTEX-Key" })
	if _, err := c.GetProject(context.Background(), "p1"); err != nil {
		t.Fatal(err)
	}
	if gotKey != "vh_artex_secret_value" || gotAuth != "" {
		t.Fatalf("key=%q auth=%q", gotKey, gotAuth)
	}
}

func TestUploadEvidenceJSONBase64(t *testing.T) {
	var body map[string]any
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/projects/p1/evidences" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"ev1","sha256":"abc","kind":"screenshot","filename":"shot.png"}`))
	})
	ev, err := c.UploadEvidence(context.Background(), "p1", EvidenceUpload{
		Filename: "shot.png", MIME: "image/png", Caption: "proof · 截图", Kind: "screenshot",
		Content: []byte("png-bytes"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if ev.ID != "ev1" || ev.SHA256 != "abc" || ev.Kind != "screenshot" {
		t.Fatalf("evidence = %+v", ev)
	}
	if body["filename"] != "shot.png" || body["kind"] != "screenshot" || body["caption"] != "proof · 截图" {
		t.Fatalf("upload body = %v", body)
	}
	raw, _ := base64.StdEncoding.DecodeString(body["base64"].(string))
	if string(raw) != "png-bytes" {
		t.Fatalf("decoded = %q", raw)
	}
}

func TestProjectPhase(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/projects/p1" {
			_, _ = w.Write([]byte(`{"id":"p1","name":"demo","status":"retest"}`))
			return
		}
		t.Errorf("unexpected path %s", r.URL.Path)
	})
	p, err := c.GetProject(context.Background(), "p1")
	if err != nil || p.Phase() != "retest" {
		t.Fatalf("project = %+v err=%v", p, err)
	}
}

// TestHeartbeatPathBodyAndResponse pins the v1.44 platform contract:
// POST /api/v1/artex/heartbeat with {version?, egressIp?} and
// {ok, clientId, clientName, serverTime} in the response.
func TestHeartbeatPathBodyAndResponse(t *testing.T) {
	var gotMethod, gotPath, gotQuery, gotToken, gotAuth, gotVerif, gotCT string
	var rawBody []byte
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotQuery = r.Method, r.URL.Path, r.URL.RawQuery
		gotToken = r.Header.Get("x-api-token")
		gotAuth = r.Header.Get("Authorization")
		gotVerif = r.Header.Get("X-ARTEX-Verification")
		gotCT = r.Header.Get("Content-Type")
		rawBody, _ = ioReadAll(r)
		_, _ = w.Write([]byte(`{"ok":true,"clientId":"c-1","clientName":"artex-prod","serverTime":"2026-12-23T10:00:00.000Z"}`))
	})
	res, err := c.Heartbeat(context.Background(), " 0.3.43-vulnhub ", " 203.0.113.9 ")
	if err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/artex/heartbeat" || gotQuery != "" {
		t.Fatalf("heartbeat request = %s %s?%s, want POST /api/v1/artex/heartbeat", gotMethod, gotPath, gotQuery)
	}
	if gotToken != "vh_artex_secret_value" || gotAuth != "" {
		t.Fatalf("auth headers token=%q authorization=%q", gotToken, gotAuth)
	}
	if gotVerif != "" {
		t.Fatalf("heartbeat must not send X-ARTEX-Verification, got %q", gotVerif)
	}
	if !strings.Contains(gotCT, "application/json") {
		t.Fatalf("Content-Type = %q", gotCT)
	}
	var body map[string]any
	if err := json.Unmarshal(rawBody, &body); err != nil {
		t.Fatalf("heartbeat body %q: %v", rawBody, err)
	}
	if len(body) != 2 || body["version"] != "0.3.43-vulnhub" || body["egressIp"] != "203.0.113.9" {
		t.Fatalf("heartbeat body = %v, want only trimmed version+egressIp", body)
	}
	if !res.OK || res.ClientID != "c-1" || res.ClientName != "artex-prod" || res.ServerTime != "2026-12-23T10:00:00.000Z" {
		t.Fatalf("heartbeat result = %+v", res)
	}
}

func TestHeartbeatOmitsEmptyOptionalFields(t *testing.T) {
	var body map[string]any
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/artex/heartbeat" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"ok":true,"clientId":"c-1","clientName":"artex-prod","serverTime":"t"}`))
	})
	if _, err := c.Heartbeat(context.Background(), "   ", ""); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	if len(body) != 0 {
		t.Fatalf("empty optional fields should be omitted, body = %v", body)
	}
}

func TestHeartbeatNoRetryOn401RevokedOrExpired(t *testing.T) {
	for _, code := range []string{"ARTEX_KEY_REVOKED", "ARTEX_KEY_EXPIRED"} {
		t.Run(code, func(t *testing.T) {
			var calls atomic.Int32
			c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(http.StatusUnauthorized)
				// The message deliberately echoes the key: the client must redact it.
				_, _ = w.Write([]byte(`{"code":"` + code + `","message":"key vh_artex_secret_value rejected"}`))
			}, func(o *Options) { o.MaxRetries = 3 })
			res, err := c.Heartbeat(context.Background(), "v1", "")
			if err == nil || res != nil {
				t.Fatalf("heartbeat = %+v err=%v, want 401 error", res, err)
			}
			if calls.Load() != 1 {
				t.Fatalf("401 retried: calls = %d, want 1", calls.Load())
			}
			if !IsStatus(err, http.StatusUnauthorized) || CodeOf(err) != code || !IsRevoked(err) {
				t.Fatalf("err = %v status=%v code=%q revoked=%v", err, IsStatus(err, http.StatusUnauthorized), CodeOf(err), IsRevoked(err))
			}
			if strings.Contains(err.Error(), "vh_artex_secret_value") {
				t.Fatal("API key leaked in heartbeat error")
			}
		})
	}
}

func TestHeartbeatRetries5xxThenSucceeds(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"code":"TEMP","message":"try later"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"clientId":"c-1","clientName":"artex-prod","serverTime":"t"}`))
	}, func(o *Options) { o.MaxRetries = 2 })
	res, err := c.Heartbeat(context.Background(), "v1", "")
	if err != nil || res == nil || res.ClientID != "c-1" {
		t.Fatalf("heartbeat = %+v err=%v", res, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2 (one 503 retry)", calls.Load())
	}
}

func TestHeartbeatClientErrorNotRetried(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"code":"VALIDATION_FAILED","message":"version 过长"}`))
	}, func(o *Options) { o.MaxRetries = 3 })
	if _, err := c.Heartbeat(context.Background(), strings.Repeat("v", 100), ""); err == nil || CodeOf(err) != "VALIDATION_FAILED" {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("400 retried: calls = %d, want 1", calls.Load())
	}
}

func TestHeartbeatNotAcknowledgedAndMalformed(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":false}`))
	})
	if _, err := c.Heartbeat(context.Background(), "v1", ""); err == nil || !strings.Contains(err.Error(), "not acknowledged") {
		t.Fatalf("ok=false err = %v", err)
	}
	c2, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<html>gateway</html>`))
	})
	if _, err := c2.Heartbeat(context.Background(), "v1", ""); err == nil {
		t.Fatal("malformed 200 body must be an error")
	}
}

func TestListRetestPendingFlowState(t *testing.T) {
	var gotFlow string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotFlow = r.URL.Query().Get("flowState")
		_, _ = w.Write([]byte(`{"items":[{"id":"v1","flowState":"retest_pending"}],"total":1}`))
	})
	list, err := c.ListRetestPending(context.Background(), "p1")
	if err != nil || len(list.Items) != 1 || list.Items[0].ID != "v1" {
		t.Fatalf("list = %+v err=%v", list, err)
	}
	if gotFlow != "retest_pending" {
		t.Fatalf("flowState = %q", gotFlow)
	}
}

func TestPushRetestD100AndNoBlindRetry(t *testing.T) {
	var body map[string]any
	var calls atomic.Int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/api/v1/vulns/v1/retests" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"retestId":"rt1","round":2,"vulnStatus":"fixed","isFixed":true}`))
	})
	in := BuildRetestPayload(RetestBuildInput{
		LocalVerdict: "fixed", Summary: "已修复", Evidence: "复测请求返回 200 且原注入回显消失",
		EvidenceIDs: []string{"ev-fix"},
	})
	res, err := c.PushRetest(context.Background(), "v1", in)
	if err != nil {
		t.Fatal(err)
	}
	if res.RetestID != "rt1" || res.Round != 2 || res.IsFixed == nil || !*res.IsFixed {
		t.Fatalf("result = %+v", res)
	}
	if body["result"] != "fixed" || body["vulnStatus"] != "fixed" || body["isFixed"] != true {
		t.Fatalf("body = %v", body)
	}
	if _, exists := body["verification"]; exists {
		t.Fatal("retest must not send verification")
	}
	if _, exists := body["evidenceId"]; exists {
		t.Fatal("should use evidences[]")
	}
	roles := body["evidences"].([]any)
	if roles[0].(map[string]any)["role"] != "fix" {
		t.Fatalf("evidence role = %v", roles)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d", calls.Load())
	}
}

func TestPushRetestServerErrorIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"code":"INTERNAL"}`))
	}, func(o *Options) { o.MaxRetries = 2 })
	_, err := c.PushRetest(context.Background(), "v1", BuildRetestPayload(RetestBuildInput{LocalVerdict: "fixed", Summary: "x", Evidence: "y", EvidenceIDs: []string{"e"}}))
	if err == nil || calls.Load() != 1 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}

func TestInitialSnapshotNotFoundAndRetests(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vulns/v1/initial-snapshot":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"NOT_FOUND"}`))
		case "/api/v1/vulns/v1/retests":
			_, _ = w.Write([]byte(`{"items":[{"id":"r1","round":1,"result":"fixed"}]}`))
		default:
			t.Errorf("path = %s", r.URL.Path)
		}
	})
	if _, err := c.GetInitialSnapshot(context.Background(), "v1"); !IsNotFound(err) {
		t.Fatalf("snapshot err = %v", err)
	}
	items, err := c.ListRetests(context.Background(), "v1")
	if err != nil || len(items) != 1 || items[0].Result != "fixed" {
		t.Fatalf("retests = %+v err=%v", items, err)
	}
}

func TestBulkAsyncAndJobs(t *testing.T) {
	var paths []string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch r.URL.Path {
		case "/api/v1/projects/p1/vulns/bulk-async":
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"jobId":"j1","status":"queued","received":2,"batchKey":"bk","dedupHit":false}`))
		case "/api/v1/projects/p1/vulns/bulk-async/j1":
			_, _ = w.Write([]byte(`{"jobId":"j1","status":"success","results":[{"externalId":"e1","id":"v1","code":"R-01"}]}`))
		case "/api/v1/projects/p1/vulns/bulk-async/j1/retry":
			_, _ = w.Write([]byte(`{"jobId":"j1","status":"queued"}`))
		}
	})
	job, err := c.PushVulnBulkAsync(context.Background(), "p1", BulkAsyncInput{Vulns: []PushVulnInput{{Title: "a"}, {Title: "b"}}, BatchKey: "bk"})
	if err != nil || job.JobID != "j1" || job.Received != 2 {
		t.Fatalf("job=%+v err=%v", job, err)
	}
	got, err := c.GetJob(context.Background(), "p1", "j1")
	if err != nil || got.Status != "success" || len(got.Results) != 1 || got.Results[0].Code != "R-01" {
		t.Fatalf("get job=%+v err=%v", got, err)
	}
	if _, err := c.RetryJob(context.Background(), "p1", "j1"); err != nil {
		t.Fatal(err)
	}
	want := []string{"POST /api/v1/projects/p1/vulns/bulk-async", "GET /api/v1/projects/p1/vulns/bulk-async/j1", "POST /api/v1/projects/p1/vulns/bulk-async/j1/retry"}
	if strings.Join(paths, ",") != strings.Join(want, ",") {
		t.Fatalf("paths = %v", paths)
	}
}

func TestTicketsListGetAndCallback(t *testing.T) {
	var gotPath, gotMethod string
	var cb TicketCallbackInput
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		switch r.URL.Path {
		case "/api/v1/report-tickets":
			_, _ = w.Write([]byte(`{"items":[{"id":"t1","status":"open","sourceType":"audit"}],"total":1}`))
		case "/api/v1/report-tickets/t1":
			_, _ = w.Write([]byte(`{"id":"t1","status":"open"}`))
		case "/api/v1/report-tickets/t1/callback":
			_ = json.NewDecoder(r.Body).Decode(&cb)
			_, _ = w.Write([]byte(`{"ok":true,"cycle":2}`))
		}
	})
	list, err := c.ListTickets(context.Background(), "p1", "")
	if err != nil || len(list.Items) != 1 || list.Items[0].SourceType != "audit" {
		t.Fatalf("list=%+v err=%v", list, err)
	}
	if _, err := c.GetTicket(context.Background(), "t1"); err != nil {
		t.Fatal(err)
	}
	in := TicketCallbackInput{VerificationSummary: "补充", Fields: map[string]any{"description": "x"}, EvidenceIDs: []string{"e1"}}
	if _, err := c.CallbackTicket(context.Background(), "t1", in); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/report-tickets/t1/callback" {
		t.Fatalf("callback = %s %s", gotMethod, gotPath)
	}
	if cb.Fields["description"] != "x" || len(cb.EvidenceIDs) != 1 {
		t.Fatalf("callback body = %+v", cb)
	}
}

func TestResponseLimit(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 1024)))
	}, func(o *Options) { o.MaxResponseBytes = 64 })
	_, err := c.GetProject(context.Background(), "p1")
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v", err)
	}
}

func TestNormalizeBaseURL(t *testing.T) {
	cases := map[string]string{
		"https://vh.example":         "https://vh.example/api/v1",
		"https://vh.example/":        "https://vh.example/api/v1",
		"https://vh.example/api/v1/": "https://vh.example/api/v1",
		"http://127.0.0.1:8788/base": "http://127.0.0.1:8788/base/api/v1",
	}
	for in, want := range cases {
		got, err := NormalizeBaseURL(in)
		if err != nil || got != want {
			t.Fatalf("NormalizeBaseURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "vh.example", "ftp://x", "https://x/?a=1", "https://u:p@x"} {
		if _, err := NormalizeBaseURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

// ioReadAll mirrors io.ReadAll without importing io in every test helper.
func ioReadAll(r *http.Request) ([]byte, error) {
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := r.Body.Read(buf)
		if n > 0 {
			b.Write(buf[:n])
		}
		if err != nil {
			if err.Error() == "EOF" {
				return []byte(b.String()), nil
			}
			return []byte(b.String()), nil
		}
	}
}
