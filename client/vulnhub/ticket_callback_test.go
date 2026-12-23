package vulnhub

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestTicketCallbackPartialRetestPassthrough guards the raw JSON contract of
// the callback `retest` member: a partial edit (no result) must be forwarded
// verbatim and must NOT gain explicit null vulnStatus/isFixed fields, which
// would make the platform reject it with RETEST_STATUS_MISMATCH.
func TestTicketCallbackPartialRetestPassthrough(t *testing.T) {
	partial := json.RawMessage(`{"summary":"仅更新本轮说明","evidences":[{"evidenceId":"ev9","role":"fix"}]}`)
	in := TicketCallbackInput{
		VerificationSummary: "补充了复测说明与证据",
		Fields:              map[string]any{"title": "x"},
		Retest:              partial,
	}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	var retest map[string]any
	if err := json.Unmarshal(got["retest"], &retest); err != nil {
		t.Fatalf("retest is not an object: %s", got["retest"])
	}
	for _, key := range []string{"result", "vulnStatus", "isFixed"} {
		if _, ok := retest[key]; ok {
			t.Fatalf("partial callback retest must not synthesize %q: %s", key, got["retest"])
		}
	}
	if retest["summary"] != "仅更新本轮说明" {
		t.Fatalf("retest summary = %v", retest["summary"])
	}

	// The retest endpoint type still serializes D100 nulls explicitly.
	pb, err := json.Marshal(PushRetestInput{Result: "unverifiable"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pb), `"vulnStatus":null`) || !strings.Contains(string(pb), `"isFixed":null`) {
		t.Fatalf("PushRetestInput must keep explicit D100 nulls: %s", pb)
	}
}

func TestBuildTicketCallbackLeavesRetestNilAndOmitsIt(t *testing.T) {
	cb := BuildTicketCallback(PushVulnInput{Title: "反射型 XSS"}, []string{"e1"}, "补充说明")
	if cb.Retest != nil {
		t.Fatalf("BuildTicketCallback must not invent a retest: %s", cb.Retest)
	}
	b, err := json.Marshal(cb)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), `"retest"`) {
		t.Fatalf("empty retest must be omitted: %s", b)
	}
	if len(cb.EvidenceIDs) != 1 || cb.EvidenceIDs[0] != "e1" {
		t.Fatalf("evidenceIds = %v", cb.EvidenceIDs)
	}
}

func TestPushRetestMetadataFieldsJSON(t *testing.T) {
	b, err := json.Marshal(PushRetestInput{Result: "fixed", RetestDate: "2026-12-23T10:00:00+08:00", RetesterID: "u-1"})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if m["retestDate"] != "2026-12-23T10:00:00+08:00" || m["retesterId"] != "u-1" {
		t.Fatalf("metadata missing from body: %s", b)
	}
	// Empty metadata stays omitted so existing payloads do not change.
	b2, err := json.Marshal(PushRetestInput{Result: "fixed"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b2), "retestDate") || strings.Contains(string(b2), "retesterId") {
		t.Fatalf("empty metadata must be omitted: %s", b2)
	}
}

func TestCallbackTicketSendsPartialRetestRawOverHTTP(t *testing.T) {
	var raw []byte
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/report-tickets/t1/callback" || r.Method != http.MethodPost {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		raw, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"ok":true,"cycle":2}`))
	})
	in := TicketCallbackInput{
		VerificationSummary: "补充说明",
		Fields:              map[string]any{"description": "updated"},
		Retest:              json.RawMessage(`{"summary":"仅更新说明"}`),
	}
	if _, err := c.CallbackTicket(context.Background(), "t1", in); err != nil {
		t.Fatal(err)
	}
	var body struct {
		Retest map[string]json.RawMessage `json:"retest"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("request body %q: %v", raw, err)
	}
	if string(body.Retest["summary"]) != `"仅更新说明"` {
		t.Fatalf("retest summary = %s (raw body %s)", body.Retest["summary"], raw)
	}
	for _, key := range []string{"result", "vulnStatus", "isFixed"} {
		if _, ok := body.Retest[key]; ok {
			t.Fatalf("partial callback retest gained %q: %s", key, raw)
		}
	}
}
