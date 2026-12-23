package vulnhub

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
)

func TestListTicketsFilteredPassesQueryAndDecodes(t *testing.T) {
	var got url.Values
	var gotMethod, gotPath string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query()
		gotMethod, gotPath = r.Method, r.URL.Path
		_, _ = w.Write([]byte(`{
			"items":[
				{"id":"t1","no":"T-1","status":"open","sourceType":"audit","targetType":"vuln","targetId":"v1","targetCode":"R-01","targetTitle":"反射型 XSS","title":"工单标题","projectId":"p1","cycle":2,"createdAt":"2026-12-23T10:00:00Z"},
				{"id":"t2","no":"T-2","status":"answered","targetType":"chain","targetId":"c1","projectId":"p1"}
			],
			"total":42,"page":2,"pageSize":50,
			"stats":{"open":1,"answered":1,"closed":0,"total":42}
		}`))
	})
	list, err := c.ListTicketsFiltered(context.Background(), TicketListFilter{
		ProjectID: "p1", Status: "open,answered", TargetType: "vuln", SourceType: "audit",
		Q: "xss", Page: 2, PageSize: 50, IncludeClosed: true, IncludeInAudit: true, AssigneeID: "u1",
	})
	if err != nil {
		t.Fatalf("ListTicketsFiltered: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v1/report-tickets" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	want := map[string]string{
		"projectId": "p1", "status": "open,answered", "targetType": "vuln", "sourceType": "audit",
		"q": "xss", "page": "2", "pageSize": "50", "includeClosed": "true", "includeInAudit": "true",
		"assigneeId": "u1",
	}
	for k, v := range want {
		if got.Get(k) != v {
			t.Errorf("query %s = %q, want %q", k, got.Get(k), v)
		}
	}
	if len(list.Items) != 2 || list.Items[0].Title != "工单标题" || list.Items[0].ProjectID != "p1" || list.Items[0].Cycle != 2 {
		t.Fatalf("items = %+v", list.Items)
	}
	if list.Items[1].TargetType != "chain" || list.Items[1].Status != "answered" {
		t.Fatalf("second item = %+v", list.Items[1])
	}
	if list.Total != 42 || list.Page != 2 || list.PageSize != 50 || list.Stats == nil || list.Stats.Answered != 1 {
		t.Fatalf("envelope = %+v stats=%+v", list, list.Stats)
	}

	// Zero values are omitted (platform defaults apply), and a null items list
	// decodes to an empty non-nil slice.
	got = nil
	c2, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Query()
		_, _ = w.Write([]byte(`{"items":null,"total":0}`))
	})
	empty, err := c2.ListTicketsFiltered(context.Background(), TicketListFilter{})
	if err != nil {
		t.Fatalf("empty filter: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("zero filter sent query %v", got)
	}
	if empty.Items == nil || len(empty.Items) != 0 {
		t.Fatalf("null items should be non-nil empty slice: %#v", empty.Items)
	}
}

func TestGetTicketDetailDecodesSnapshotMissingAndThread(t *testing.T) {
	detailJSON := `{
		"id":"t-1","no":"T-1","status":"open","sourceType":"audit","targetType":"vuln",
		"targetId":"v-1","targetCode":"R-01","targetTitle":"反射型 XSS","title":"工单标题","projectId":"p1","cycle":2,
		"content":"工单正文",
		"messages":[{"id":"m1","authorKind":"staff","authorName":"张三","authorRole":"staff","body":"已处理","visibility":"public","createdAt":"2026-12-23T10:00:00Z"}],
		"events":[{"id":"e1","action":"report.ticket.callback","kind":"callback","actorName":"系统","summary":"回调补料","createdAt":"2026-12-23T11:00:00Z"}],
		"contentSnapshot":{
			"auditItem":{"id":"a1","status":"pending_verify","cycle":2,"auditAction":"initial",
				"missing":[
					{"key":"l1.request","label":"原始 HTTP 请求包","level":"L1","required":true,"hint":"补请求包"},
					{"key":"optional","label":"可选说明","required":false},
					"legacy-string-item"
				]},
			"fixStatus":{"auditAction":"initial"}
		},
		"related":{"auditItem":{"id":"a1","auditAction":"initial"},"target":{"type":"vuln","id":"v-1"}},
		"provenance":"frozen","isRetestTicket":false,"latestRetest":null
	}`
	var gotPath, gotMethod string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod = r.URL.Path, r.Method
		_, _ = w.Write([]byte(detailJSON))
	})
	detail, err := c.GetTicketDetail(context.Background(), "t-1")
	if err != nil {
		t.Fatalf("GetTicketDetail: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v1/report-tickets/t-1" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	if detail.ID != "t-1" || detail.Title != "工单标题" || detail.ProjectID != "p1" || detail.Cycle != 2 ||
		detail.TargetType != "vuln" || detail.TargetID != "v-1" || detail.Provenance != "frozen" {
		t.Fatalf("detail = %+v", detail)
	}
	if len(detail.Messages) != 1 || detail.Messages[0].AuthorName != "张三" || detail.Messages[0].Visibility != "public" {
		t.Fatalf("messages = %+v", detail.Messages)
	}
	if len(detail.Events) != 1 || detail.Events[0].Kind != "callback" {
		t.Fatalf("events = %+v", detail.Events)
	}
	missing, present := detail.ExtractMissing()
	if !present || len(missing) != 3 {
		t.Fatalf("ExtractMissing = %v present=%v", missing, present)
	}
	if missing[0].Key != "l1.request" || missing[0].Required == nil || !*missing[0].Required || missing[0].Level != "L1" || missing[0].Hint != "补请求包" {
		t.Fatalf("missing[0] = %+v", missing[0])
	}
	if missing[1].Required == nil || *missing[1].Required {
		t.Fatalf("missing[1] required=false lost: %+v", missing[1])
	}
	if missing[2].Key != "legacy-string-item" || missing[2].Required != nil {
		t.Fatalf("legacy missing item = %+v", missing[2])
	}
	if detail.IsRetest() {
		t.Fatal("initial ticket detected as retest")
	}
}

func TestGetTicketDetailMissingFallbacks(t *testing.T) {
	// No missing[] at all → present=false (the handler lets the body through).
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"id":"t-1","targetType":"vuln","projectId":"p1","contentSnapshot":{"auditItem":{"id":"a1"}}}`))
	})
	detail, err := c.GetTicketDetail(context.Background(), "t-1")
	if err != nil {
		t.Fatal(err)
	}
	if missing, present := detail.ExtractMissing(); present || missing != nil {
		t.Fatalf("no missing[] should be absent: %v %v", missing, present)
	}

	// contentSnapshot.auditItem.missing wins over related.
	c2, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"contentSnapshot":{"auditItem":{"missing":[{"key":"snap","label":"快照缺项","required":true}]}},
			"related":{"auditItem":{"missing":[{"key":"rel","label":"关联缺项","required":true}]}}
		}`))
	})
	d2, _ := c2.GetTicketDetail(context.Background(), "t-1")
	m2, present := d2.ExtractMissing()
	if !present || len(m2) != 1 || m2[0].Key != "snap" {
		t.Fatalf("snapshot missing should win: %v", m2)
	}

	// Fallback to related.auditItem.missing when the snapshot has none.
	c3, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{
			"contentSnapshot":{"auditItem":{"id":"a1"}},
			"related":{"auditItem":{"missing":[{"key":"rel","label":"关联缺项","required":true}]}}
		}`))
	})
	d3, _ := c3.GetTicketDetail(context.Background(), "t-1")
	m3, present := d3.ExtractMissing()
	if !present || len(m3) != 1 || m3[0].Key != "rel" {
		t.Fatalf("related fallback missing = %v present=%v", m3, present)
	}

	// Empty missing[] is present (gate runs, requiredCount 0 → ok).
	c4, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"contentSnapshot":{"auditItem":{"missing":[]}}}`))
	})
	d4, _ := c4.GetTicketDetail(context.Background(), "t-1")
	m4, present := d4.ExtractMissing()
	if !present || m4 == nil || len(m4) != 0 {
		t.Fatalf("empty missing[] should be present & non-nil: %#v present=%v", m4, present)
	}

	// Top-level fallback.
	c5, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"missing":[{"key":"root","label":"根缺项"}]}`))
	})
	d5, _ := c5.GetTicketDetail(context.Background(), "t-1")
	m5, present := d5.ExtractMissing()
	if !present || len(m5) != 1 || m5[0].Key != "root" {
		t.Fatalf("top-level fallback missing = %v present=%v", m5, present)
	}
}

func TestTicketDetailIsRetestSignals(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string
		want bool
	}{
		{"flag", `{"targetType":"vuln","isRetestTicket":true}`, true},
		{"snapshot auditAction", `{"targetType":"vuln","contentSnapshot":{"auditItem":{"auditAction":"retest"}}}`, true},
		{"snapshot fixStatus", `{"targetType":"vuln","contentSnapshot":{"fixStatus":{"auditAction":"retest"}}}`, true},
		{"related auditAction", `{"targetType":"vuln","related":{"auditItem":{"auditAction":"retest"}}}`, true},
		{"related payload round", `{"targetType":"vuln","related":{"auditItem":{"payload":{"retestRound":2}}}}`, true},
		{"related payload fixRetestRound string", `{"targetType":"vuln","related":{"auditItem":{"payload":{"fixRetestRound":"3"}}}}`, true},
		{"related payload auditAction", `{"targetType":"vuln","related":{"auditItem":{"payload":{"auditAction":"retest"}}}}`, true},
		{"related top-level retestRound", `{"targetType":"vuln","related":{"auditItem":{"retestRound":1}}}`, true},
		{"chain never retest", `{"targetType":"chain","isRetestTicket":true,"contentSnapshot":{"auditItem":{"auditAction":"retest"}}}`, false},
		{"initial", `{"targetType":"vuln","isRetestTicket":false,"contentSnapshot":{"auditItem":{"auditAction":"initial"}},"related":{"auditItem":{"auditAction":"initial"}}}`, false},
		{"empty", `{"targetType":"vuln"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d TicketDetail
			if err := json.Unmarshal([]byte(tc.json), &d); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			if got := d.IsRetest(); got != tc.want {
				t.Fatalf("IsRetest() = %v, want %v (detail %+v)", got, tc.want, d)
			}
		})
	}
}

func TestReplyTicketPostsBodyAndVisibility(t *testing.T) {
	var gotMethod, gotPath string
	var raw []byte
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		raw, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"r1","ticketId":"t-1","no":"T-1","status":"answered","visibility":"public","reviewId":"rv1"}`))
	})
	out, err := c.ReplyTicket(context.Background(), "t-1", "已收到反馈，正在补充材料。", "public")
	if err != nil {
		t.Fatalf("ReplyTicket: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/report-tickets/t-1/replies" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("body %q: %v", raw, err)
	}
	if body["body"] != "已收到反馈，正在补充材料。" || body["visibility"] != "public" {
		t.Fatalf("reply body = %v", body)
	}
	if out == nil || out.ID != "r1" || out.Status != "answered" || out.ReviewID != "rv1" {
		t.Fatalf("reply receipt = %+v", out)
	}

	// Validation happens client-side before any request.
	calls := 0
	c2, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) { calls++ })
	for _, tc := range []struct {
		body, visibility string
	}{
		{"", "public"},
		{"   ", "public"},
		{"x", "everyone"},
		{"x", ""},
		{string(make([]byte, TicketReplyMax+1)), "public"},
	} {
		if _, err := c2.ReplyTicket(context.Background(), "t-1", tc.body, tc.visibility); err == nil {
			t.Errorf("invalid reply accepted: body=%d vis=%q", len(tc.body), tc.visibility)
		}
	}
	if _, err := c2.ReplyTicket(context.Background(), "", "x", "public"); err == nil {
		t.Error("empty ticket id accepted")
	}
	if calls != 0 {
		t.Fatalf("invalid replies reached the platform: %d calls", calls)
	}
}

func TestUpdateTicketStatusPatches(t *testing.T) {
	var gotMethod, gotPath string
	var raw []byte
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		raw, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"id":"t-1","no":"T-1","status":"closed","changed":true,"closedAt":"2026-12-23T12:00:00Z"}`))
	})
	out, err := c.UpdateTicketStatus(context.Background(), "t-1", "closed")
	if err != nil {
		t.Fatalf("UpdateTicketStatus: %v", err)
	}
	if gotMethod != http.MethodPatch || gotPath != "/api/v1/report-tickets/t-1" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "closed" {
		t.Fatalf("patch body = %v", body)
	}
	if out == nil || out.Status != "closed" || !out.Changed {
		t.Fatalf("status receipt = %+v", out)
	}
	if _, err := c.UpdateTicketStatus(context.Background(), "t-1", "bogus"); err == nil {
		t.Fatal("invalid status accepted")
	}
}
