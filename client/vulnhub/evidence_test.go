package vulnhub

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"
)

func TestEvidenceListGetAndVulnListPathAndDecode(t *testing.T) {
	var gotPaths []string
	var gotQuery map[string][]string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.Method+" "+r.URL.Path)
		gotQuery = r.URL.Query()
		switch r.URL.Path {
		case "/api/v1/projects/p1/evidences":
			_, _ = w.Write([]byte(`{"items":[{"id":"e1","projectId":"p1","kind":"screenshot","filename":"a.png","mime":"image/png","size":3,"caption":null,"sha256":"abc","vulnCount":2,"url":"/uploads/o1/p1/ab/abc.png"},{"id":"e2","projectId":"p1","kind":"http","filename":"b.txt","caption":"traffic","vulnCount":0}],"total":2,"page":2,"pageSize":1}`))
		case "/api/v1/evidences/e1":
			_, _ = w.Write([]byte(`{"id":"e1","projectId":"p1","kind":"screenshot","filename":"a.png","size":3,"caption":"shot","sha256":"abc","role":"attachment","evidenceKind":"screenshot","evidence":{"role":"attachment","kind":"screenshot","sha256":"abc"},"storagePath":"o1/p1/ab/abc.png","url":"/uploads/o1/p1/ab/abc.png","vulns":[{"id":"v1","code":"R-01","title":"XSS","severity":"high","status":"open","sortOrder":2}]}`))
		case "/api/v1/vulns/v1/evidences":
			_, _ = w.Write([]byte(`{"items":[{"id":"e1","projectId":"p1","sortOrder":2}],"total":1}`))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	list, err := c.ListEvidences(context.Background(), "p1", ListEvidencesFilter{Page: 2, PageSize: 1, Kind: "screenshot", Q: "login"})
	if err != nil {
		t.Fatalf("ListEvidences: %v", err)
	}
	if len(list.Items) != 2 || list.Total != 2 || list.Page != 2 || list.PageSize != 1 {
		t.Fatalf("list = %+v", list)
	}
	if list.Items[0].ID != "e1" || list.Items[0].VulnCount == nil || *list.Items[0].VulnCount != 2 {
		t.Fatalf("list item[0] = %+v", list.Items[0])
	}
	if list.Items[0].Caption != nil {
		t.Fatalf("null caption = %v, want nil", *list.Items[0].Caption)
	}
	if list.Items[1].Caption == nil || *list.Items[1].Caption != "traffic" {
		t.Fatalf("caption = %v", list.Items[1].Caption)
	}
	if gotQuery["page"][0] != "2" || gotQuery["pageSize"][0] != "1" || gotQuery["kind"][0] != "screenshot" || gotQuery["q"][0] != "login" {
		t.Fatalf("query = %v", gotQuery)
	}

	ev, err := c.GetEvidence(context.Background(), "e1")
	if err != nil {
		t.Fatalf("GetEvidence: %v", err)
	}
	if ev.ProjectID != "p1" || ev.Role != "attachment" || ev.EvidenceKind != "screenshot" ||
		len(ev.Evidence) == 0 || len(ev.Vulns) != 1 || ev.Vulns[0].SortOrder != 2 ||
		ev.Caption == nil || *ev.Caption != "shot" {
		t.Fatalf("evidence = %+v", ev)
	}

	vlist, err := c.ListVulnEvidences(context.Background(), "v1")
	if err != nil {
		t.Fatalf("ListVulnEvidences: %v", err)
	}
	if len(vlist.Items) != 1 || vlist.Total != 1 || vlist.Items[0].SortOrder == nil || *vlist.Items[0].SortOrder != 2 {
		t.Fatalf("vuln list = %+v", vlist)
	}
	if vlist.Page != 0 || vlist.PageSize != 0 {
		t.Fatalf("vuln list should not invent page info: %+v", vlist)
	}

	want := []string{
		"GET /api/v1/projects/p1/evidences",
		"GET /api/v1/evidences/e1",
		"GET /api/v1/vulns/v1/evidences",
	}
	if len(gotPaths) != len(want) {
		t.Fatalf("calls = %v, want %v", gotPaths, want)
	}
	for i := range want {
		if gotPaths[i] != want[i] {
			t.Errorf("call[%d] = %q, want %q", i, gotPaths[i], want[i])
		}
	}
}

func TestEvidenceInputValidationNoHTTP(t *testing.T) {
	var calls int
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		t.Errorf("unexpected HTTP call %s %s", r.Method, r.URL.Path)
	})
	ctx := context.Background()
	if _, err := c.ListEvidences(ctx, "  ", ListEvidencesFilter{}); err == nil {
		t.Fatal("ListEvidences with empty projectId must fail")
	}
	if _, err := c.GetEvidence(ctx, ""); err == nil {
		t.Fatal("GetEvidence with empty id must fail")
	}
	if _, err := c.ListVulnEvidences(ctx, " "); err == nil {
		t.Fatal("ListVulnEvidences with empty id must fail")
	}
	if _, err := c.SignedEvidenceURLs(ctx, SignedEvidenceURLInput{}); err == nil {
		t.Fatal("SignedEvidenceURLs with no inputs must fail")
	}
	tooMany := make([]string, MaxSignedEvidenceURLs+1)
	for i := range tooMany {
		tooMany[i] = "/uploads/o1/p1/ab/x.png"
	}
	if _, err := c.SignedEvidenceURLs(ctx, SignedEvidenceURLInput{Paths: tooMany}); err == nil {
		t.Fatal("SignedEvidenceURLs over the batch cap must fail")
	}
	if _, err := c.AttachEvidence(ctx, "vuln", "v1", AttachEvidenceInput{}); err == nil {
		t.Fatal("AttachEvidence without evidenceId must fail")
	}
	if _, err := c.AttachEvidence(ctx, "nope", "v1", AttachEvidenceInput{EvidenceID: "e1"}); err == nil {
		t.Fatal("AttachEvidence with bad targetType must fail")
	}
	if _, err := c.GetEvidenceTarget(ctx, "nope", "x"); err == nil {
		t.Fatal("GetEvidenceTarget with bad targetType must fail")
	}
	if _, err := c.UpdateEvidence(ctx, " ", UpdateEvidenceInput{}); err == nil {
		t.Fatal("UpdateEvidence with empty id must fail")
	}
	if calls != 0 {
		t.Fatalf("validation made %d HTTP calls", calls)
	}
}

func TestEvidenceSignedURLsBodyAndDecode(t *testing.T) {
	var method, path string
	var body map[string]any
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(`{"items":[{"path":"/uploads/o1/p1/ab/x.png","url":"/uploads/o1/p1/ab/x.png?sig=abc&exp=1","expiresAt":"2026-12-23T12:05:00.000Z","evidenceId":"e1"}]}`))
	})
	res, err := c.SignedEvidenceURLs(context.Background(), SignedEvidenceURLInput{
		Paths:       []string{"/uploads/o1/p1/ab/x.png"},
		EvidenceIDs: []string{"e1"},
	})
	if err != nil {
		t.Fatalf("SignedEvidenceURLs: %v", err)
	}
	if method != http.MethodPost || path != "/api/v1/evidences/signed-url" {
		t.Fatalf("request = %s %s", method, path)
	}
	if len(res.Items) != 1 || res.Items[0].EvidenceID != "e1" || res.Items[0].ExpiresAt == "" || res.Items[0].URL == "" {
		t.Fatalf("result = %+v", res)
	}
	if _, ok := body["paths"].([]any); !ok {
		t.Fatalf("paths missing from body: %v", body)
	}
	if ids, ok := body["evidenceIds"].([]any); !ok || len(ids) != 1 || ids[0] != "e1" {
		t.Fatalf("evidenceIds missing from body: %v", body)
	}
}

func TestEvidenceAttachVulnAndChainRoutes(t *testing.T) {
	type captured struct {
		method, path string
		body         map[string]any
	}
	var got []captured
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		got = append(got, captured{method: r.Method, path: r.URL.Path, body: body})
		switch r.URL.Path {
		case "/api/v1/vulns/v1/evidences":
			_, _ = w.Write([]byte(`{"id":"e1","projectId":"p1","vulnId":"v1","sortOrder":3,"linked":true}`))
		case "/api/v1/chains/c1/evidences":
			_, _ = w.Write([]byte(`{"id":"c1","projectId":"p1","evidences":[{"evidenceId":"e1"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	sortOrder := 3
	raw, err := c.AttachEvidence(context.Background(), "vuln", "v1", AttachEvidenceInput{EvidenceID: "e1", SortOrder: &sortOrder})
	if err != nil {
		t.Fatalf("AttachEvidence(vuln): %v", err)
	}
	var vulnResp map[string]any
	if err := json.Unmarshal(raw, &vulnResp); err != nil || vulnResp["linked"] != true {
		t.Fatalf("vuln response = %s (%v)", raw, err)
	}
	raw, err = c.AttachEvidence(context.Background(), "chain", "c1", AttachEvidenceInput{EvidenceID: "e1", SortOrder: &sortOrder})
	if err != nil {
		t.Fatalf("AttachEvidence(chain): %v", err)
	}
	var chainResp map[string]any
	if err := json.Unmarshal(raw, &chainResp); err != nil || chainResp["id"] != "c1" {
		t.Fatalf("chain response = %s (%v)", raw, err)
	}
	if len(got) != 2 {
		t.Fatalf("calls = %+v", got)
	}
	if got[0].method != http.MethodPost || got[0].path != "/api/v1/vulns/v1/evidences" || got[0].body["evidenceId"] != "e1" {
		t.Fatalf("vuln attach call = %+v", got[0])
	}
	if got[0].body["sortOrder"] != float64(3) {
		t.Fatalf("vuln attach sortOrder = %v", got[0].body)
	}
	if got[1].method != http.MethodPost || got[1].path != "/api/v1/chains/c1/evidences" || got[1].body["evidenceId"] != "e1" {
		t.Fatalf("chain attach call = %+v", got[1])
	}
	if _, exists := got[1].body["sortOrder"]; exists {
		t.Fatalf("chain attach must not send sortOrder: %v", got[1].body)
	}
}

func TestEvidenceUpdateAndTargetLookup(t *testing.T) {
	var patchBody map[string]any
	var paths []string
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "PATCH /api/v1/evidences/e1":
			_ = json.NewDecoder(r.Body).Decode(&patchBody)
			_, _ = w.Write([]byte(`{"id":"e1","projectId":"p1","caption":"new caption"}`))
		case "GET /api/v1/vulns/v1":
			_, _ = w.Write([]byte(`{"id":"v1","projectId":"p1","title":"XSS"}`))
		case "GET /api/v1/chains/c1":
			_, _ = w.Write([]byte(`{"id":"c1","projectId":"p1","name":"chain"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	newCaption := "new caption"
	ev, err := c.UpdateEvidence(context.Background(), "e1", UpdateEvidenceInput{Caption: &newCaption})
	if err != nil {
		t.Fatalf("UpdateEvidence: %v", err)
	}
	if ev.ID != "e1" || ev.Caption == nil || *ev.Caption != "new caption" || patchBody["caption"] != "new caption" {
		t.Fatalf("updated evidence = %+v body = %v", ev, patchBody)
	}
	vt, err := c.GetEvidenceTarget(context.Background(), "vuln", "v1")
	if err != nil || vt.ProjectID != "p1" || vt.ID != "v1" {
		t.Fatalf("vuln target = %+v err=%v", vt, err)
	}
	ct, err := c.GetEvidenceTarget(context.Background(), "chain", "c1")
	if err != nil || ct.ProjectID != "p1" || ct.ID != "c1" {
		t.Fatalf("chain target = %+v err=%v", ct, err)
	}
	want := []string{"PATCH /api/v1/evidences/e1", "GET /api/v1/vulns/v1", "GET /api/v1/chains/c1"}
	if len(paths) != len(want) {
		t.Fatalf("paths = %v", paths)
	}
	for i := range want {
		if paths[i] != want[i] {
			t.Errorf("call[%d] = %q, want %q", i, paths[i], want[i])
		}
	}
}

func TestEvidenceAPIErrorPreserved(t *testing.T) {
	c, _ := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"EVIDENCE_NOT_FOUND","message":"证据不存在"}`))
	})
	_, err := c.GetEvidence(context.Background(), "missing")
	if err == nil {
		t.Fatal("expected an error")
	}
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusNotFound || ae.Code != "EVIDENCE_NOT_FOUND" {
		t.Fatalf("error = %#v", err)
	}
}
