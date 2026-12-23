package vulnhub

import (
	"context"
	"net/http"
	"testing"
)

// TestVulnhubPullVulnDetailOwner covers the by-id detail projection used by
// the ARTEX pull endpoint: the platform detail response carries projectId (and
// an embedded project), which is decoded so project ownership can be proven.
func TestVulnhubPullVulnDetailOwner(t *testing.T) {
	var gotMethod, gotPath string
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath = r.Method, r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"v1","code":"R-01","title":"反射型 XSS","severity":"high",
			"location":"https://target.example/search","externalId":"artex:inst-1:finding:7",
			"vulnType":"xss","status":"open","flowState":"discovered","dedup":"created",
			"projectId":"p1","project":{"id":"p1","name":"项目一","code":"PRJ-1"}
		}`))
	}))

	detail, err := c.GetVulnDetail(context.Background(), "v1")
	if err != nil {
		t.Fatalf("GetVulnDetail: %v", err)
	}
	if gotMethod != http.MethodGet || gotPath != "/api/v1/vulns/v1" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	if detail.ID != "v1" || detail.Title != "反射型 XSS" || detail.Severity != "high" ||
		detail.ExternalID != "artex:inst-1:finding:7" || detail.VulnType != "xss" ||
		detail.Status != "open" || detail.FlowState != "discovered" || detail.Dedup != "created" {
		t.Fatalf("detail = %+v", detail.Vuln)
	}
	if detail.OwnerProjectID() != "p1" {
		t.Fatalf("owner = %q", detail.OwnerProjectID())
	}
	if detail.Project == nil || detail.Project.Name != "项目一" || detail.Project.Code != "PRJ-1" {
		t.Fatalf("project = %+v", detail.Project)
	}

	// The embedded project.id is an acceptable fallback when projectId is absent.
	fallback := &VulnDetail{Project: &VulnProjectRef{ID: "p2"}}
	if fallback.OwnerProjectID() != "p2" {
		t.Fatalf("fallback owner = %q", fallback.OwnerProjectID())
	}
	if (*VulnDetail)(nil).OwnerProjectID() != "" {
		t.Fatal("nil detail must have no owner")
	}
}

// TestVulnhubPullVulnDetailNotFound keeps the platform's 404 distinguishable
// from transport errors so the server can map it to a 404 response.
func TestVulnhubPullVulnDetailNotFound(t *testing.T) {
	c, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"VULN_NOT_FOUND","message":"vuln not found","statusCode":404}`))
	}))
	detail, err := c.GetVulnDetail(context.Background(), "missing")
	if err == nil || detail != nil {
		t.Fatalf("detail=%+v err=%v, want 404 error", detail, err)
	}
	if !IsNotFound(err) {
		t.Fatalf("IsNotFound(%v) = false", err)
	}
}
