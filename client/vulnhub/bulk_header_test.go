package vulnhub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// v19 (P2-6): bulk-async carries the same X-ARTEX-Verification monitoring
// header as single submission.
func TestPushVulnBulkAsyncSendsVerificationHeader(t *testing.T) {
	var gotVerif, gotPath string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotVerif = r.Header.Get("X-ARTEX-Verification")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jobId":"j1","status":"pending","received":1}`))
	}))
	defer ts.Close()
	c, err := New(Options{
		BaseURL: ts.URL, APIKey: "vh_artex_secret_value", MaxRetries: -1,
		RetryDelay: time.Millisecond, Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	job, err := c.PushVulnBulkAsync(context.Background(), "p1", BulkAsyncInput{
		Vulns: []PushVulnInput{{Title: "弱口令", ExternalID: "artex:inst:finding:7"}},
	}, WithVerification("evidenced"))
	if err != nil || job.JobID != "j1" {
		t.Fatalf("PushVulnBulkAsync: %v %+v", err, job)
	}
	if gotPath != "/api/v1/projects/p1/vulns/bulk-async" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotVerif != "evidenced" {
		t.Fatalf("bulk verification header = %q, want evidenced", gotVerif)
	}
}
