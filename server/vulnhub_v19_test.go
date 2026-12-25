package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/client/vulnhub"
	"github.com/Autumn-27/artex/db"
)

// v19 integration-side regression tests: P2-4 retest-phase default pass,
// P1-2 challenge classification in the submit path, P2-6 bulk verification
// header + idempotent mapping writeback.

func TestRetestPhaseNewFindingDefaultPasses(t *testing.T) {
	ctx := context.Background()
	// Default config (BlockNewInRetest nil → false since v19): a new finding
	// during the retest phase reaches the platform (which accepts it, D26).
	cfg := testVulnhubConfig()
	cfg.BlockNewInRetest = nil
	api := &fakeVulnhubAPI{project: &vulnhub.Project{ID: "p1", Status: "retest", ProjectPhase: "retest"}}
	store := newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), cfg)
	out, err := sub.Submit(ctx, 7, "p1", false)
	if err != nil {
		t.Fatalf("retest-phase new finding must pass by default: %v", err)
	}
	if out.PlatformVulnID == "" || len(api.pushes) != 1 {
		t.Fatalf("submission did not reach the platform: %+v", out)
	}

	// An explicit saved true still blocks locally (opt-in stricter guard).
	cfg2 := testVulnhubConfig() // BlockNewInRetest=&true
	api2 := &fakeVulnhubAPI{project: &vulnhub.Project{ID: "p1", Status: "retest", ProjectPhase: "retest"}}
	store2 := newMemVulnhubStore()
	sub2 := newTestSubmitter(api2, store2, serverTestView(), cfg2)
	_, err = sub2.Submit(ctx, 7, "p1", false)
	se := asSubmitError(t, err)
	if se.Code != "RETEST_NEW_VULN_FORBIDDEN" || len(api2.pushes) != 0 {
		t.Fatalf("saved true must still block: %+v pushes=%d", se, len(api2.pushes))
	}
}

func TestSubmitChallengeIsTransportClassNotGateFailure(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubAPI{pushErr: &vulnhub.APIError{
		Status: http.StatusForbidden, Code: vulnhub.CodeWAFChallenge,
		Message: "WAF 人机挑战（HTTP 403）", Retryable: true,
	}}
	store := newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	_, err := sub.Submit(ctx, 7, "p1", false)
	se := asSubmitError(t, err)
	if se.Code != vulnhub.CodeWAFChallenge {
		t.Fatalf("challenge code = %q", se.Code)
	}
	if se.Halted {
		t.Fatal("challenge must not halt")
	}
	if !vulnhubSubmitRetryable(err) {
		t.Fatal("challenge must be retryable")
	}
	// The persisted state is failed (transport), never blocked (gate).
	saved, _ := store.GetVulnhubSubmission(ctx, 7, "p1")
	if saved == nil || saved.State != db.VulnhubStateFailed || saved.LastErrorCode != vulnhub.CodeWAFChallenge {
		t.Fatalf("challenge submission state = %+v", saved)
	}
	if !vulnhubFailedSubmissionRetryable(saved) {
		t.Fatal("challenge submission must be eligible for the background sweeper")
	}
}

func TestBulkSubmitCarriesVerificationOption(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubBulkAPI{}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
	out, err := svc.BulkSubmit(ctx, &vulnhubBulkSubmitRequest{FindingIDs: []int64{7}})
	if err != nil {
		t.Fatalf("BulkSubmit: %v", err)
	}
	if out.Sent != 1 || len(api.bulkOpts) != 1 || api.bulkOpts[0] < 1 {
		t.Fatalf("bulk push must carry the verification CallOption: opts=%v", api.bulkOpts)
	}
}

func TestBulkBatchVerificationLabel(t *testing.T) {
	mk := func(v string) vulnhubBulkPendingFinding {
		return vulnhubBulkPendingFinding{build: vulnhub.SubmissionBuild{Verification: v}}
	}
	if got := vulnhubBulkBatchVerification([]vulnhubBulkPendingFinding{mk("reproduced"), mk("reproduced")}, 0); got != "reproduced" {
		t.Fatalf("all reproduced = %q", got)
	}
	if got := vulnhubBulkBatchVerification([]vulnhubBulkPendingFinding{mk("reproduced"), mk("evidenced")}, 0); got != "evidenced" {
		t.Fatalf("mixed = %q", got)
	}
	if got := vulnhubBulkBatchVerification([]vulnhubBulkPendingFinding{mk("inferred")}, 1); got != "evidenced" {
		t.Fatalf("explicit payloads count as evidenced = %q", got)
	}
	if got := vulnhubBulkBatchVerification(nil, 0); got != "unverified" {
		t.Fatalf("empty = %q", got)
	}
}

func TestBulkJobResultWritebackIdempotentAndCounted(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubBulkAPI{getJobResult: &vulnhub.Job{
		JobID: "j1", Status: "completed", BatchKey: "bk",
		Results: []vulnhub.BulkResult{
			{Index: 0, ExternalID: "artex:inst-1:finding:7", ID: "v-77", Code: "R-07", Dedup: "created"},
			{Index: 1, ExternalID: "artex:inst-1:explicit:9", ID: "v-99", Code: "R-09"}, // no local finding → skipped
			{Index: 2, ExternalID: "artex:inst-1:finding:8", ID: "", Error: "gate failed"},
		},
	}}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), nil)

	if _, _, err := svc.GetJob(ctx, "p1", "j1"); err != nil {
		t.Fatalf("GetJob: %v", err)
	}
	saved, _ := store.GetVulnhubSubmission(ctx, 7, "p1")
	if saved == nil || saved.State != db.VulnhubStateSubmitted || saved.PlatformVulnID != "v-77" || saved.PlatformCode != "R-07" {
		t.Fatalf("bulk writeback mapping = %+v", saved)
	}
	if !strings.Contains(string(saved.Receipt), "bulk_job_id") || !strings.Contains(string(saved.Receipt), "j1") {
		t.Fatalf("receipt must record the bulk job: %s", saved.Receipt)
	}
	if ev := findStoreEvent(store, "bulk_async_result_mapped"); ev == nil || ev.FindingID != 7 {
		t.Fatalf("missing writeback event: %+v", ev)
	}
	// Explicit non-finding externalIds and errored rows are not mapped.
	if s, _ := store.GetVulnhubSubmission(ctx, 9, "p1"); s != nil {
		t.Fatal("explicit payload must not create a finding mapping")
	}
	if s, _ := store.GetVulnhubSubmission(ctx, 8, "p1"); s != nil {
		t.Fatal("errored row must not create a mapping")
	}

	// Idempotent replay: a second poll neither duplicates the row nor the event.
	eventsBefore := len(store.events)
	if _, _, err := svc.GetJob(ctx, "p1", "j1"); err != nil {
		t.Fatalf("GetJob replay: %v", err)
	}
	if len(store.events) != eventsBefore {
		t.Fatalf("writeback is not idempotent: events %d -> %d", eventsBefore, len(store.events))
	}

	// Sync-page count: the submitted mapping is counted like a single submit.
	submitted := 0
	for _, s := range store.subs {
		if s.State == db.VulnhubStateSubmitted {
			submitted++
		}
	}
	if submitted != 1 {
		t.Fatalf("submitted count = %d, want 1 (bulk included)", submitted)
	}
}

func TestBulkSubmitDedupHitWritesBackImmediately(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubBulkAPI{bulkJob: &vulnhub.Job{
		JobID: "j-dedup", Status: "completed", DedupHit: true,
		Results: []vulnhub.BulkResult{{Index: 0, ExternalID: "artex:inst-1:finding:7", ID: "v-77", Code: "R-07", Dedup: "batch_key"}},
	}}
	store := newMemVulnhubStore()
	svc := newBulkTestService(api, store, testVulnhubConfig(), map[int64]*vulnhub.FindingView{7: bulkTestView(7)})
	if _, err := svc.BulkSubmit(ctx, &vulnhubBulkSubmitRequest{FindingIDs: []int64{7}}); err != nil {
		t.Fatalf("BulkSubmit: %v", err)
	}
	saved, _ := store.GetVulnhubSubmission(ctx, 7, "p1")
	if saved == nil || saved.PlatformVulnID != "v-77" || saved.State != db.VulnhubStateSubmitted {
		t.Fatalf("dedup-hit results must be written back: %+v", saved)
	}
}

func TestSubmitPassesCvssAndTypeDetailsOverrides(t *testing.T) {
	ctx := context.Background()
	api := &fakeVulnhubAPI{}
	store := newMemVulnhubStore()
	sub := newTestSubmitter(api, store, serverTestView(), testVulnhubConfig())
	score := 8.1
	sub.cvssScore = &score
	sub.typeDetails = map[string]any{"host": "10.0.0.8", "output": "uid=0(root)"}
	if _, err := sub.Submit(ctx, 7, "p1", false); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if len(api.pushes) != 1 {
		t.Fatalf("pushes = %d", len(api.pushes))
	}
	p := api.pushes[0]
	if p.CvssScore == nil || *p.CvssScore != 8.1 || p.TypeDetails == nil {
		t.Fatalf("cvss/typeDetails not passed through: %+v", p)
	}
	raw, _ := json.Marshal(p)
	if !strings.Contains(string(raw), `"cvssScore":8.1`) || !strings.Contains(string(raw), `"typeDetails"`) {
		t.Fatalf("wire payload missing fields: %s", raw)
	}
}
