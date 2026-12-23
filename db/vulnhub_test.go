package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func vulnhubTestDB(t *testing.T) (*DB, int64) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	fid, err := d.AddFinding(0, 0, "xss", "Vulnhub state test", "high", "summary", "evidence", "tester", nil)
	if err != nil {
		d.Close()
		t.Fatalf("AddFinding: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM vulnhub_submissions WHERE finding_id=$1`, fid)
		_, _ = d.DeleteFinding(fid)
		_ = d.ClearVulnhubHalt(context.Background())
		d.Close()
	})
	return d, fid
}

func TestVulnhubSubmissionUpsertGetList(t *testing.T) {
	d, fid := vulnhubTestDB(t)
	ctx := context.Background()
	sub := &VulnhubSubmission{
		FindingID: fid, CaseID: 0, ProjectID: "proj-a", ExternalID: "artex:inst:finding:1",
		State: VulnhubStateBlocked, Verification: "evidenced",
		Gate:    json.RawMessage(`{"ok":false,"missing":[{"key":"remediation"}]}`),
		Payload: json.RawMessage(`{"title":"x"}`), PayloadHash: "hash1", Attempts: 0,
	}
	saved, err := d.UpsertVulnhubSubmission(ctx, sub)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if saved.ID == 0 {
		t.Fatal("upsert returned id 0")
	}
	got, err := d.GetVulnhubSubmission(ctx, fid, "proj-a")
	if err != nil || got == nil {
		t.Fatalf("get: %+v err=%v", got, err)
	}
	if got.State != VulnhubStateBlocked || got.PayloadHash != "hash1" || !strings.Contains(string(got.Gate), "remediation") {
		t.Fatalf("row = %+v gate=%s", got, got.Gate)
	}
	// Update the same (finding, project): one row, platform id persisted.
	got.State = VulnhubStateSubmitted
	got.PlatformVulnID = "v-1"
	got.PlatformCode = "R-01"
	got.Attempts = 1
	now := time.Now().UTC().Truncate(time.Second)
	got.SubmittedAt = &now
	got.PayloadHash = "hash2"
	upd, err := d.UpsertVulnhubSubmission(ctx, got)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if upd.ID != saved.ID {
		t.Fatalf("upsert created a second row: %d -> %d", saved.ID, upd.ID)
	}
	again, _ := d.GetVulnhubSubmission(ctx, fid, "proj-a")
	if again.State != VulnhubStateSubmitted || again.PlatformVulnID != "v-1" || again.PlatformCode != "R-01" || again.PayloadHash != "hash2" || again.SubmittedAt == nil {
		t.Fatalf("updated row = %+v", again)
	}
	latest, err := d.GetLatestVulnhubSubmission(ctx, fid)
	if err != nil || latest == nil || latest.ID != saved.ID {
		t.Fatalf("latest = %+v err=%v", latest, err)
	}
	list, err := d.ListVulnhubSubmissions(ctx, "proj-a", 10)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range list {
		if s.ID == saved.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("list does not contain upserted row: %+v", list)
	}
	// A second project for the same finding is an independent mapping.
	other, err := d.UpsertVulnhubSubmission(ctx, &VulnhubSubmission{
		FindingID: fid, ProjectID: "proj-b", ExternalID: "artex:inst:finding:other",
		State: VulnhubStateFailed, LastErrorCode: "UPSTREAM", LastError: "boom",
	})
	if err != nil || other.ID == saved.ID {
		t.Fatalf("second project = %+v err=%v", other, err)
	}
}

func TestVulnhubEventsAppendOnly(t *testing.T) {
	d, fid := vulnhubTestDB(t)
	ctx := context.Background()
	sub, err := d.UpsertVulnhubSubmission(ctx, &VulnhubSubmission{
		FindingID: fid, ProjectID: "proj-events", ExternalID: "artex:inst:finding:ev",
		State: VulnhubStateBlocked,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.AppendVulnhubEvent(ctx, sub.ID, fid, "gate_failed", map[string]any{"missing": []string{"title"}}); err != nil {
		t.Fatal(err)
	}
	if err := d.AppendVulnhubEvent(ctx, sub.ID, fid, "submitted", map[string]any{"code": "R-01"}); err != nil {
		t.Fatal(err)
	}
	events, err := d.ListVulnhubEvents(ctx, sub.ID, fid, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("events = %+v err=%v", events, err)
	}
	if events[0].Kind != "submitted" || events[1].Kind != "gate_failed" {
		t.Fatalf("event order = %s,%s", events[0].Kind, events[1].Kind)
	}
	if !strings.Contains(string(events[1].Detail), "title") {
		t.Fatalf("detail = %s", events[1].Detail)
	}
	// Events are also queryable by finding alone.
	byFinding, err := d.ListVulnhubEvents(ctx, 0, fid, 10)
	if err != nil || len(byFinding) != 2 {
		t.Fatalf("by finding = %+v err=%v", byFinding, err)
	}
}

func TestVulnhubHaltPersistAndCounts(t *testing.T) {
	d, fid := vulnhubTestDB(t)
	ctx := context.Background()
	if err := d.ClearVulnhubHalt(ctx); err != nil {
		t.Fatal(err)
	}
	if h, err := d.GetVulnhubHalt(ctx); err != nil || h != nil {
		t.Fatalf("initial halt = %+v err=%v", h, err)
	}
	at := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	if err := d.SetVulnhubHalt(ctx, VulnhubHalt{Code: "ARTEX_KEY_REVOKED", Message: "revoked", At: at, KeyHash: "abc"}); err != nil {
		t.Fatal(err)
	}
	h, err := d.GetVulnhubHalt(ctx)
	if err != nil || h == nil || h.Code != "ARTEX_KEY_REVOKED" || h.Message != "revoked" || h.KeyHash != "abc" || !h.At.Equal(at) {
		t.Fatalf("halt = %+v err=%v", h, err)
	}
	_, _ = d.UpsertVulnhubSubmission(ctx, &VulnhubSubmission{FindingID: fid, ProjectID: "proj-counts", ExternalID: "artex:inst:finding:counts", State: VulnhubStateSubmitted})
	_, _ = d.UpsertVulnhubSubmission(ctx, &VulnhubSubmission{FindingID: fid, ProjectID: "proj-counts2", ExternalID: "artex:inst:finding:counts2", State: VulnhubStateBlocked})
	counts, err := d.VulnhubCounts(ctx)
	if err != nil || counts.Total < 2 || counts.Submitted < 1 || counts.Blocked < 1 {
		t.Fatalf("counts = %+v err=%v", counts, err)
	}
	if err := d.ClearVulnhubHalt(ctx); err != nil {
		t.Fatal(err)
	}
	if h, _ := d.GetVulnhubHalt(ctx); h != nil {
		t.Fatalf("halt not cleared: %+v", h)
	}
}
