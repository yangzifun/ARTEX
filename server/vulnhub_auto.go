package server

import (
	"context"
	"errors"
	"log"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// vulnhubFindingRecorder wraps the atomic evidence recorder. It never changes
// the recording result: after a successful Record it schedules the optional
// auto-submit path, which is a no-op unless vulnhub.autoSubmit is true.
type vulnhubFindingRecorder struct {
	inner agent.FindingRecorder
	s     *Server
}

func (r *vulnhubFindingRecorder) Record(ctx context.Context, in db.RecordFindingInput, refs []db.TrafficRef) (*db.RecordedFinding, error) {
	out, err := r.inner.Record(ctx, in, refs)
	if err == nil && out != nil && r.s != nil {
		// Never block report_finding on VulnHub: the submission runs in a
		// background goroutine and any error is logged, not returned.
		r.s.kickVulnhubAuto(out.FindingID, "finding_recorded")
	}
	return out, err
}

// findingRecorder returns the server's FindingRecorder for agent bindings.
// Replacing s.evidenceStore() with this wrapper is the only recorder hook.
func (s *Server) findingRecorder() agent.FindingRecorder {
	return &vulnhubFindingRecorder{inner: s.evidenceStore(), s: s}
}

// kickVulnhubAuto schedules an auto submission when configured. It is safe to
// call after every report/evidence update: the submitter's unchanged-payload
// replay check makes repeats cheap. Auto-submit is controlled per project by
// its sync rule (default ON); the legacy global autoSubmit flag is ignored.
func (s *Server) kickVulnhubAuto(findingID int64, trigger string) {
	if s == nil || findingID <= 0 || s.ctx == nil || s.ctx.Err() != nil || s.m == nil || s.m.pg == nil {
		return
	}
	cfg, err := config.LoadVulnhub()
	if err != nil || !cfg.Configured() {
		return
	}
	// No global default project: auto-submit only runs when the finding's task
	// has an explicit, authorized project binding.
	projectID := s.vulnhubTaskProjectForFinding(context.Background(), findingID)
	if projectID == "" {
		log.Printf("[vulnhub] autoSubmit enabled but task has no VulnHub sync project; skip finding #%d (bind one in VulnHub Sync → Projects & tasks)", findingID)
		return
	}
	allowed, authErr := s.vulnhubProjectPushAuthorization(context.Background(), projectID)
	if authErr != nil {
		log.Printf("[vulnhub] auto submit finding #%d: cannot verify project authorization, skipping push (binding kept): %v", findingID, authErr)
		return
	}
	if !allowed {
		log.Printf("[vulnhub] auto submit finding #%d: platform revoked key authorization for project %s; skipping push (task binding and saved project link kept)", findingID, projectID)
		return
	}
	rule := s.vulnhubProjectSyncRuleFor(context.Background(), projectID)
	if !rule.AutoSubmit {
		log.Printf("[vulnhub] auto submit finding #%d: auto-submit is disabled for project %s sync rule; skipping", findingID, projectID)
		return
	}
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[vulnhub] auto submit panic finding #%d: %v", findingID, rec)
			}
		}()
		ctx, cancel := context.WithTimeout(s.ctx, 3*time.Minute)
		defer cancel()
		sub, err := s.newVulnhubSubmitterWithTimeout(rule.TimeoutSeconds)
		if err != nil {
			log.Printf("[vulnhub] auto submit finding #%d (%s): %v", findingID, trigger, err)
			return
		}
		out, err := s.runVulnhubSubmitWithRetry(ctx, findingID, func(c context.Context) (*vulnhubOutcome, error) {
			return sub.Submit(c, findingID, projectID, false)
		})
		if err != nil {
			var se *vulnhubSubmitError
			if errors.As(err, &se) {
				switch se.Code {
				case "LOCAL_GATE_FAILED", "RETEST_NEW_VULN_FORBIDDEN", "PROJECT_TSF_LOCKED", "VULNHUB_HALTED",
					"FINDING_NOT_SUBMITTABLE", "VULNHUB_NOT_CONFIGURED":
					// Expected guard outcomes: the manual endpoint exposes missing[].
					return
				}
			}
			log.Printf("[vulnhub] auto submit finding #%d (%s): %v", findingID, trigger, err)
			return
		}
		if out != nil && out.Submission != nil {
			log.Printf("[vulnhub] auto submitted finding #%d -> %s %s (idempotent=%v)", findingID, out.PlatformCode, out.PlatformVulnID, out.Idempotent)
		}
	}()
}
