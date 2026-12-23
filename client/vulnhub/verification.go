package vulnhub

import (
	"strings"
	"unicode/utf8"
)

// Local verification classification.
//
// NOTE: the current VulnHub API no longer persists a `verification` field
// (P2 removed it). ARTEX still computes the four-level classification from
// observable evidence and sends it only as the X-ARTEX-Verification header for
// monitoring. Do not put Verification into a PushVulnInput.
const (
	VerificationReproduced = "reproduced"
	VerificationEvidenced  = "evidenced"
	VerificationInferred   = "inferred"
	VerificationUnverified = "unverified"
)

// VerificationFacts is the evidence shape used by MapVerification. It is
// built from a FindingView by BuildVulnSubmission.
type VerificationFacts struct {
	// PairedProofHTTP is true when at least one proof/verification traffic
	// binding has both a non-empty request and response (each ≥20 chars).
	PairedProofHTTP bool
	// TrafficCount is the number of bound traffic snapshots (any role).
	TrafficCount int
	// ScreenshotCount is the number of report screenshots resolved to files.
	ScreenshotCount int
	// EvidenceText is true when finding.evidence is non-empty.
	EvidenceText bool
	// ReportText is true when the detailed report is non-empty.
	ReportText bool
	// SummaryText is true when the finding summary is non-empty.
	SummaryText bool
}

// MapVerification maps ARTEX evidence to the four platform-aligned labels:
//
//	reproduced  paired proof traffic (request+response) observed
//	evidenced   any evidence artifact: traffic, screenshot, or PoC/evidence text
//	inferred    only narrative text (summary/report), no artifact
//	unverified  insufficient data
//
// ARTEX findings have no confidence column (record_fact confidence belongs to
// a different node type), so this mapping is deliberately evidence-based.
func MapVerification(f VerificationFacts) string {
	if f.PairedProofHTTP {
		return VerificationReproduced
	}
	if f.TrafficCount > 0 || f.ScreenshotCount > 0 || f.EvidenceText {
		return VerificationEvidenced
	}
	if f.ReportText || f.SummaryText {
		return VerificationInferred
	}
	return VerificationUnverified
}

// HasPairedProofTraffic returns true if any proof/verification binding has a
// request and response each ≥20 characters. Bindings must be in position
// order; the helper is shared by the mapper and tests.
func HasPairedProofTraffic(traffic []TrafficView) bool {
	for _, t := range traffic {
		role := strings.ToLower(strings.TrimSpace(t.Role))
		if role != "proof" && role != "verification" {
			continue
		}
		if utf8.RuneCountInString(strings.TrimSpace(t.Request)) >= MinPairedPacketLen &&
			utf8.RuneCountInString(strings.TrimSpace(t.Response)) >= MinPairedPacketLen {
			return true
		}
	}
	return false
}

// VerificationFactsOf derives facts from a finding view.
func VerificationFactsOf(v FindingView) VerificationFacts {
	return VerificationFacts{
		PairedProofHTTP: HasPairedProofTraffic(v.Traffic),
		TrafficCount:    len(v.Traffic),
		ScreenshotCount: len(v.Screenshots),
		EvidenceText:    strings.TrimSpace(v.Evidence) != "",
		ReportText:      strings.TrimSpace(v.Report) != "",
		SummaryText:     strings.TrimSpace(v.Summary) != "",
	}
}
