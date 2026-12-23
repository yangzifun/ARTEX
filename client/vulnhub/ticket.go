package vulnhub

import "strings"

// BuildTicketCallback turns the current finding payload into a ticket callback.
// An active ticket must be supplemented through POST
// /report-tickets/:id/callback; pushing the vulnerability again would fail
// with TICKET_CALLBACK_REQUIRED.
//
// fields carries the displayable vulnerable fields; testCases/evidenceIds are
// repeated at the callback's top level as required by CreateTicketCallbackDto.
func BuildTicketCallback(p PushVulnInput, evidenceIDs []string, verificationSummary string) TicketCallbackInput {
	fields := map[string]any{}
	put := func(k, v string) {
		if s := strings.TrimSpace(v); s != "" {
			fields[k] = s
		}
	}
	put("title", p.Title)
	put("severity", p.Severity)
	put("location", p.Location)
	put("vulnType", p.VulnType)
	put("description", p.Description)
	put("impact", p.Impact)
	put("reproduction", p.Reproduction)
	put("remediation", p.Remediation)
	put("pocCode", p.POC)
	put("accessProof", p.AccessProof)
	ids := make([]string, 0, len(evidenceIDs))
	seen := map[string]bool{}
	for _, id := range evidenceIDs {
		if id = strings.TrimSpace(id); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, id := range p.EvidenceIDs {
		if id = strings.TrimSpace(id); id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return TicketCallbackInput{
		VerificationSummary: strings.TrimSpace(verificationSummary),
		Fields:              fields,
		TestCases:           p.TestCases,
		EvidenceIDs:         ids,
	}
}
