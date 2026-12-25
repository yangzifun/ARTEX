package vulnhub

import (
	"strings"
	"unicode/utf8"
)

// RetestBuildInput is the local retest result ready to be mapped. Local
// verdicts are the ARTEX finding_retests values: reproduced, fixed,
// inconclusive. Result may be supplied directly to submit partial/closed.
type RetestBuildInput struct {
	LocalVerdict string
	Result       string // optional direct platform result
	Summary      string
	Evidence     string
	EvidenceIDs  []string
	TestCases    []VulnTestCase
	POC          string
	Method       string
}

// RetestVerdictToResult maps ARTEX finding_retests.verdict to the platform's
// retest result vocabulary.
func RetestVerdictToResult(local string) string {
	switch strings.ToLower(strings.TrimSpace(local)) {
	case "fixed":
		return "fixed"
	case "reproduced":
		return "unfixed"
	case "inconclusive":
		return "unverifiable"
	case "unfixed", "partial", "unverifiable":
		return strings.ToLower(strings.TrimSpace(local))
	}
	return ""
}

// RetestEvidenceRole returns the evidence role required by a result:
// fixed→fix, unfixed/partial→existence, unverifiable→other.
func RetestEvidenceRole(result string) string {
	switch strings.ToLower(strings.TrimSpace(result)) {
	case "fixed":
		return "fix"
	case "unfixed", "partial":
		return "existence"
	default:
		return "other"
	}
}

// BuildRetestPayload maps a local ARTEX retest result to the platform's
// CreateRetestDto. D100 consistency is explicit:
//
//	fixed        → vulnStatus "fixed",   isFixed true
//	partial      → vulnStatus "partial", isFixed false
//	unfixed      → vulnStatus "unfixed", isFixed false
//	unverifiable → both null
//
// A local Evidence markdown body with ≥10 chars is used as pocCode when no
// explicit POC was supplied, so the platform's "this round proof" element can
// be satisfied without inventing packets.
func BuildRetestPayload(in RetestBuildInput) PushRetestInput {
	result := strings.ToLower(strings.TrimSpace(in.Result))
	if result == "" {
		result = RetestVerdictToResult(in.LocalVerdict)
	}
	out := PushRetestInput{
		Result:    result,
		Summary:   strings.TrimSpace(in.Summary),
		Method:    strings.TrimSpace(in.Method),
		TestCases: in.TestCases,
	}
	if out.Method == "" {
		out.Method = "manual"
	}
	poc := strings.TrimSpace(in.POC)
	if poc == "" {
		if ev := strings.TrimSpace(in.Evidence); utf8.RuneCountInString(ev) >= MinPocCodeLen {
			poc = ev
		}
	}
	out.POC = poc
	role := RetestEvidenceRole(result)
	for _, id := range in.EvidenceIDs {
		if id = strings.TrimSpace(id); id != "" {
			out.Evidences = append(out.Evidences, RetestEvidence{EvidenceID: id, Role: role})
		}
	}
	switch result {
	case "fixed":
		s := "fixed"
		v := true
		out.VulnStatus, out.IsFixed = &s, &v
	case "partial":
		s := "partial"
		v := false
		out.VulnStatus, out.IsFixed = &s, &v
	case "unfixed":
		s := "unfixed"
		v := false
		out.VulnStatus, out.IsFixed = &s, &v
	default:
		// unverifiable: explicit nulls (no omitempty on these fields).
		out.VulnStatus, out.IsFixed = nil, nil
	}
	return out
}

// EvaluateRetestGate mirrors the platform's D100 + retest evidence/proof gate
// so an invalid round is rejected locally with zero remote writes.
func EvaluateRetestGate(p PushRetestInput) GateResult {
	var res GateResult
	add := func(key, label, hint string) {
		res.Missing = append(res.Missing, Missing{Key: key, Label: label, Hint: hint})
	}
	result := strings.ToLower(strings.TrimSpace(p.Result))
	switch result {
	case "fixed", "unfixed", "partial", "unverifiable":
	default:
		add("result", "复测结论", "result 必须为 fixed / unfixed / partial / unverifiable")
		res.OK = false
		return res
	}
	switch result {
	case "fixed":
		if p.VulnStatus == nil || *p.VulnStatus != "fixed" || p.IsFixed == nil || !*p.IsFixed {
			add("statusConsistency", "复测后漏洞状态", "fixed 必须 vulnStatus=fixed 且 isFixed=true")
		}
		if !hasEvidenceRole(p.Evidences, "fix") {
			add("retestEvidence", "复测证据", "fixed 需 ≥1 条 role=fix 的证据")
		}
	case "partial":
		if p.VulnStatus == nil || *p.VulnStatus != "partial" || p.IsFixed == nil || *p.IsFixed {
			add("statusConsistency", "复测后漏洞状态", "partial 必须 vulnStatus=partial 且 isFixed=false")
		}
		if !hasEvidenceRole(p.Evidences, "existence") {
			add("retestEvidence", "复测证据", "partial 需 ≥1 条 role=existence 的证据")
		}
	case "unfixed":
		okStatus := p.VulnStatus != nil && (*p.VulnStatus == "unfixed" || *p.VulnStatus == "closed" || *p.VulnStatus == "accepted")
		if !okStatus || p.IsFixed == nil || *p.IsFixed {
			add("statusConsistency", "复测后漏洞状态", "unfixed 必须 vulnStatus=unfixed|closed|accepted 且 isFixed=false")
		}
		if !hasEvidenceRole(p.Evidences, "existence") {
			add("retestEvidence", "复测证据", "unfixed 需 ≥1 条 role=existence 的证据")
		}
	case "unverifiable":
		if p.VulnStatus != nil || p.IsFixed != nil {
			add("statusConsistency", "复测后漏洞状态", "unverifiable 必须 vulnStatus=null 且 isFixed=null")
		}
		if utf8.RuneCountInString(strings.TrimSpace(p.Summary)) < 20 {
			add("summary", "复测说明", "unverifiable 需 ≥20 字符说明检查内容与阻塞原因")
		}
	}
	if result != "unverifiable" {
		if !HasPairedTestCases(p.TestCases) && utf8.RuneCountInString(strings.TrimSpace(p.POC)) < MinPocCodeLen {
			add("retestPackets", "复测主证明", "本轮需 ≥1 条成对 testCases（request/response 各 ≥20 字符）或 pocCode ≥10 字符（不复用初测报文）")
		}
	}
	res.OK = len(res.Missing) == 0
	return res
}

func hasEvidenceRole(list []RetestEvidence, role string) bool {
	for _, e := range list {
		if strings.EqualFold(strings.TrimSpace(e.Role), role) && strings.TrimSpace(e.EvidenceID) != "" {
			return true
		}
	}
	return false
}
