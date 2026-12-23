package vulnhub

import (
	"crypto/sha256"
	"encoding/hex"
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

// BuildRetestProofs turns the local retest evidence markdown into an
// uploadable evidence file. Callers upload these, then pass the returned ids
// into BuildRetestPayload.
func BuildRetestProofs(in RetestBuildInput, findingRetestID int64) []Proof {
	ev := strings.TrimSpace(in.Evidence)
	if ev == "" {
		return nil
	}
	id := itoa(findingRetestID)
	content := "# 复测证据\n\n" + ev + "\n"
	return []Proof{newProof("retest-evidence-"+id+".md", "text/markdown", "retest proof · finding_retest#"+id, "file", []byte(content))}
}

// ChainView is a simple derived chain (from the exploration graph) used to
// build a PushChainInput. Only steps with a platform vulnId are submitted.
type ChainView struct {
	TaskTitle  string
	TaskGoal   string
	EntryPoint string
	Findings   []ChainFinding
	ExternalID string
}

// ChainFinding is one derived step.
type ChainFinding struct {
	VulnID      string
	Title       string
	Summary     string
	Detail      string
	Request     string
	Response    string
	AssetID     string
	EvidenceIDs []string
}

// BuildChainInput maps the ARTEX exploration-graph view to CreateChainDto and
// returns local missing items (name/goal/entryPoint/description/steps).
func BuildChainInput(view ChainView, instanceID string) (PushChainInput, []Missing) {
	var missing []Missing
	add := func(key, label, hint string) {
		missing = append(missing, Missing{Key: key, Label: label, Hint: hint})
	}
	name := strings.TrimSpace(view.TaskTitle)
	if name == "" && len(view.Findings) > 0 {
		name = "攻击链：" + strings.TrimSpace(view.Findings[0].Title)
	}
	if name == "" {
		name = "攻击链"
	}
	name = truncateRunes(name, 300)
	if utf8.RuneCountInString(name) < 4 {
		add("name", "链路名称", "链路名称 ≥4 字符")
	}
	goal := strings.TrimSpace(view.TaskGoal)
	if goal == "" && len(view.Findings) > 0 {
		goal = strings.TrimSpace(view.Findings[len(view.Findings)-1].Summary)
	}
	if utf8.RuneCountInString(goal) < 6 {
		goal = strings.TrimSpace(goal + "；按步骤复现并验证攻击路径")
	}
	if utf8.RuneCountInString(goal) < 6 {
		add("goal", "攻击目标", "攻击目标 ≥6 字符")
	}
	entry := strings.TrimSpace(view.EntryPoint)
	if entry == "" && len(view.Findings) > 0 {
		entry = strings.TrimSpace(view.Findings[0].Title)
	}
	if utf8.RuneCountInString(entry) < 2 {
		add("entryPoint", "入口点", "入口点 ≥2 字符")
	}
	var steps []ChainStep
	var summaries []string
	for i, f := range view.Findings {
		vid := strings.TrimSpace(f.VulnID)
		if vid == "" {
			add("steps", "链路步骤", "每个步骤必须关联已提交的平台 vulnId")
			continue
		}
		title := strings.TrimSpace(f.Title)
		if title == "" {
			title = "步骤 " + itoa(int64(i+1))
		}
		detail := strings.TrimSpace(f.Detail)
		if detail == "" {
			detail = strings.TrimSpace(f.Summary)
		}
		steps = append(steps, ChainStep{
			Order: i + 1, Title: truncateRunes(title, 200), Detail: detail,
			VulnID: vid, AssetID: strings.TrimSpace(f.AssetID), EvidenceIDs: f.EvidenceIDs,
			RequestPacket: f.Request, ResponsePacket: f.Response,
		})
		if s := strings.TrimSpace(f.Summary); s != "" {
			summaries = append(summaries, s)
		}
	}
	if len(steps) == 0 {
		if len(missing) == 0 {
			add("steps", "链路步骤", "至少需要一个已提交漏洞的步骤")
		}
	}
	desc := strings.TrimSpace(view.TaskGoal)
	if desc == "" {
		desc = strings.Join(summaries, "\n")
	}
	if utf8.RuneCountInString(desc) < 20 {
		desc = strings.TrimSpace(desc + "\n\n本链路按顺序复现以下漏洞形成完整攻击路径：" + strings.Join(summaries, "；"))
	}
	if utf8.RuneCountInString(desc) < 20 {
		add("description", "链路描述", "链路描述 ≥20 字符")
	}
	externalID := strings.TrimSpace(view.ExternalID)
	if externalID == "" {
		ids := make([]string, 0, len(steps))
		for _, s := range steps {
			ids = append(ids, s.VulnID)
		}
		sum := sha256.Sum256([]byte(strings.Join(ids, "|")))
		externalID = "artex:" + SanitizeInstance(instanceID) + ":chain:" + hex.EncodeToString(sum[:8])
	}
	return PushChainInput{
		Name: name, Goal: goal, EntryPoint: entry, Description: desc,
		ExternalID: externalID, Steps: steps,
	}, missing
}
