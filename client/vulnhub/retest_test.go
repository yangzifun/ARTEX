package vulnhub

import (
	"strings"
	"testing"
)

func TestBuildRetestPayloadMappings(t *testing.T) {
	cases := []struct {
		local, result, status string
		isFixed               bool
		role                  string
	}{
		{"fixed", "fixed", "fixed", true, "fix"},
		{"reproduced", "unfixed", "unfixed", false, "existence"},
		{"inconclusive", "unverifiable", "", false, "other"},
	}
	for _, tc := range cases {
		p := BuildRetestPayload(RetestBuildInput{
			LocalVerdict: tc.local, Summary: strings.Repeat("说明", 20),
			Evidence:    "本轮复测请求与回显，足够长的一段证据文本用于 pocCode。",
			EvidenceIDs: []string{"ev1"},
		})
		if p.Result != tc.result {
			t.Errorf("%s: result=%q want %q", tc.local, p.Result, tc.result)
		}
		if tc.result == "unverifiable" {
			if p.VulnStatus != nil || p.IsFixed != nil {
				t.Errorf("%s: unverifiable must send null status/isFixed", tc.local)
			}
		} else {
			if p.VulnStatus == nil || *p.VulnStatus != tc.status || p.IsFixed == nil || *p.IsFixed != tc.isFixed {
				t.Errorf("%s: status/isFixed wrong: %+v", tc.local, p)
			}
			if len(p.Evidences) != 1 || p.Evidences[0].Role != tc.role {
				t.Errorf("%s: evidence role = %+v", tc.local, p.Evidences)
			}
		}
	}
}

func TestEvaluateRetestGateD100AndProof(t *testing.T) {
	base := RetestBuildInput{
		LocalVerdict: "fixed", Summary: "修复验证通过",
		Evidence:    "本轮请求已不再触发，返回 404 正常页面，对照请求正常。",
		EvidenceIDs: []string{"ev-fix"},
	}
	p := BuildRetestPayload(base)
	if g := EvaluateRetestGate(p); !g.OK {
		t.Fatalf("valid fixed retest rejected: %v", g.Missing)
	}
	// D100 mismatch
	bad := p
	v := false
	bad.IsFixed = &v
	if g := EvaluateRetestGate(bad); g.OK || !hasKey(g, "statusConsistency") {
		t.Fatalf("status mismatch should fail: %v", g.Missing)
	}
	// Missing fix evidence
	noEv := p
	noEv.Evidences = nil
	if g := EvaluateRetestGate(noEv); g.OK || !hasKey(g, "retestEvidence") {
		t.Fatalf("missing fix evidence should fail: %v", g.Missing)
	}
	// Missing this-round proof
	noProof := p
	noProof.TestCases = nil
	noProof.POC = ""
	if g := EvaluateRetestGate(noProof); g.OK || !hasKey(g, "retestPackets") {
		t.Fatalf("missing proof should fail: %v", g.Missing)
	}
	// unverifiable needs ≥20 chars and nulls
	unv := BuildRetestPayload(RetestBuildInput{LocalVerdict: "inconclusive", Summary: "太短"})
	if g := EvaluateRetestGate(unv); g.OK || !hasKey(g, "summary") {
		t.Fatalf("short unverifiable should fail: %v", g.Missing)
	}
	long := BuildRetestPayload(RetestBuildInput{LocalVerdict: "inconclusive", Summary: strings.Repeat("检查了原路径与修复路径，但目标不可达，", 3)})
	if g := EvaluateRetestGate(long); !g.OK {
		t.Fatalf("long unverifiable should pass: %v", g.Missing)
	}
}

func TestBuildRetestProofs(t *testing.T) {
	ps := BuildRetestProofs(RetestBuildInput{Evidence: "复测证据正文"}, 12)
	if len(ps) != 1 || ps[0].Filename != "retest-evidence-12.md" || ps[0].SHA256 == "" {
		t.Fatalf("proofs = %+v", ps)
	}
	if len(BuildRetestProofs(RetestBuildInput{}, 12)) != 0 {
		t.Fatal("empty evidence should produce no proofs")
	}
}

func TestBuildChainInput(t *testing.T) {
	view := ChainView{
		TaskTitle: "从 SQL 注入到管理员会话", TaskGoal: "验证从外网 SQL 注入到后台管理员权限的完整攻击路径",
		EntryPoint: "https://target/login", Findings: []ChainFinding{
			{VulnID: "v1", Title: "登录页 SQL 注入", Summary: "可绕过登录", Request: "req1", Response: "resp1"},
			{VulnID: "v2", Title: "后台命令执行", Summary: "可执行命令", EvidenceIDs: []string{"ev1"}},
		},
	}
	in, missing := BuildChainInput(view, "inst")
	if len(missing) != 0 {
		t.Fatalf("missing = %v", missing)
	}
	if in.Name != view.TaskTitle || in.Goal != view.TaskGoal || in.EntryPoint != view.EntryPoint {
		t.Fatalf("chain identity = %+v", in)
	}
	if len(in.Steps) != 2 || in.Steps[0].VulnID != "v1" || in.Steps[1].Order != 2 || in.Steps[0].RequestPacket != "req1" {
		t.Fatalf("steps = %+v", in.Steps)
	}
	if !strings.HasPrefix(in.ExternalID, "artex:inst:chain:") {
		t.Fatalf("externalId = %q", in.ExternalID)
	}
	// A finding without a platform vulnId is not a valid step.
	bad := view
	bad.Findings = append([]ChainFinding{}, view.Findings...)
	bad.Findings[1].VulnID = ""
	_, missing = BuildChainInput(bad, "inst")
	if len(missing) == 0 || missing[0].Key != "steps" {
		t.Fatalf("expected steps missing, got %v", missing)
	}
}
