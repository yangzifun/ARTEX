package vulnhub

import (
	"strings"
	"testing"
)

func validHTTPGateInput() GateInput {
	return GateInput{
		Title: "反射型 XSS 漏洞", Severity: "high",
		Location:     "GET https://target.example/search?q=1",
		Description:  "用户输入未经过 HTML 编码直接输出到页面，攻击者可以注入任意脚本并在受害者浏览器中执行。",
		Reproduction: "1. 打开 /search?q=<script>alert(1)</script>\n2. 观察响应中出现未转义的 script 标签",
		Remediation:  "对输出进行 HTML 实体编码，并启用严格的 Content-Security-Policy。",
		VulnType:     "xss", EvidenceCount: 1,
		TestCases: []VulnTestCase{{
			Request:  "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: target.example\r\n\r\n",
			Response: "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<script>alert(1)</script>",
		}},
	}
}

func missingKeys(g GateResult) []string {
	out := make([]string, 0, len(g.Missing))
	for _, m := range g.Missing {
		out = append(out, m.Key)
	}
	return out
}

func hasKey(g GateResult, key string) bool {
	for _, m := range g.Missing {
		if m.Key == key {
			return true
		}
	}
	return false
}

func TestEvaluateGateValidHTTP(t *testing.T) {
	g := EvaluateGate(validHTTPGateInput())
	if !g.OK {
		t.Fatalf("expected OK, missing=%v", g.Missing)
	}
}

func TestEvaluateGateTenElements(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*GateInput)
		key    string
	}{
		{"title short", func(g *GateInput) { g.Title = "abc" }, "title"},
		{"severity missing", func(g *GateInput) { g.Severity = "" }, "severity"},
		{"severity invalid", func(g *GateInput) { g.Severity = "urgent" }, "severity"},
		{"location short", func(g *GateInput) { g.Location = "x" }, "location"},
		{"description short", func(g *GateInput) { g.Description = "太短" }, "description"},
		{"reproduction short", func(g *GateInput) { g.Reproduction = "短" }, "reproduction"},
		{"remediation short", func(g *GateInput) { g.Remediation = "尽快修复" }, "remediation"},
		{"evidence none", func(g *GateInput) { g.EvidenceCount = 0 }, "evidence"},
		{"http proof missing", func(g *GateInput) { g.TestCases = nil }, "pocPackets"},
		{"http proof unpaired", func(g *GateInput) {
			g.TestCases = []VulnTestCase{{Request: strings.Repeat("r", 30), Response: "short"}}
		}, "pocPackets"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := validHTTPGateInput()
			tc.mutate(&in)
			g := EvaluateGate(in)
			if g.OK {
				t.Fatalf("expected failure for %s", tc.name)
			}
			if !hasKey(g, tc.key) {
				t.Fatalf("missing keys = %v, want %q", missingKeys(g), tc.key)
			}
		})
	}
}

func TestEvaluateGateHTTPProofAlternatives(t *testing.T) {
	in := validHTTPGateInput()
	in.TestCases = nil
	in.AccessProof = "执行 curl -i 'https://target.example/api/user?id=1' 返回 HTTP/1.1 200 OK，响应体包含 \"token\":\"abc123\" 以及 uid=0 的数据回显，可确认越权读取。"
	if g := EvaluateGate(in); !g.OK {
		t.Fatalf("accessProof should satisfy http proof: %v", g.Missing)
	}
	in.AccessProof = ""
	in.Reproduction = "请求：\nGET /search?q=x HTTP/1.1\nHost: target.example\n\n响应：\nHTTP/1.1 200 OK\nContent-Type: text/html\n\n<html>reflected</html>"
	if g := EvaluateGate(in); !g.OK {
		t.Fatalf("raw HTTP exchange should satisfy http proof: %v", g.Missing)
	}
}

func TestEvaluateGateNonHTTPProof(t *testing.T) {
	base := func(kind, typ string) GateInput {
		return GateInput{
			Title: "权限提升漏洞", Severity: "high", Location: "10.0.0.8 root 提权",
			Description: "普通用户可通过 SUID 程序提权至 root，从而完全控制系统。",
			Reproduction: "执行命令并回显：\n$ id\nuid=0(root) gid=0(root) groups=0(root)\n$ whoami\nroot\n" +
				"该命令通过本地 SUID 程序执行成功后直接获得 root 权限，完整过程可重复。",
			Remediation: "移除异常的 SUID 位并升级受影响组件。",
			VulnType:    typ, EvidenceCount: 1,
		}
	}
	cmd := base("command", "privilege")
	if g := EvaluateGate(cmd); !g.OK {
		t.Fatalf("command proof should pass: %v", g.Missing)
	}
	cmd.VulnType = "other"
	cmd.Reproduction = "太短"
	cmd.EvidenceCount = 0
	if g := EvaluateGate(cmd); g.OK || !hasKey(g, "proof") {
		t.Fatalf("generic short without evidence must fail proof: %v", g.Missing)
	}
	cfg := validHTTPGateInput()
	cfg.VulnType = "misconfig"
	cfg.TestCases = nil
	cfg.Description = "nginx 配置中启用了 autoindex on，目录内容可被任意访问，当前值：on，配置文件 /etc/nginx/nginx.conf。"
	if g := EvaluateGate(cfg); !g.OK {
		t.Fatalf("config proof should pass without pairing: %v", g.Missing)
	}
	cfg.Description = "配置错误"
	cfg.Reproduction = "太短"
	cfg.EvidenceCount = 0
	if g := EvaluateGate(cfg); g.OK || !hasKey(g, "proof") {
		t.Fatalf("config without evidence/proof must fail: %v", g.Missing)
	}
}

func TestEvaluateGateWarningsDoNotBlock(t *testing.T) {
	in := validHTTPGateInput()
	in.Description = "用户输入未编码直接输出，可注入脚本导致会话被盗。" // >20 but <50 runes
	g := EvaluateGate(in)
	if !g.OK {
		t.Fatalf("warnings must not block: %v", g.Missing)
	}
	if len(g.Warnings) == 0 {
		t.Fatal("expected advisory warning for short description")
	}
}

func TestMapVerificationMatrix(t *testing.T) {
	cases := []struct {
		name string
		f    VerificationFacts
		want string
	}{
		{"paired proof", VerificationFacts{PairedProofHTTP: true, TrafficCount: 1}, VerificationReproduced},
		{"traffic only", VerificationFacts{TrafficCount: 2}, VerificationEvidenced},
		{"screenshot only", VerificationFacts{ScreenshotCount: 1, ReportText: true}, VerificationEvidenced},
		{"evidence text", VerificationFacts{EvidenceText: true}, VerificationEvidenced},
		{"report only", VerificationFacts{ReportText: true, SummaryText: true}, VerificationInferred},
		{"summary only", VerificationFacts{SummaryText: true}, VerificationInferred},
		{"nothing", VerificationFacts{}, VerificationUnverified},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := MapVerification(tc.f); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestHasPairedProofTrafficRequiresProofRoleAndBothSides(t *testing.T) {
	req := strings.Repeat("r", 30)
	resp := strings.Repeat("s", 30)
	if HasPairedProofTraffic([]TrafficView{{Role: "baseline", Request: req, Response: resp}}) {
		t.Fatal("baseline traffic must not count as proof")
	}
	if !HasPairedProofTraffic([]TrafficView{{Role: "proof", Request: req, Response: resp}}) {
		t.Fatal("proof traffic should count")
	}
	if HasPairedProofTraffic([]TrafficView{{Role: "proof", Request: req, Response: "short"}}) {
		t.Fatal("short response must not count")
	}
	if !HasPairedProofTraffic([]TrafficView{{Role: "verification", Request: req, Response: resp}}) {
		t.Fatal("verification traffic should count")
	}
}

func TestVulnTypeMapping(t *testing.T) {
	cases := map[string]string{
		"XSS": "xss", "SQL注入": "injection", "命令执行": "rce", "IDOR 越权": "auth",
		"任意文件读取": "fileread", "弱口令": "weakpwd", "配置缺陷": "misconfig",
		"未知的东西": "", "injection": "injection", "CORS配置错误": "cors",
	}
	for in, want := range cases {
		if got := VulnTypeOf(in); got != want {
			t.Errorf("VulnTypeOf(%q) = %q, want %q", in, got, want)
		}
	}
}
