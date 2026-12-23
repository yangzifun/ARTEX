package vulnhub

import (
	"strings"
	"testing"
	"time"
)

func validFindingView() FindingView {
	req := "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: target.example\r\nUser-Agent: artex\r\n\r\n"
	resp := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 85\r\n\r\n<html><body>search: <script>alert(1)</script></body></html>"
	report := "## 概述\n\n搜索页对 q 参数未做 HTML 编码，用户输入被直接回显。\n\n" +
		"## 影响与危害\n\n攻击者可以构造链接窃取管理员会话，或在受害者浏览器执行任意脚本。\n\n" +
		"## 复现步骤\n\n1. 打开 /search?q=<script>alert(1)</script>\n2. 页面直接执行脚本并弹出 alert。\n\n" +
		"## 根因分析\n\n服务端模板使用了未转义的输出函数。\n\n" +
		"## 修复建议\n\n对输出做 HTML 实体编码，并启用 CSP 限制内联脚本。\n"
	return FindingView{
		ID: 7, Title: "反射型 XSS", VulnClass: "XSS", Severity: "high",
		Summary:  "搜索页 q 参数未做 HTML 编码，恶意脚本可在受害者浏览器中直接执行。",
		Evidence: "<script>alert(1)</script> 在响应体中原样回显",
		Report:   report, Status: "confirmed",
		CreatedAt:   time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC),
		Assets:      []AssetView{{Label: "GET https://target.example/search", URL: "https://target.example/search"}},
		Traffic:     []TrafficView{{Role: "proof", Note: "复现请求与响应", Method: "GET", URL: "https://target.example/search?q=1", Request: req, Response: resp}},
		Screenshots: []Screenshot{{Filename: "finding-7-step-1.png", MIME: "image/png", Alt: "步骤 1 截图", Content: []byte("fake-png")}},
	}
}

func TestBuildVulnSubmissionMapping(t *testing.T) {
	v := validFindingView()
	b := BuildVulnSubmission(v, SubmissionOptions{InstanceID: "inst-1"})
	if !b.Gate.OK {
		t.Fatalf("gate should pass: %v", b.Gate.Missing)
	}
	if b.Verification != VerificationReproduced {
		t.Fatalf("verification = %q", b.Verification)
	}
	p := b.Payload
	if p.Title != "反射型 XSS" || p.Severity != "high" || p.VulnType != "xss" {
		t.Fatalf("identity fields = %+v", p)
	}
	if p.Location != "GET https://target.example/search" {
		t.Fatalf("location = %q", p.Location)
	}
	if !strings.Contains(p.Description, "搜索页 q 参数") {
		t.Fatalf("description = %q", p.Description)
	}
	if !strings.Contains(p.Reproduction, "1. 打开") || !strings.Contains(p.Reproduction, "根因分析") {
		t.Fatalf("reproduction = %q", p.Reproduction)
	}
	if !strings.Contains(p.Remediation, "HTML 实体编码") {
		t.Fatalf("remediation = %q", p.Remediation)
	}
	if !strings.Contains(p.Impact, "窃取管理员会话") {
		t.Fatalf("impact = %q", p.Impact)
	}
	if p.POC != v.Evidence || len(p.TestCases) != 1 {
		t.Fatalf("poc/testcases: %+v", p)
	}
	if p.TestCases[0].Request != v.Traffic[0].Request || p.TestCases[0].Response != v.Traffic[0].Response {
		t.Fatalf("test case body changed")
	}
	if p.ExternalID != "artex:inst-1:finding:7" || b.ExternalID != p.ExternalID {
		t.Fatalf("externalId = %q", p.ExternalID)
	}
	if p.DiscoveredAt != "2026-12-23T10:00:00Z" {
		t.Fatalf("discoveredAt = %q", p.DiscoveredAt)
	}
	if b.GateInput.EvidenceCount != 1 {
		t.Fatalf("evidence count = %d", b.GateInput.EvidenceCount)
	}
}

func TestBuildVulnSubmissionIsStableAcrossEdits(t *testing.T) {
	v := validFindingView()
	a := BuildVulnSubmission(v, SubmissionOptions{InstanceID: "inst-1"})
	v.Title = "反射型 XSS（已编辑）"
	v.Summary += " 补充说明。"
	b := BuildVulnSubmission(v, SubmissionOptions{InstanceID: "inst-1"})
	if a.ExternalID != b.ExternalID {
		t.Fatalf("externalId drifted: %q vs %q", a.ExternalID, b.ExternalID)
	}
}

func TestBuildExternalIDBoundsAndSanitization(t *testing.T) {
	if got := BuildExternalID("my instance/01", 42); got != "artex:my-instance-01:finding:42" {
		t.Fatalf("got %q", got)
	}
	if got := BuildExternalID("", 42); got != "artex:default:finding:42" {
		t.Fatalf("empty instance got %q", got)
	}
	long := strings.Repeat("a", 120)
	got := BuildExternalID(long, 42)
	if len(got) > 200 || !strings.HasPrefix(got, "artex:") || !strings.HasSuffix(got, ":finding:42") {
		t.Fatalf("long id = %q", got)
	}
}

func TestBuildVulnSubmissionFallbacks(t *testing.T) {
	v := FindingView{
		ID: 9, Title: "", VulnClass: "SQL注入", Severity: "high",
		Summary:  "id 参数直接拼接进 SQL 查询，可被注入并读取数据库内容。",
		Evidence: "curl 'https://t/x?id=1%27' 返回 SQL syntax error",
		Traffic:  []TrafficView{{Role: "proof", Method: "GET", URL: "https://t/x?id=1", Request: strings.Repeat("req", 10), Response: strings.Repeat("resp", 10)}},
	}
	b := BuildVulnSubmission(v, SubmissionOptions{InstanceID: "i"})
	if b.Payload.Title != "SQL注入" || b.Payload.VulnType != "injection" {
		t.Fatalf("title/type = %q/%q", b.Payload.Title, b.Payload.VulnType)
	}
	if b.Payload.Location != "GET https://t/x?id=1" {
		t.Fatalf("location fallback = %q", b.Payload.Location)
	}
	if b.Payload.ExternalID != "artex:i:finding:9" {
		t.Fatalf("externalId = %q", b.Payload.ExternalID)
	}
	// No report, no remediation → gate must report remediation (and proof if any).
	if b.Gate.OK {
		t.Fatal("gate must fail without remediation")
	}
	if !hasKey(b.Gate, "remediation") {
		t.Fatalf("missing keys = %v", missingKeys(b.Gate))
	}
	if b.Verification != VerificationReproduced {
		t.Fatalf("verification = %q", b.Verification)
	}
}

func TestBuildVulnSubmissionVerificationLevels(t *testing.T) {
	reportOnly := FindingView{ID: 1, VulnClass: "xss", Severity: "high", Summary: "summary text long enough for the gate", Report: "report text", Status: "pending"}
	if got := BuildVulnSubmission(reportOnly, SubmissionOptions{}).Verification; got != VerificationInferred {
		t.Fatalf("report-only verification = %q", got)
	}
	empty := FindingView{ID: 2, VulnClass: "xss", Severity: "high"}
	if got := BuildVulnSubmission(empty, SubmissionOptions{}).Verification; got != VerificationUnverified {
		t.Fatalf("empty verification = %q", got)
	}
	ev := empty
	ev.Evidence = "command output proves it"
	if got := BuildVulnSubmission(ev, SubmissionOptions{}).Verification; got != VerificationEvidenced {
		t.Fatalf("evidence-only verification = %q", got)
	}
	shot := empty
	shot.Screenshots = []Screenshot{{Filename: "a.png", Content: []byte("x")}}
	if got := BuildVulnSubmission(shot, SubmissionOptions{}).Verification; got != VerificationEvidenced {
		t.Fatalf("screenshot verification = %q", got)
	}
}

func TestBuildProofsScreenshotAndFallbacks(t *testing.T) {
	v := validFindingView()
	ps := BuildProofs(v)
	if len(ps) != 1 || ps[0].Kind != "screenshot" || ps[0].Filename != "finding-7-step-1.png" || ps[0].SHA256 == "" {
		t.Fatalf("screenshot proofs = %+v", ps)
	}
	if BuildProofs(v)[0].SHA256 != ps[0].SHA256 {
		t.Fatal("sha256 not deterministic")
	}

	noShot := validFindingView()
	noShot.Screenshots = nil
	ps2 := BuildProofs(noShot)
	if len(ps2) != 1 || ps2[0].Kind != "file" || ps2[0].Filename != "evidence-finding-7.md" || !strings.Contains(string(ps2[0].Content), "alert(1)") {
		t.Fatalf("evidence fallback = %+v", ps2)
	}

	noEv := noShot
	noEv.Evidence = ""
	ps3 := BuildProofs(noEv)
	if len(ps3) != 1 || ps3[0].Filename != "report-finding-7.md" || ps3[0].Kind != "file" {
		t.Fatalf("report fallback = %+v", ps3)
	}

	noReport := noEv
	noReport.Report = ""
	ps4 := BuildProofs(noReport)
	if len(ps4) != 1 || ps4[0].Kind != "http" || ps4[0].Filename != "traffic-finding-7.http" {
		t.Fatalf("traffic fallback = %+v", ps4)
	}
}

func TestHashSubmissionChangesOnPayloadOrProof(t *testing.T) {
	v := validFindingView()
	b := BuildVulnSubmission(v, SubmissionOptions{InstanceID: "i"})
	ps := BuildProofs(v)
	h1 := HashSubmission(b.Payload, b.Verification, ps)
	h2 := HashSubmission(b.Payload, b.Verification, ps)
	if h1 != h2 {
		t.Fatal("hash not deterministic")
	}
	p2 := b.Payload
	p2.Title = "另一个标题"
	if HashSubmission(p2, b.Verification, ps) == h1 {
		t.Fatal("hash must change when payload changes")
	}
	v.Screenshots = nil
	ps2 := BuildProofs(v)
	if HashSubmission(b.Payload, b.Verification, ps2) == h1 {
		t.Fatal("hash must change when proof changes")
	}
	// evidenceIds are added after upload and must not affect the replay hash.
	p3 := b.Payload
	p3.EvidenceIDs = []string{"ev1"}
	if HashSubmission(p3, b.Verification, ps) != h1 {
		t.Fatal("evidenceIds must be excluded from replay hash")
	}
}

func TestBuildTicketCallback(t *testing.T) {
	v := validFindingView()
	b := BuildVulnSubmission(v, SubmissionOptions{InstanceID: "i"})
	cb := BuildTicketCallback(b.Payload, []string{"ev1", "ev1", "ev2"}, "补充了完整报文")
	if cb.VerificationSummary != "补充了完整报文" {
		t.Fatalf("summary = %q", cb.VerificationSummary)
	}
	if cb.Fields["title"] != b.Payload.Title || cb.Fields["location"] != b.Payload.Location {
		t.Fatalf("fields = %v", cb.Fields)
	}
	if _, ok := cb.Fields["externalId"]; ok {
		t.Fatal("externalId must not be part of callback fields")
	}
	if len(cb.TestCases) != len(b.Payload.TestCases) || len(cb.EvidenceIDs) != 2 {
		t.Fatalf("callback testcases/evidence = %+v", cb)
	}
}
