package vulnhub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// v19 (P2-5): the local gate accepts the platform's typeDetails structured
// proofs (vuln-proof.ts thresholds) and cvssScore/typeDetails pass through.

func gateBaseInput(vulnType string) GateInput {
	return GateInput{
		Title: "弱口令漏洞", Severity: "high", Location: "10.0.0.8:22",
		Description:  "目标服务存在可登录的弱口令账号，攻击者可直接获取访问权限。",
		Reproduction: "使用口令列表尝试登录目标服务。",
		Remediation:  "修改为强口令并启用登录失败锁定策略。",
		VulnType:     vulnType, EvidenceCount: 1,
	}
}

func TestGateStructuredCommandProofs(t *testing.T) {
	cases := []struct {
		name    string
		vt      string
		details map[string]any
		ok      bool
	}{
		{"weakpwd credentials list", "weakpwd", map[string]any{
			"credentials": []any{map[string]any{"service": "ssh", "host": "10.0.0.8", "port": float64(22), "username": "root", "password": "toor123"}},
		}, true},
		{"weakpwd namespaced draft", "weakpwd", map[string]any{
			"weakpwd": map[string]any{"credentials": []any{map[string]any{"service": "mysql", "username": "admin", "password": "admin888"}}},
		}, true},
		{"weakpwd missing username", "weakpwd", map[string]any{
			"credentials": []any{map[string]any{"service": "ssh", "password": "x"}},
		}, false},
		{"weakpwd missing password", "weakpwd", map[string]any{
			"credentials": []any{map[string]any{"service": "ssh", "username": "root"}},
		}, false},
		{"weakpwd missing service/host/port", "weakpwd", map[string]any{
			"credentials": []any{map[string]any{"username": "root", "password": "x"}},
		}, false},
		{"host host+output", "host", map[string]any{"host": "10.0.0.8", "output": "uid=0(root) gid=0(root)"}, true},
		{"host missing output", "host", map[string]any{"host": "10.0.0.8"}, false},
		{"privilege output+command", "privilege", map[string]any{"command": "sudo -l", "output": "(root) NOPASSWD: ALL"}, true},
		{"network device+evidence", "network", map[string]any{"device": "core-sw", "protocol": "snmp", "port": float64(161), "evidence": "public community read"}, true},
		{"network missing evidence", "network", map[string]any{"device": "core-sw"}, false},
		{"cloud cluster+evidence", "cloud", map[string]any{"cluster": "prod", "namespace": "default", "evidence": "anonymous pods list"}, true},
		{"cloud missing core", "cloud", map[string]any{"evidence": "x"}, false},
		{"empty details", "weakpwd", map[string]any{}, false},
		{"nil details", "host", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := gateBaseInput(tc.vt)
			in.TypeDetails = tc.details
			// Reproduction is short and there is no command+output text, so
			// only the structured proof can satisfy the command-group gate.
			in.Reproduction = "尝试登录。"
			res := EvaluateGate(in)
			proofOK := true
			for _, m := range res.Missing {
				if m.Key == "proof" {
					proofOK = false
				}
			}
			if proofOK != tc.ok {
				t.Fatalf("structured proof ok=%v want=%v (missing=%+v)", proofOK, tc.ok, res.Missing)
			}
		})
	}
}

func TestGateStructuredConfigProof(t *testing.T) {
	in := gateBaseInput("misconfig")
	in.Reproduction = "查看配置。"
	in.Description = "Nginx 配置存在问题，可能导致目录浏览。"
	in.TypeDetails = map[string]any{"item": "autoindex", "currentValue": "on"}
	res := EvaluateGate(in)
	for _, m := range res.Missing {
		if m.Key == "proof" {
			t.Fatalf("item+currentValue must satisfy config proof: %+v", res.Missing)
		}
	}
	// item alone with a ≥40-rune reproduction also satisfies the platform rule.
	in2 := gateBaseInput("misconfig")
	in2.TypeDetails = map[string]any{"item": "autoindex"}
	in2.Reproduction = "打开目标站点根路径，可以看到完整的目录列表，包含备份文件与配置文件，确认 autoindex 处于开启状态。"
	res2 := EvaluateGate(in2)
	for _, m := range res2.Missing {
		if m.Key == "proof" {
			t.Fatalf("item+long reproduction must satisfy config proof: %+v", res2.Missing)
		}
	}
}

func TestGatePlatformRejectParity(t *testing.T) {
	// A command-type submission with no proof at all is rejected locally with
	// the same key the platform uses (proof), mirroring the platform 400.
	in := gateBaseInput("host")
	in.Reproduction = "无"
	in.EvidenceCount = 0
	res := EvaluateGate(in)
	if res.OK {
		t.Fatal("proofless host submission must be rejected")
	}
	keys := map[string]bool{}
	for _, m := range res.Missing {
		keys[m.Key] = true
	}
	if !keys["proof"] || !keys["evidence"] {
		t.Fatalf("missing keys = %v, want proof+evidence", keys)
	}
}

func TestGateCvssAdvisoryOnly(t *testing.T) {
	in := gateBaseInput("weakpwd")
	in.TypeDetails = map[string]any{"credentials": []any{map[string]any{"service": "ssh", "username": "root", "password": "x1"}}}
	res := EvaluateGate(in)
	if !res.OK {
		t.Fatalf("gate must pass with structured proof: %+v", res.Missing)
	}
	found := false
	for _, w := range res.Warnings {
		if w == "建议补充 CVSS 分值" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing CVSS advisory warning: %+v", res.Warnings)
	}
	score := 9.8
	in.CvssScore = &score
	res2 := EvaluateGate(in)
	for _, w := range res2.Warnings {
		if w == "建议补充 CVSS 分值" {
			t.Fatal("CVSS warning must disappear when a score is present")
		}
	}
}

func TestPushVulnPassesCvssAndTypeDetails(t *testing.T) {
	var body map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"v1","code":"R-01","externalId":"artex:inst:finding:7"}`))
	}))
	defer ts.Close()
	c, err := New(Options{BaseURL: ts.URL, APIKey: "vh_artex_secret_value", MaxRetries: -1, RetryDelay: time.Millisecond, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	score := 7.5
	in := PushVulnInput{
		Title: "弱口令漏洞", Severity: "high", Location: "10.0.0.8:22", VulnType: "weakpwd",
		Description: "目标主机 SSH 服务存在可登录的弱口令账号，攻击者可直接获取访问权限。", Reproduction: "ssh root@10.0.0.8 登录成功",
		Remediation: "改为强口令并限制来源地址。", ExternalID: "artex:inst:finding:7",
		EvidenceIDs: []string{"ev1"},
		CvssScore:   &score,
		TypeDetails: map[string]any{"credentials": []any{map[string]any{"service": "ssh", "host": "10.0.0.8", "port": 22, "username": "root", "password": "toor"}}},
	}
	if _, err := c.PushVuln(context.Background(), "p1", in); err != nil {
		t.Fatalf("PushVuln: %v", err)
	}
	if body["cvssScore"] != 7.5 {
		t.Fatalf("cvssScore not passed through: %v", body["cvssScore"])
	}
	td, ok := body["typeDetails"].(map[string]any)
	if !ok {
		t.Fatalf("typeDetails not passed through: %v", body)
	}
	creds, ok := td["credentials"].([]any)
	if !ok || len(creds) != 1 {
		t.Fatalf("credentials lost: %v", td)
	}
	// The same payload passes the local gate via the structured proof.
	gate := GateForPayload(in, 1)
	if !gate.OK {
		t.Fatalf("GateForPayload must accept structured proof: %+v", gate.Missing)
	}
}

func TestBuildVulnSubmissionPassesViewTypeDetails(t *testing.T) {
	view := FindingView{
		ID: 7, Title: "弱口令", VulnClass: "weakpwd", Severity: "high",
		Summary: "目标存在弱口令。", Evidence: "ssh root 登录成功回显",
		Assets:      []AssetView{{Label: "10.0.0.8:22"}},
		TypeDetails: map[string]any{"credentials": []any{map[string]any{"service": "ssh", "username": "root", "password": "toor"}}},
	}
	build := BuildVulnSubmission(view, SubmissionOptions{InstanceID: "inst"})
	if build.Payload.TypeDetails == nil {
		t.Fatal("view typeDetails not copied into payload")
	}
	if build.GateInput.TypeDetails == nil {
		t.Fatal("view typeDetails not copied into gate input")
	}
}
