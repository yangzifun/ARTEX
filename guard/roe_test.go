package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func roeInput(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestTargetPolicyMatching(t *testing.T) {
	p := NewTargetPolicy([]string{
		"example.com",
		"*.wild.test",
		"10.20.0.0/16",
		"192.168.1.10",
		"https://portal.example.org/login",
		"*.sub.example.net",
		"2001:db8::/32",
	})
	if got := p.AllowedCount(); got == 0 {
		t.Fatal("policy has no allowed entries")
	}
	cases := []struct {
		target string
		want   bool
	}{
		{"example.com", true},
		{"api.example.com", true},
		{"a.b.example.com", true},
		{"evil-example.com", false},
		{"example.com.evil.net", false},
		{"evil.com", false},
		{"a.wild.test", true},
		{"wild.test", false}, // "*.wild.test" covers subdomains only
		{"a.sub.example.net", true},
		{"sub.example.net", false}, // wildcard does not cover its apex
		{"portal.example.org", true},
		{"portal.example.org.evil.com", false},
		{"10.20.30.40", true},
		{"10.20.0.0", true},
		{"10.21.0.1", false},
		{"192.168.1.10", true},
		{"192.168.1.11", false},
		{"2001:db8::1234", true},
		{"2001:db9::1", false},
		{"https://api.example.com/path", true},
		{"https://evil.com/path", false},
		// Loopback / unspecified local control endpoints are always allowed.
		{"127.0.0.1", true},
		{"127.1.2.3", true},
		{"localhost", true},
		{"localhost:8787", true},
		{"foo.localhost", true},
		{"::1", true},
		{"[::1]", true},
		{"0.0.0.0", true},
		{"::", true},
		// Local control ranges stay local only.
		{"127.0.0.0/8", true},
		{"169.254.169.254", false},
		{"0.0.0.0/0", false},
	}
	for _, tc := range cases {
		if got := p.Allows(tc.target); got != tc.want {
			t.Errorf("Allows(%q) = %v, want %v", tc.target, got, tc.want)
		}
	}
}

func TestTargetPolicyWildcardExtractionAndEmptyFailClosed(t *testing.T) {
	// An extracted wildcard target is only allowed when the policy covers all
	// of its possible subdomains.
	ok := NewTargetPolicy([]string{"example.com"})
	if d := ok.CheckTool("mcp__yakit__scan", roeInput(map[string]any{"targets": []string{"*.example.com"}})); !d.Allowed {
		t.Fatalf("wildcard under an allowed domain should be allowed: %+v", d)
	}
	sub := NewTargetPolicy([]string{"api.example.com"})
	if d := sub.CheckTool("mcp__yakit__scan", roeInput(map[string]any{"targets": []string{"*.example.com"}})); d.Allowed {
		t.Fatalf("wildcard wider than the allowed subdomain must be denied: %+v", d)
	}

	// Enabled but empty: every non-local target is denied (fail-closed).
	empty := NewTargetPolicy(nil)
	if empty.AllowedCount() != 0 {
		t.Fatalf("empty policy count = %d", empty.AllowedCount())
	}
	if d := empty.CheckTool("Bash", roeInput(map[string]any{"command": "curl https://example.com/"})); d.Allowed {
		t.Fatal("empty policy must deny out-of-scope target")
	}
	if d := empty.CheckTool("Bash", roeInput(map[string]any{"command": "curl http://127.0.0.1:8787/health"})); !d.Allowed {
		t.Fatalf("empty policy must still allow loopback: %+v", d)
	}
	if d := empty.CheckTool("Bash", roeInput(map[string]any{"command": "ls -la"})); !d.Allowed {
		t.Fatalf("empty policy must allow calls with no target: %+v", d)
	}
}

func TestRoeCheckToolExtraction(t *testing.T) {
	p := NewTargetPolicy([]string{
		"example.com",
		"*.wild.test",
		"10.20.0.0/16",
		"192.168.1.10",
		"portal.example.org",
	})
	cases := []struct {
		name      string
		tool      string
		input     string
		allowed   bool
		wantFirst string // first blocked target when denied
	}{
		// --- MCP / Yakit ---
		{"mcp url allowed", "mcp__yakit__create_http_request", `{"url":"https://api.example.com/v1/users"}`, true, ""},
		{"mcp url denied", "mcp__yakit__create_http_request", `{"url":"https://evil.example.net/"}`, false, "evil.example.net"},
		{"mcp raw Host allowed", "mcp__yakit__send_http_request", `{"rawRequest":"GET /login HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: x\r\n\r\n"}`, true, ""},
		{"mcp raw Host denied", "mcp__yakit__send_http_request", `{"rawRequest":"GET /login HTTP/1.1\r\nHost: attacker.tld\r\nUser-Agent: x\r\n\r\n"}`, false, "attacker.tld"},
		{"mcp targets array mixed", "mcp__yakit__batch", `{"targets":["api.example.com","evil.com"],"method":"GET"}`, false, "evil.com"},
		{"mcp ip key allowed", "mcp__yakit__probe", `{"ip":"10.20.1.9"}`, true, ""},
		{"mcp ips key denied", "mcp__yakit__probe", `{"ips":["10.20.1.9","10.21.0.1"]}`, false, "10.21.0.1"},
		{"mcp cidr allowed", "mcp__yakit__probe", `{"target":"10.20.1.0/24"}`, true, ""},
		{"mcp cidr denied", "mcp__yakit__probe", `{"target":"10.21.0.0/24"}`, false, "10.21.0.0/24"},
		{"mcp domain key", "mcp__yakit__probe", `{"domains":["api.example.com"]}`, true, ""},
		{"mcp host:port in free text", "mcp__yakit__probe", `{"note":"connect to evil.com:8443 then report"}`, false, "evil.com"},
		{"mcp actualAddr allowed", "mcp__yakit__probe", `{"actualAddr":"192.168.1.10:443"}`, true, ""},
		{"mcp batchTarget allowed", "mcp__yakit__probe", `{"batchTarget":"example.com,api.wild.test"}`, true, ""},
		{"mcp dnsServers denied", "mcp__yakit__probe", `{"dnsServers":["8.8.8.8"]}`, false, "8.8.8.8"},
		{"mcp base_url allowed", "mcp__yakit__probe", `{"base_url":"https://example.com/api"}`, true, ""},
		{"mcp endpoint denied", "mcp__yakit__probe", `{"endpoint":"https://evil.com/x"}`, false, "evil.com"},
		{"mcp nested request url denied", "mcp__yakit__batch", `{"options":{"requests":[{"url":"https://evil.com/a"}]}}`, false, "evil.com"},
		{"mcp url with port denied", "mcp__yakit__probe", `{"url":"http://evil.com:8080/"}`, false, "evil.com"},
		{"mcp ipv6 url denied", "mcp__yakit__probe", `{"url":"http://[2001:db8::1]/"}`, false, "2001:db8::1"},
		{"mcp loopback allowed", "mcp__yakit__probe", `{"url":"http://127.0.0.1:11432/yak"}`, true, ""},
		{"mcp host header array allowed", "mcp__yakit__probe", `{"headers":{"Host":"portal.example.org"}}`, true, ""},
		{"mcp host header array denied", "mcp__yakit__probe", `{"headers":{"Host":"evil.tld"}}`, false, "evil.tld"},
		{"mcp ipv4 in raw http denied", "mcp__yakit__probe", `{"raw":"GET / HTTP/1.1\r\nHost: 10.99.1.1\r\n\r\n"}`, false, "10.99.1.1"},
		{"mcp no target allowed", "mcp__yakit__list_tabs", `{"tab":"web_fuzzer","limit":10}`, true, ""},

		// --- Bash ---
		{"bash curl url allowed", "Bash", `{"command":"curl -sS https://api.example.com/health"}`, true, ""},
		{"bash curl url denied", "Bash", `{"command":"curl -sS https://evil.com/health"}`, false, "evil.com"},
		{"bash curl bare domain denied", "Bash", `{"command":"curl -sS evil.com"}`, false, "evil.com"},
		{"bash curl bare domain allowed", "Bash", `{"command":"curl -sS api.example.com"}`, true, ""},
		{"bash wget denied", "Bash", `{"command":"wget -qO- https://evil.com/x"}`, false, "evil.com"},
		{"bash nmap allowed", "Bash", `{"command":"nmap -sV -p 80,443 scan.example.com"}`, true, ""},
		{"bash nmap denied", "Bash", `{"command":"nmap -sV -p 80,443 evil.com"}`, false, "evil.com"},
		{"bash nmap cidr allowed", "Bash", `{"command":"nmap -sn 10.20.0.0/24"}`, true, ""},
		{"bash nmap cidr denied", "Bash", `{"command":"nmap -sn 10.21.0.0/24"}`, false, "10.21.0.0/24"},
		{"bash nmap ip allowed", "Bash", `{"command":"nmap -p 22 10.20.3.4"}`, true, ""},
		{"bash nmap ip denied", "Bash", `{"command":"nmap -p 22 10.21.3.4"}`, false, "10.21.3.4"},
		{"bash curl ip:port allowed", "Bash", `{"command":"curl 192.168.1.10:8080/x"}`, true, ""},
		{"bash curl ip:port denied", "Bash", `{"command":"curl 192.168.1.11:8080/x"}`, false, "192.168.1.11"},
		{"bash Host header denied", "Bash", `{"command":"curl -H 'Host: evil.com' http://api.example.com/"}`, false, "evil.com"},
		{"bash Host header allowed", "Bash", `{"command":"curl -H 'Host: api.example.com' http://127.0.0.1:8787/"}`, true, ""},
		{"bash dig dns server denied", "Bash", `{"command":"dig @8.8.8.8 example.com"}`, false, "8.8.8.8"},
		{"bash openssl s_client denied", "Bash", `{"command":"openssl s_client -connect evil.com:443 -servername evil.com"}`, false, "evil.com"},
		{"bash openssl s_client allowed", "Bash", `{"command":"openssl s_client -connect api.example.com:443"}`, true, ""},
		{"bash openssl x509 no target", "Bash", `{"command":"openssl x509 -in cert.pem -noout"}`, true, ""},
		{"bash nmap filelist no target", "Bash", `{"command":"nmap -iL targets.txt"}`, true, ""},
		{"bash nested sh -c denied", "Bash", `{"command":"sh -c 'curl evil.com'"}`, false, "evil.com"},
		{"bash sudo curl denied", "Bash", `{"command":"sudo -n curl evil.com"}`, false, "evil.com"},
		{"bash loopback ip allowed", "Bash", `{"command":"curl -s http://127.0.0.1:11432/yak-mcp"}`, true, ""},
		{"bash loopback host allowed", "Bash", `{"command":"curl -s http://localhost:8787/api"}`, true, ""},
		{"bash loopback ipv6 allowed", "Bash", `{"command":"curl -s http://[::1]:8080/"}`, true, ""},
		{"bash pipeline allowed", "Bash", `{"command":"curl -s https://api.example.com/ | jq ."}`, true, ""},
		{"bash wildcard subdomain allowed", "Bash", `{"command":"curl -s https://x.wild.test/"}`, true, ""},
		{"bash wildcard apex denied", "Bash", `{"command":"curl -s https://wild.test/"}`, false, "wild.test"},
		{"bash ipv6 bare denied", "Bash", `{"command":"ping6 2001:db8::1"}`, false, "2001:db8::1"},
		{"bash no-target allowed", "Bash", `{"command":"ls -la && echo hello"}`, true, ""},
		{"bash echo of network text no target", "Bash", `{"command":"echo curl evil.com"}`, true, ""},

		// --- Other shell tools / fetchers ---
		{"shell_open denied", "shell_open", `{"command":"curl http://evil.com/"}`, false, "evil.com"},
		{"shell_send denied", "shell_send", `{"text":"curl evil.com\n"}`, false, "evil.com"},
		{"shell_send allowed", "shell_send", `{"text":"ls -la\n"}`, true, ""},
		{"webfetch denied", "WebFetch", `{"url":"https://evil.com/"}`, false, "evil.com"},
		{"webfetch allowed", "WebFetch", `{"url":"https://example.com/"}`, true, ""},
		{"deepseek_fetch denied", "deepseek_fetch", `{"url":"https://evil.com/"}`, false, "evil.com"},
		// Non-network tools are not inspected even when their payload mentions
		// out-of-scope URLs: they cannot issue network requests themselves.
		{"write tool is not inspected", "Write", `{"file_path":"/tmp/report.md","content":"https://evil.com Host: evil.com"}`, true, ""},
		{"report tool is not inspected", "report_finding", `{"target":"evil.com","request":"GET / HTTP/1.1\\r\\nHost: evil.com"}`, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := p.CheckTool(tc.tool, json.RawMessage(tc.input))
			if d.Allowed != tc.allowed {
				t.Fatalf("Allowed = %v, want %v; decision=%+v", d.Allowed, tc.allowed, d)
			}
			if tc.allowed {
				return
			}
			if d.Code != ProjectDeniedCode {
				t.Fatalf("Code = %q, want %q", d.Code, ProjectDeniedCode)
			}
			if d.Target != tc.wantFirst {
				t.Fatalf("Target = %q, want %q; blocked=%v", d.Target, tc.wantFirst, d.Blocked)
			}
			if !strings.Contains(d.Message, ProjectDeniedCode) || !strings.Contains(d.Message, tc.wantFirst) {
				t.Fatalf("message missing code/target: %q", d.Message)
			}
			if !strings.Contains(d.Message, "platform scope decision") {
				t.Fatalf("message must frame the block as a platform scope decision: %q", d.Message)
			}
			if d.Reason == "" {
				t.Fatal("denied decision has empty Reason")
			}
		})
	}
}

func TestRoeNoTargetAndNilPolicyAllow(t *testing.T) {
	ClearTargetPolicy()
	t.Cleanup(ClearTargetPolicy)

	// No policy installed: even an obviously hostile target is allowed by this
	// layer (the guard is opt-in via the server scope sync).
	evil := roeInput(map[string]any{"command": "curl https://evil.com/"})
	if d := CheckTool("Bash", evil); !d.Allowed {
		t.Fatalf("nil policy must allow: %+v", d)
	}
	if d := (*TargetPolicy)(nil).CheckTool("Bash", evil); !d.Allowed {
		t.Fatalf("nil receiver must allow: %+v", d)
	}
	if d := NewTargetPolicy([]string{"example.com"}).CheckTool("Read", roeInput(map[string]any{"file_path": "/etc/hosts"})); !d.Allowed {
		t.Fatalf("tool without network surface must allow: %+v", d)
	}
}

func TestRoeGlobalPolicyLifecycle(t *testing.T) {
	t.Cleanup(ClearTargetPolicy)
	ClearTargetPolicy()
	evil := roeInput(map[string]any{"command": "curl https://evil.com/"})
	fine := roeInput(map[string]any{"command": "curl https://api.example.com/"})

	if d := CheckTool("Bash", evil); !d.Allowed {
		t.Fatalf("cleared policy must allow: %+v", d)
	}
	SetTargetPolicy(NewTargetPolicy([]string{"example.com"}))
	if d := CheckTool("Bash", evil); d.Allowed || d.Code != ProjectDeniedCode {
		t.Fatalf("installed policy must deny evil.com: %+v", d)
	}
	if d := CheckTool("Bash", fine); !d.Allowed {
		t.Fatalf("installed policy must allow example.com: %+v", d)
	}
	// Replacement policy takes effect immediately.
	SetTargetPolicy(NewTargetPolicy([]string{"other.test"}))
	if d := CheckTool("Bash", fine); d.Allowed {
		t.Fatalf("replaced policy must deny example.com: %+v", d)
	}
	// SetTargetPolicy(nil) disables the guard.
	SetTargetPolicy(nil)
	if d := CheckTool("Bash", evil); !d.Allowed {
		t.Fatalf("SetTargetPolicy(nil) must disable the guard: %+v", d)
	}
	// ClearTargetPolicy also resets.
	SetTargetPolicy(NewTargetPolicy([]string{"example.com"}))
	ClearTargetPolicy()
	if d := CheckTool("Bash", evil); !d.Allowed {
		t.Fatalf("ClearTargetPolicy must disable the guard: %+v", d)
	}
	if CurrentTargetPolicy() != nil {
		t.Fatal("CurrentTargetPolicy must be nil after ClearTargetPolicy")
	}
}

func TestRoeGuardPreToolUseBlocksBeforeInterceptAndAudits(t *testing.T) {
	t.Cleanup(ClearTargetPolicy)
	ClearTargetPolicy()
	SetTargetPolicy(NewTargetPolicy([]string{"example.com", "10.20.0.0/16"}))
	g := New() // no interceptor: the scope guard alone must block

	in := roeInput(map[string]any{"command": "curl -s https://evil.com/x"})
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", in)
	if !blocked {
		t.Fatalf("expected block, msg=%q", msg)
	}
	for _, want := range []string{"ARTEX_PROJECT_DENIED", "evil.com", "platform scope decision"} {
		if !strings.Contains(msg, want) {
			t.Errorf("block message missing %q: %q", want, msg)
		}
	}
	audit := g.Audit()
	if len(audit) != 1 {
		t.Fatalf("audit len = %d, want exactly one block entry: %+v", len(audit), audit)
	}
	a := audit[0]
	if a.Action != "block" || a.Tool != "Bash" || !strings.Contains(a.Reason, ProjectDeniedCode) || !strings.Contains(a.Reason, "evil.com") {
		t.Fatalf("unexpected audit entry: %+v", a)
	}
	if a.Command != "curl -s https://evil.com/x" {
		t.Fatalf("audit command = %q", a.Command)
	}

	// In-scope Bash calls still pass and are audited as allow.
	allowIn := roeInput(map[string]any{"command": "curl -s https://api.example.com/x"})
	if blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", allowIn); blocked {
		t.Fatalf("in-scope call blocked: %q", msg)
	}
	audit = g.Audit()
	if len(audit) != 2 || audit[1].Action != "allow" || audit[1].Command != "curl -s https://api.example.com/x" {
		t.Fatalf("allow audit not recorded: %+v", audit)
	}

	// MCP raw Host header blocks too; the audit entry keeps the reason code.
	rawHost := roeInput(map[string]any{"rawRequest": "GET / HTTP/1.1\r\nHost: attacker.tld\r\n\r\n"})
	blocked, msg, _ = g.Hooks().PreToolUse(context.Background(), "mcp__yakit__send_http_request", rawHost)
	if !blocked || !strings.Contains(msg, "attacker.tld") {
		t.Fatalf("MCP raw Host not blocked: blocked=%v msg=%q", blocked, msg)
	}
	audit = g.Audit()
	if last := audit[len(audit)-1]; last.Action != "block" || last.Tool != "mcp__yakit__send_http_request" || !strings.Contains(last.Reason, ProjectDeniedCode) {
		t.Fatalf("MCP block audit = %+v", last)
	}

	// Clearing the policy restores pass-through without recreating the guard.
	ClearTargetPolicy()
	if blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", in); blocked {
		t.Fatalf("cleared policy still blocks: %q", msg)
	}
}

func TestRoeGuardPreToolUseKeepsPassThroughForNoTargets(t *testing.T) {
	t.Cleanup(ClearTargetPolicy)
	ClearTargetPolicy()
	SetTargetPolicy(NewTargetPolicy([]string{"example.com"}))
	g := New()

	for _, in := range []json.RawMessage{
		roeInput(map[string]any{"command": "ls -la"}),
		roeInput(map[string]any{"command": "echo hello"}),
		roeInput(map[string]any{"file_path": "/tmp/a", "content": "https://evil.com"}),
	} {
		tool := "Bash"
		if strings.Contains(string(in), "file_path") {
			tool = "Write"
		}
		if blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), tool, in); blocked {
			t.Fatalf("no-target call blocked (%s): %q", in, msg)
		}
	}
}
