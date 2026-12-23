package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestVulnhubPromptAddendumConfiguredOnly(t *testing.T) {
	t.Setenv("ARTEX_VULNHUB_BASE_URL", "")
	t.Setenv("ARTEX_VULNHUB_API_KEY", "")
	if got := vulnhubPromptAddendum("worker"); got != "" {
		t.Fatalf("unconfigured addendum must be empty, got %q", got)
	}
	t.Setenv("ARTEX_VULNHUB_BASE_URL", "https://vuln.example.test")
	t.Setenv("ARTEX_VULNHUB_API_KEY", "vh_at_test")
	got := vulnhubPromptAddendum("worker")
	for _, want := range []string{"峰巢独立客户端口径", "ARTEX_PROJECT_DENIED", "10 要素", "reproduced", "D26", "ticket callback", "401"} {
		if !strings.Contains(got, want) {
			t.Fatalf("addendum missing %q: %s", want, got)
		}
	}
	if got != vulnhubPromptAddendum("planner") {
		t.Fatal("all agent roles should receive the same code-owned addendum")
	}
}

func TestWireVulnhubPrompt(t *testing.T) {
	old := agent.PromptAddendum
	defer func() { agent.PromptAddendum = old }()
	s := &Server{}
	s.wireVulnhubPrompt()
	if agent.PromptAddendum == nil {
		t.Fatal("wireVulnhubPrompt did not install a hook")
	}
}
