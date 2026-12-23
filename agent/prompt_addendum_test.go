package agent

import (
	"strings"
	"testing"
)

func TestRenderSystemAppendsPromptAddendum(t *testing.T) {
	old := PromptAddendum
	defer func() { PromptAddendum = old }()
	PromptAddendum = func(agentKey string) string {
		if agentKey != "worker" {
			return ""
		}
		return "【VULNHUB-ADDENDUM】only for worker"
	}
	out := renderSystem("worker", "base prompt", nil)
	if !strings.Contains(out, "【VULNHUB-ADDENDUM】only for worker") {
		t.Fatalf("worker prompt missing addendum: %q", out)
	}
	if strings.Index(out, "【VULNHUB-ADDENDUM】") < strings.Index(out, prohibitedTargetsPromptBlock) {
		t.Fatal("addendum must come after the code-owned compliance tail")
	}
	if got := renderSystem("planner", "base prompt", nil); strings.Contains(got, "VULNHUB-ADDENDUM") {
		t.Fatalf("planner prompt unexpectedly got worker addendum: %q", got)
	}
	PromptAddendum = nil
	if got := renderSystem("worker", "base prompt", nil); strings.Contains(got, "VULNHUB-ADDENDUM") {
		t.Fatalf("nil addendum leaked: %q", got)
	}
}
