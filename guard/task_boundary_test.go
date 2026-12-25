package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// withTaskBoundary installs a resolver/flag for the duration of a test.
func withTaskBoundary(t *testing.T, resolver func(context.Context) (*TargetPolicy, bool), enabled func() bool) {
	t.Helper()
	oldResolver, oldEnabled := TaskBoundaryResolver, TaskBoundaryGuardEnabled
	TaskBoundaryResolver, TaskBoundaryGuardEnabled = resolver, enabled
	t.Cleanup(func() {
		TaskBoundaryResolver, TaskBoundaryGuardEnabled = oldResolver, oldEnabled
	})
}

func TestCheckTaskBoundaryBlocksOutsideAllowsInside(t *testing.T) {
	policy := NewTargetPolicy([]string{"a.example.com", "10.0.0.0/24"})

	// Outside the boundary → new code + actionable message.
	out := CheckTaskBoundary(policy, "Bash", roeInput(map[string]any{"command": "curl -s https://b.example.com/x"}))
	if out.Allowed || out.Code != TaskBoundaryDeniedCode {
		t.Fatalf("outside target must be blocked with %s: %+v", TaskBoundaryDeniedCode, out)
	}
	for _, want := range []string{TaskBoundaryDeniedCode, "b.example.com", "a.example.com", "10.0.0.0/24", "操作员", "请勿绕过"} {
		if !strings.Contains(out.Message, want) {
			t.Errorf("message missing %q: %s", want, out.Message)
		}
	}

	// Inside the boundary → allowed.
	for _, in := range []json.RawMessage{
		roeInput(map[string]any{"command": "curl -s https://a.example.com/x"}),
		roeInput(map[string]any{"command": "curl -s https://sub.a.example.com/x"}),
		roeInput(map[string]any{"command": "nmap -sV 10.0.0.7"}),
		roeInput(map[string]any{"url": "https://a.example.com/login"}),
	} {
		if d := CheckTaskBoundary(policy, "Bash", in); !d.Allowed {
			t.Errorf("inside-boundary call blocked: %+v", d)
		}
	}
	if d := CheckTaskBoundary(policy, "WebFetch", roeInput(map[string]any{"url": "https://b.example.com/login"})); d.Allowed {
		t.Fatal("WebFetch outside boundary must be blocked")
	}
	// nil policy = no task boundary → legacy allow.
	if d := CheckTaskBoundary(nil, "Bash", roeInput(map[string]any{"command": "curl https://b.example.com"})); !d.Allowed {
		t.Fatalf("nil task boundary must allow: %+v", d)
	}
}

func TestGuardPreToolUseTaskBoundary(t *testing.T) {
	t.Cleanup(ClearTargetPolicy)
	ClearTargetPolicy()
	policy := NewTargetPolicy([]string{"a.example.com"})
	withTaskBoundary(t, func(context.Context) (*TargetPolicy, bool) { return policy, true }, nil)
	g := New()

	evil := roeInput(map[string]any{"command": "curl -s https://b.example.com/x"})
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", evil)
	if !blocked || !strings.Contains(msg, TaskBoundaryDeniedCode) || !strings.Contains(msg, "b.example.com") {
		t.Fatalf("expected task-boundary block, blocked=%v msg=%q", blocked, msg)
	}
	if n := g.BoundaryDenialCount(); n != 1 {
		t.Fatalf("BoundaryDenialCount=%d want 1", n)
	}
	audit := g.Audit()
	if len(audit) != 1 || audit[0].Action != "block" || !strings.Contains(audit[0].Reason, TaskBoundaryDeniedCode) {
		t.Fatalf("audit did not record the boundary denial: %+v", audit)
	}
	if audit[0].Command != "curl -s https://b.example.com/x" {
		t.Fatalf("audit command lost: %+v", audit[0])
	}

	good := roeInput(map[string]any{"command": "curl -s https://a.example.com/x"})
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash", good); blocked {
		t.Fatal("in-boundary call must pass")
	}
}

func TestGuardTaskBoundaryLegacyWhenUnset(t *testing.T) {
	t.Cleanup(ClearTargetPolicy)
	ClearTargetPolicy()
	withTaskBoundary(t, func(context.Context) (*TargetPolicy, bool) { return nil, false }, nil)
	g := New()
	evil := roeInput(map[string]any{"command": "curl -s https://b.example.com/x"})
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash", evil); blocked {
		t.Fatal("no task boundary → legacy behaviour must allow (global policy nil)")
	}
}

func TestGuardTaskBoundaryFlagOff(t *testing.T) {
	t.Cleanup(ClearTargetPolicy)
	ClearTargetPolicy()
	policy := NewTargetPolicy([]string{"a.example.com"})
	withTaskBoundary(t, func(context.Context) (*TargetPolicy, bool) { return policy, true }, func() bool { return false })
	g := New()
	evil := roeInput(map[string]any{"command": "curl -s https://b.example.com/x"})
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash", evil); blocked {
		t.Fatal("task_boundary_guard=false must restore legacy behaviour")
	}
}

func TestGuardTaskBoundaryAndProjectPolicyIntersect(t *testing.T) {
	t.Cleanup(ClearTargetPolicy)
	// Project allows only b.example.com; task boundary allows only a.example.com.
	SetTargetPolicy(NewTargetPolicy([]string{"b.example.com"}))
	withTaskBoundary(t, func(context.Context) (*TargetPolicy, bool) {
		return NewTargetPolicy([]string{"a.example.com"}), true
	}, nil)
	g := New()

	// b: inside project scope but outside task boundary → task-boundary code wins.
	b := roeInput(map[string]any{"command": "curl -s https://b.example.com/x"})
	blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", b)
	if !blocked || !strings.Contains(msg, TaskBoundaryDeniedCode) {
		t.Fatalf("b must be blocked by task boundary, blocked=%v msg=%q", blocked, msg)
	}
	// a: inside task boundary but outside project scope → project guard blocks.
	a := roeInput(map[string]any{"command": "curl -s https://a.example.com/x"})
	blocked, msg, _ = g.Hooks().PreToolUse(context.Background(), "Bash", a)
	if !blocked || !strings.Contains(msg, ProjectDeniedCode) {
		t.Fatalf("a must be blocked by project guard, blocked=%v msg=%q", blocked, msg)
	}
	// both allow a.example.com → passes.
	SetTargetPolicy(NewTargetPolicy([]string{"a.example.com"}))
	if blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), "Bash", a); blocked {
		t.Fatalf("intersection should allow a: %q", msg)
	}
}

func TestTaskBoundaryEntryList(t *testing.T) {
	p := NewTargetPolicy([]string{"b.example.com", "a.example.com", "10.0.0.0/8", "192.0.2.5"})
	got := strings.Join(p.EntryList(), ",")
	want := "10.0.0.0/8,192.0.2.5,a.example.com,b.example.com"
	if got != want {
		t.Fatalf("EntryList=%q want %q", got, want)
	}
	if p.AllowedCount() != 4 {
		t.Fatalf("AllowedCount=%d want 4", p.AllowedCount())
	}
}
