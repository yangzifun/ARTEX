package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// testServerForBoundary opens a real (skippable) manager + bare server and wires
// the task boundary hooks. Globals are restored on cleanup.
func testServerForBoundary(t *testing.T) (*Server, *Manager, func()) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	s := &Server{m: m}
	oldResolver, oldEnabled := guard.TaskBoundaryResolver, guard.TaskBoundaryGuardEnabled
	oldTotal, oldPer, oldDenials := agent.TaskIntentBudgetDefault, agent.TaskIntentBudgetPerGoal, agent.TaskBoundaryDenials
	s.installTaskBoundaryGuard()
	cleanup := func() {
		guard.TaskBoundaryResolver, guard.TaskBoundaryGuardEnabled = oldResolver, oldEnabled
		agent.TaskIntentBudgetDefault, agent.TaskIntentBudgetPerGoal, agent.TaskBoundaryDenials = oldTotal, oldPer, oldDenials
		invalidateAllTaskBoundaryCache()
		_ = m.Close()
	}
	return s, m, cleanup
}

func boundaryTestTask(t *testing.T, m *Manager) *Task {
	t.Helper()
	task, err := m.CreateTask("boundary test", "protect a.example.com", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	return task
}

// TestTaskBoundaryResolverAndEgress covers: boundary→policy resolution via RunInfo,
// 3s cache invalidation, egress blocking independent of block rules, allowed
// in-boundary host, unset-boundary legacy, and flag-off fallback (env).
func TestTaskBoundaryResolverAndEgress(t *testing.T) {
	s, m, cleanup := testServerForBoundary(t)
	defer cleanup()
	task := boundaryTestTask(t, m)
	invalidateTaskBoundaryCache(mustTaskID(t, task.ID))
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: mustTaskID(t, task.ID)})

	// No boundary row → legacy: resolver returns false, egress allows anything.
	if p, ok := s.resolveTaskBoundary(ctx); ok || p != nil {
		t.Fatalf("unset boundary must resolve to no policy: %v %v", p, ok)
	}
	if reason, _ := s.checkTaskEgressBlacklist(task.ID, "b.example.com", "https"); reason != "" {
		t.Fatalf("unset boundary must not block egress: %q", reason)
	}

	// Add a manual (operator) boundary row → immediately effective after invalidation.
	if _, err := m.Assets().AddAgentScope(mustTaskID(t, task.ID), "subdomain", "a.example.com", "operator confirmed", "manual"); err != nil {
		t.Fatalf("add scope: %v", err)
	}
	invalidateTaskBoundaryCache(mustTaskID(t, task.ID))
	policy, ok := s.resolveTaskBoundary(ctx)
	if !ok || policy == nil || !policy.Allows("a.example.com") || policy.Allows("b.example.com") {
		t.Fatalf("resolver did not build the boundary policy: ok=%v policy=%+v", ok, policy)
	}

	// Egress blocks outside host even with NO task block rules at all.
	reason, pat := s.checkTaskEgressBlacklist(task.ID, "b.example.com", "https")
	if !strings.Contains(reason, "target boundary") || !strings.Contains(reason, "host not in task boundary") || pat != "b.example.com" {
		t.Fatalf("egress boundary block wrong: reason=%q pat=%q", reason, pat)
	}
	if reason, _ := s.checkTaskEgressBlacklist(task.ID, "a.example.com", "https"); reason != "" {
		t.Fatalf("in-boundary egress must pass: %q", reason)
	}
	if reason, _ := s.checkTaskEgressBlacklist(task.ID, "sub.a.example.com", "https"); reason != "" {
		t.Fatalf("subdomain of boundary domain must pass: %q", reason)
	}
	if reason, _ := s.checkTaskEgressBlacklist(task.ID, "127.0.0.1:8787", "http"); reason != "" {
		t.Fatalf("loopback control endpoint must stay allowed: %q", reason)
	}

	// env flag off → boundary gate inactive (egress allows b again).
	t.Setenv(envTaskBoundaryGuard, "0")
	invalidateTaskBoundaryCache(mustTaskID(t, task.ID))
	if reason, _ := s.checkTaskEgressBlacklist(task.ID, "b.example.com", "https"); reason != "" {
		t.Fatalf("ARTEX_TASK_BOUNDARY_GUARD=0 must disable egress boundary: %q", reason)
	}
	if p, ok := s.resolveTaskBoundary(ctx); ok || p != nil {
		t.Fatalf("flag off must disable resolver: %v %v", p, ok)
	}
}

// TestTaskBoundaryGuardAndDTO runs a real guard PreToolUse through the task Guard
// (with RunInfo) and checks boundary_denials + DTO governance fields.
func TestTaskBoundaryGuardAndDTO(t *testing.T) {
	s, m, cleanup := testServerForBoundary(t)
	defer cleanup()
	task := boundaryTestTask(t, m)
	tid := mustTaskID(t, task.ID)
	invalidateTaskBoundaryCache(tid)
	if _, err := m.Assets().AddAgentScope(tid, "subdomain", "a.example.com", "operator", "manual"); err != nil {
		t.Fatalf("add scope: %v", err)
	}
	invalidateTaskBoundaryCache(tid)

	// Seed goals + intents for the DTO counters.
	g, _ := task.Store.AddGoal(map[string]any{"text": "reach admin", "acceptance": "admin logged in"}, "human")
	i, _ := task.Store.AddIntent(map[string]any{"summary": "probe login", "goal_id": g}, 5, nil, "planner")
	_, _ = task.Store.AddNode(db.KindFact, map[string]any{"summary": "lead", "lead": true}, 5, "confirmed", "worker", nil)
	_ = i

	// Guard block through the real task Guard + RunInfo context.
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid})
	if p, ok := s.resolveTaskBoundary(ctx); !ok || p == nil || !p.Allows("a.example.com") {
		t.Fatalf("resolver check before guard call failed: ok=%v policy=%+v", ok, p)
	}
	if task.Guard == nil {
		t.Fatal("task.Guard is nil")
	}
	if guard.TaskBoundaryResolver == nil {
		t.Fatal("guard.TaskBoundaryResolver is nil")
	}
	if guard.TaskBoundaryGuardEnabled != nil && !guard.TaskBoundaryGuardEnabled() {
		t.Fatal("guard.TaskBoundaryGuardEnabled() is false")
	}
	if p, ok := guard.TaskBoundaryResolver(ctx); !ok || p == nil || !p.Allows("a.example.com") {
		t.Fatalf("global resolver failed: ok=%v policy=%+v", ok, p)
	}
	call := json.RawMessage(`{"command":"curl -s https://b.example.com/x"}`)
	if d := guard.CheckTaskBoundary(guard.NewTargetPolicy([]string{"a.example.com"}), "Bash", call); d.Allowed {
		t.Fatal("sanity CheckTaskBoundary should reject b.example.com")
	}
	if b, m3, _ := guard.New().Hooks().PreToolUse(ctx, "Bash", call); !b {
		t.Fatalf("fresh guard did not block: %q", m3)
	}
	blocked, msg, _ := task.Guard.Hooks().PreToolUse(ctx, "Bash", call)
	if !blocked || !strings.Contains(msg, guard.TaskBoundaryDeniedCode) {
		t.Fatalf("task guard must block out-of-boundary call: blocked=%v msg=%q", blocked, msg)
	}
	// A call without RunInfo (no task context) is not subject to the task boundary.
	if b, m2, _ := task.Guard.Hooks().PreToolUse(context.Background(), "Bash", call); b {
		t.Fatalf("no RunInfo → task boundary must not apply: %q", m2)
	}

	dto := taskDTO(task, "running")
	s.applyTaskGovernanceDTO(&dto, task)
	if dto.BoundaryStatus != "enforced" {
		t.Errorf("dto.boundary_status = %q want enforced", dto.BoundaryStatus)
	}
	if !strings.Contains(strings.Join(dto.BoundaryEntries, ","), "a.example.com") || !strings.Contains(dto.BoundarySummary, "a.example.com") {
		t.Errorf("dto boundary entries/summary missing: %+v %q", dto.BoundaryEntries, dto.BoundarySummary)
	}
	if dto.BoundaryDenials != 1 {
		t.Errorf("dto.boundary_denials = %d want 1", dto.BoundaryDenials)
	}
	if dto.IntentsTotal != 1 || dto.IntentBudget == nil || dto.IntentBudget.Used != 1 || dto.IntentBudget.Total != 24 || dto.IntentBudget.Remaining != 23 {
		t.Errorf("dto budget/intents wrong: total=%d budget=%+v", dto.IntentsTotal, dto.IntentBudget)
	}
	if dto.LeadFacts != 1 {
		t.Errorf("dto.lead_facts = %d want 1", dto.LeadFacts)
	}
	if dto.IntentsWithoutGoal != 0 {
		t.Errorf("dto.intents_without_goal = %d want 0", dto.IntentsWithoutGoal)
	}

	// Goal DTO exposes acceptance + per-goal intent counts.
	goals, _ := task.Store.ListByKind(db.KindGoal, 100)
	counts, _ := task.Store.IntentCountsByGoal()
	gd := goalDTO(goals[0])
	gd.Intents = &GoalIntentCountsDTO{Open: counts[g].Open, Running: counts[g].Running, Done: counts[g].Done}
	if gd.Acceptance != "admin logged in" || gd.Intents.Open != 1 {
		t.Errorf("goal DTO acceptance/intents wrong: %+v", gd)
	}
}

// TestTaskScopeAddBoundaryAndAudit exercises the HTTP taskScopeAdd handler path:
// manual source + boundary=true + cache invalidation.
func TestTaskScopeAddBoundaryAndAudit(t *testing.T) {
	s, m, cleanup := testServerForBoundary(t)
	defer cleanup()
	task := boundaryTestTask(t, m)
	tid := mustTaskID(t, task.ID)
	invalidateTaskBoundaryCache(tid)

	// Prime the cache with an unset boundary.
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: tid})
	if p, ok := s.resolveTaskBoundary(ctx); ok || p != nil {
		t.Fatal("expected unset boundary before add")
	}
	// Direct manual add via AssetStore (same path server.taskScopeAdd uses).
	ts, err := m.Assets().AddAgentScope(tid, "subdomain", "manual.example.com", "operator reason", "manual")
	if err != nil || !ts.Boundary || ts.Source != "manual" {
		t.Fatalf("manual scope must be boundary=true: ts=%+v err=%v", ts, err)
	}
	invalidateTaskBoundaryCache(tid)
	policy, ok := s.resolveTaskBoundary(ctx)
	if !ok || !policy.Allows("manual.example.com") {
		t.Fatalf("manual boundary not enforced after cache invalidation: ok=%v policy=%+v", ok, policy)
	}
	var boundaryCount int
	if err := m.pg.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND boundary=true AND source='manual'`, tid).Scan(&boundaryCount); err != nil {
		t.Fatal(err)
	}
	if boundaryCount != 1 {
		t.Fatalf("task_scope boundary rows = %d want 1", boundaryCount)
	}
}

// TestIntentBudgetExhaustedPausesTask verifies the v20 auto-pause: when the
// total intent budget is used up and no open/running intent remains, the engine
// persists pause_reason=intent_budget_exhausted and emits the operator hint.
func TestIntentBudgetExhaustedPausesTask(t *testing.T) {
	_, m, cleanup := testServerForBoundary(t)
	defer cleanup()
	task := boundaryTestTask(t, m)
	tid := mustTaskID(t, task.ID)

	agent.TaskIntentBudgetDefault = func() int { return 2 }
	// two finished intents → used=2/2 and HasActiveIntent=false.
	for i := 0; i < 2; i++ {
		id, err := task.Store.AddIntent(map[string]any{"summary": fmt.Sprintf("budgeted direction %d", i)}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SetIntentState(id, "done"); err != nil {
			t.Fatal(err)
		}
	}
	if !agent.IntentBudgetExhaustedFor(task.Store) {
		t.Fatal("budget exhaustion not detected at 2/2")
	}

	e := NewEngine(m)
	e.pauseTaskIntentBudgetExhausted(task)

	st := task.lifecycleSnapshot()
	if !st.Paused || st.PauseReason != "intent_budget_exhausted" {
		t.Fatalf("task lifecycle after budget pause: paused=%v reason=%q", st.Paused, st.PauseReason)
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("engine pause barrier not installed")
	}
	var paused bool
	var reason string
	if err := m.pg.QueryRow(`SELECT paused, COALESCE(pause_reason,'') FROM tasks WHERE id=$1`, tid).Scan(&paused, &reason); err != nil {
		t.Fatal(err)
	}
	if !paused || reason != "intent_budget_exhausted" {
		t.Fatalf("persisted pause: paused=%v reason=%q", paused, reason)
	}
	acts, _, err := task.Store.ActivityList(nil, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range acts {
		if strings.Contains(a.Summary, "意图预算已用尽") && strings.Contains(a.Summary, "人工决定") {
			found = true
		}
	}
	if !found {
		t.Fatalf("budget pause activity hint missing: %+v", acts)
	}
}
