package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

func callAgentTool(t *testing.T, tool actool.CoreTool, payload any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("tool %s transport error: %v", tool.Name(), err)
	}
	return res.Flatten(), res.IsError
}

func setIntentBudgetForTest(t *testing.T, total, perGoal int) {
	t.Helper()
	oldTotal, oldPer := TaskIntentBudgetDefault, TaskIntentBudgetPerGoal
	TaskIntentBudgetDefault = func() int { return total }
	TaskIntentBudgetPerGoal = func() int { return perGoal }
	t.Cleanup(func() { TaskIntentBudgetDefault, TaskIntentBudgetPerGoal = oldTotal, oldPer })
}

func mustScratchTask(t *testing.T, d *db.DB, name string) *db.Task {
	t.Helper()
	task, err := d.CreateTask(name, "goal alignment test", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

// TestAddIntentGoalBudgetDedupeAndOverview covers:
//   - goal_id required when the task has goals, persisted to column+payload
//   - dedupe on same goal + same/subset anchors (open → reject, finished → reject
//     without new evidence, allow with a parent produced after it ended)
//   - per-goal and total budget rejection
//   - overview v20 fields (intent_budget / goals[].intents / lead_facts / boundary /
//     intents_without_goal)
func TestAddIntentGoalBudgetDedupeAndOverview(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := mustScratchTask(t, d, "ga-add-intent")
	store := d.Exploration(task.ExplorationID)
	setIntentBudgetForTest(t, 3, 2)
	tsx := NewToolSet(store, "planner")
	addIntent := tsx.addIntent()

	g1, err := store.AddGoal(map[string]any{"text": "goal one", "acceptance": "a1"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	g2, _ := store.AddGoal(map[string]any{"text": "goal two", "acceptance": "a2"}, "human")

	// missing goal_id → explicit validation error.
	if text, isErr := callAgentTool(t, addIntent, map[string]any{"summary": "no goal"}); !isErr || !strings.Contains(text, "goal_id") {
		t.Fatalf("missing goal_id must be rejected with a clear message: isErr=%v %q", isErr, text)
	}
	// unknown goal id → rejected.
	if text, isErr := callAgentTool(t, addIntent, map[string]any{"summary": "bad goal", "goal_id": 999999}); !isErr || !strings.Contains(text, "不是本任务的目标节点") {
		t.Fatalf("unknown goal_id must be rejected: isErr=%v %q", isErr, text)
	}
	// valid goal → created, goal_id persisted both in payload and column.
	text, isErr := callAgentTool(t, addIntent, map[string]any{"summary": "first direction", "goal_id": g1})
	if isErr {
		t.Fatalf("valid add_intent failed: %s", text)
	}
	i1 := intentsForGoal(t, store)[g1][0]
	n1, err := store.GetNode(i1)
	if err != nil || n1 == nil {
		t.Fatalf("read intent: %v", err)
	}
	if n1.GoalID != g1 {
		t.Fatalf("goal_id column = %d, want %d", n1.GoalID, g1)
	}
	var p1 map[string]any
	_ = json.Unmarshal(n1.Payload, &p1)
	if got := fmt.Sprint(p1["goal_id"]); got != fmt.Sprint(g1) {
		t.Fatalf("payload goal_id = %v, want %d", p1["goal_id"], g1)
	}

	// duplicate (same goal + same empty anchor set) must be rejected with the existing id.
	if text, isErr := callAgentTool(t, addIntent, map[string]any{"summary": "dup direction", "goal_id": g1}); !isErr || !strings.Contains(text, fmt.Sprintf("#%d", i1)) {
		t.Fatalf("duplicate intent must be rejected and name existing id #%d: isErr=%v %q", i1, isErr, text)
	}

	// Finish #i1, then re-dispatch only with new evidence produced after it ended.
	if err := store.SetIntentState(i1, "done"); err != nil {
		t.Fatal(err)
	}
	if text, isErr := callAgentTool(t, addIntent, map[string]any{"summary": "retry without evidence", "goal_id": g1}); !isErr || !strings.Contains(text, fmt.Sprintf("#%d", i1)) {
		t.Fatalf("finished duplicate without new evidence must be rejected: isErr=%v %q", isErr, text)
	}
	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "new evidence after intent"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	text, isErr = callAgentTool(t, addIntent, map[string]any{"summary": "retry with new evidence", "goal_id": g1, "parent_ids": []int64{factID}})
	if isErr {
		t.Fatalf("re-dispatch with new evidence must pass: %s", text)
	}
	// now g1 has 2 intents = per-goal cap; a third direction with a distinct anchor
	// (so dedupe passes) must hit the per-goal budget error.
	aID, err := d.Assets().UpsertRootDomain(db.UpsertRootDomainReq{Domain: "ga-budget.example.com"})
	if err != nil {
		t.Fatalf("create asset: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id=$1`, aID) })
	if text, isErr := callAgentTool(t, addIntent, map[string]any{"summary": "third g1 direction", "goal_id": g1, "asset_ids": []int64{aID}}); !isErr || !strings.Contains(text, "意图预算已用尽") || !strings.Contains(text, fmt.Sprintf("目标 #%d", g1)) {
		t.Fatalf("per-goal budget must reject the 3rd g1 intent: isErr=%v %q", isErr, text)
	}
	// g2 still has budget → allowed (total used becomes 3/3).
	if text, isErr := callAgentTool(t, addIntent, map[string]any{"summary": "g2 direction", "goal_id": g2}); isErr {
		t.Fatalf("g2 should be allowed within total budget: %s", text)
	}
	// g3 has no duplicates; total budget (3/3) must reject it.
	g3, _ := store.AddGoal(map[string]any{"text": "goal three", "acceptance": "a3"}, "human")
	if text, isErr := callAgentTool(t, addIntent, map[string]any{"summary": "g3 direction", "goal_id": g3}); !isErr || !strings.Contains(text, "本任务意图预算已用尽（3/3）") {
		t.Fatalf("total budget must reject a new goal's intent: isErr=%v %q", isErr, text)
	}
	if !IntentBudgetExhaustedFor(store) {
		t.Fatal("IntentBudgetExhaustedFor should be true at 3/3")
	}

	// overview v20 observability
	leadID, _ := store.AddNode(db.KindFact, map[string]any{"summary": "side lead clue", "lead": true}, 5, "confirmed", "worker", nil)
	normalID, _ := store.AddNode(db.KindFact, map[string]any{"summary": "normal fact"}, 5, "confirmed", "worker", nil)
	_ = leadID
	_ = normalID
	ov := tsx.graphOverviewData()
	ib, ok := ov["intent_budget"].(IntentBudgetSnapshot)
	if !ok {
		t.Fatalf("overview intent_budget type = %T", ov["intent_budget"])
	}
	if ib.Total != 3 || ib.Used != 3 || ib.Remaining != 0 {
		t.Fatalf("intent_budget = %+v", ib)
	}
	if len(ib.PerGoal) != 3 {
		t.Fatalf("per_goal len = %d want 3: %+v", len(ib.PerGoal), ib.PerGoal)
	}
	if lf, ok := ov["lead_facts"].([]map[string]any); !ok || len(lf) != 1 {
		t.Fatalf("lead_facts = %#v", ov["lead_facts"])
	}
	if rf, ok := ov["recent_facts"].([]map[string]any); !ok {
		t.Fatalf("recent_facts = %#v", ov["recent_facts"])
	} else {
		for _, f := range rf {
			if s, _ := f["summary"].(string); s == "side lead clue" {
				t.Fatal("lead fact leaked into recent_facts")
			}
		}
	}
	if b, ok := ov["boundary"].(map[string]any); !ok || b["status"] != "unset" {
		t.Fatalf("boundary (no asset store) = %#v", ov["boundary"])
	}
	if _, ok := ov["boundary_denials"]; !ok {
		t.Fatal("overview missing boundary_denials")
	}
	if got := ov["intents_without_goal"]; got != 0 {
		t.Fatalf("intents_without_goal = %v want 0", got)
	}
	goals, _ := ov["goals"].([]map[string]any)
	if len(goals) < 3 {
		t.Fatalf("overview goals = %#v", ov["goals"])
	}
	var g1Counts map[string]any
	for _, g := range goals {
		if g["id"] == g1 {
			g1Counts, _ = g["intents"].(map[string]any)
		}
	}
	if g1Counts == nil || g1Counts["done"] != 1 || g1Counts["open"] != 1 || g1Counts["running"] != 0 {
		t.Fatalf("goal #%d intents = %#v", g1, g1Counts)
	}
}

func intentsForGoal(t *testing.T, store *db.ExplorationStore) map[int64][]int64 {
	t.Helper()
	nodes, err := store.ListByKind(db.KindIntent, 1000)
	if err != nil {
		t.Fatal(err)
	}
	out := map[int64][]int64{}
	for _, n := range nodes {
		out[n.GoalID] = append(out[n.GoalID], n.ID)
	}
	return out
}

// TestProveGoalStructuralCheck covers same-goal evidence, cross-goal rejection,
// legacy (no goal_id) warn-pass, and all-met auto-done.
func TestProveGoalStructuralCheck(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := mustScratchTask(t, d, "ga-prove")
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "planner")
	prove := tsx.proveGoal()

	g1, _ := store.AddGoal(map[string]any{"text": "goal A", "acceptance": "a"}, "human")
	g2, _ := store.AddGoal(map[string]any{"text": "goal B", "acceptance": "b"}, "human")
	i1, _ := store.AddIntent(map[string]any{"summary": "A direction", "goal_id": g1}, 5, nil, "planner")
	i2, _ := store.AddIntent(map[string]any{"summary": "B direction", "goal_id": g2}, 5, nil, "planner")
	f1, _ := store.AddNode(db.KindFact, map[string]any{"summary": "evidence A"}, 5, "confirmed", "worker", nil)
	f2, _ := store.AddNode(db.KindFact, map[string]any{"summary": "evidence B"}, 5, "confirmed", "worker", nil)
	_ = store.Link(i1, db.RelYields, f1)
	_ = store.Link(i2, db.RelYields, f2)

	// cross-goal evidence → rejected with explanation.
	text, isErr := callAgentTool(t, prove, map[string]any{"goal_id": g2, "evidence_id": f1, "reason": "wrong"})
	if !isErr || !strings.Contains(text, "不属于 goal") || !strings.Contains(text, fmt.Sprintf("意图 #%d", i1)) {
		t.Fatalf("cross-goal evidence must be rejected with reason: isErr=%v %q", isErr, text)
	}
	// correct evidence for g1 → met; g2 still open → not done.
	text, isErr = callAgentTool(t, prove, map[string]any{"goal_id": g1, "evidence_id": f1, "reason": "meets a"})
	if isErr {
		t.Fatalf("same-goal evidence rejected: %s", text)
	}
	if tsx.GoalMet {
		t.Fatal("task must not be done while goal B is still open")
	}
	n, _ := store.GetNode(g1)
	if n == nil || n.State != "met" {
		t.Fatalf("g1 state = %v", n)
	}
	// correct evidence for g2 → all met → auto-done.
	if text, isErr := callAgentTool(t, prove, map[string]any{"goal_id": g2, "evidence_id": f2, "reason": "meets b"}); isErr {
		t.Fatalf("g2 prove failed: %s", text)
	}
	if !tsx.GoalMet {
		t.Fatal("all-met should auto mark the task done")
	}
}

func TestProveGoalLegacyEvidenceWarnPass(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := mustScratchTask(t, d, "ga-prove-legacy")
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "planner")
	g, _ := store.AddGoal(map[string]any{"text": "legacy goal"}, "human")
	iLegacy, _ := store.AddIntent(map[string]any{"summary": "legacy intent without goal"}, 5, nil, "planner") // goal_id NULL
	f, _ := store.AddNode(db.KindFact, map[string]any{"summary": "legacy evidence"}, 5, "confirmed", "worker", nil)
	_ = store.Link(iLegacy, db.RelYields, f)
	text, isErr := callAgentTool(t, tsx.proveGoal(), map[string]any{"goal_id": g, "evidence_id": f, "reason": "legacy"})
	if isErr {
		t.Fatalf("legacy evidence (source intent has no goal_id) must warn-pass: %s", text)
	}
	if !strings.Contains(text, "旧数据") || !strings.Contains(text, "放行") {
		t.Fatalf("legacy warn-pass text missing: %q", text)
	}
	if !tsx.GoalMet {
		t.Fatal("legacy warn-pass should still mark the only goal met and auto-done")
	}
}

// TestGoalMetRejectsOpenAndSupersedeAutoDone covers the goal_met open-goal guard
// and supersede_goal state/payload/auto-done semantics.
func TestGoalMetRejectsOpenAndSupersedeAutoDone(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := mustScratchTask(t, d, "ga-supersede")
	store := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(store, "planner")
	tsx.SetNotify(func() {})
	g1, _ := store.AddGoal(map[string]any{"text": "goal one", "acceptance": "a"}, "human")
	g2, _ := store.AddGoal(map[string]any{"text": "goal two", "acceptance": "b"}, "human")

	// goal_met while any goal is open → refused.
	if text, isErr := callAgentTool(t, tsx.goalMet(), map[string]any{"reason": "done"}); !isErr || !strings.Contains(text, "prove_goal") {
		t.Fatalf("goal_met with open goals must be rejected: isErr=%v %q", isErr, text)
	}
	// supersede requires reason / open goal.
	if text, isErr := callAgentTool(t, tsx.supersedeGoal(), map[string]any{"goal_id": g2}); !isErr {
		t.Fatalf("supersede without reason must be rejected: %q", text)
	}
	if text, isErr := callAgentTool(t, tsx.supersedeGoal(), map[string]any{"goal_id": g2, "reason": "replaced by goal one"}); isErr {
		t.Fatalf("supersede open goal failed: %s", text)
	}
	n2, _ := store.GetNode(g2)
	if n2 == nil || n2.State != "superseded" {
		t.Fatalf("g2 state = %v, want superseded", n2)
	}
	var p map[string]any
	_ = json.Unmarshal(n2.Payload, &p)
	if s, _ := p["superseded_reason"].(string); s != "replaced by goal one" {
		t.Fatalf("superseded_reason not persisted: %#v", p["superseded_reason"])
	}
	if tsx.GoalMet {
		t.Fatal("one met goal missing → must not auto-done yet")
	}
	// prove the remaining goal with its own evidence → auto-done (met + superseded).
	i1, _ := store.AddIntent(map[string]any{"summary": "goal one direction", "goal_id": g1}, 5, nil, "planner")
	f1, _ := store.AddNode(db.KindFact, map[string]any{"summary": "evidence one"}, 5, "confirmed", "worker", nil)
	_ = store.Link(i1, db.RelYields, f1)
	if text, isErr := callAgentTool(t, tsx.proveGoal(), map[string]any{"goal_id": g1, "evidence_id": f1, "reason": "meets a"}); isErr {
		t.Fatalf("prove goal one failed: %s", text)
	}
	if !tsx.GoalMet {
		t.Fatal("met + superseded should auto-done")
	}
}

// TestSetGoalsAcceptanceAndSource covers the decomposer's acceptance requirement
// and source labelling (decomposer vs human).
func TestSetGoalsAcceptanceAndSource(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := mustScratchTask(t, d, "ga-goals-acceptance")
	store := d.Exploration(task.ExplorationID)

	decomposer := NewToolSet(store, "goals")
	if text, isErr := callAgentTool(t, decomposer.setGoals(), map[string]any{"text": "document the exposed services"}); !isErr || !strings.Contains(text, "acceptance") {
		t.Fatalf("goals decomposer must require acceptance: isErr=%v %q", isErr, text)
	}
	if text, isErr := callAgentTool(t, decomposer.setGoals(), map[string]any{
		"text": "document the exposed services", "acceptance": "inventory covers >= 90% of services with evidence",
	}); isErr {
		t.Fatalf("goals decomposer with acceptance failed: %s", text)
	}
	goals, _ := store.ListByKind(db.KindGoal, 10)
	if len(goals) != 1 {
		t.Fatalf("goals = %d", len(goals))
	}
	var p map[string]any
	_ = json.Unmarshal(goals[0].Payload, &p)
	if p["acceptance"] != "inventory covers >= 90% of services with evidence" || p["source"] != "decomposer" {
		t.Fatalf("decomposer goal payload = %#v", p)
	}

	// main agent (human) may add a goal without acceptance; source=human.
	human := NewToolSet(store, "human")
	if text, isErr := callAgentTool(t, human.setGoals(), map[string]any{"text": "human added objective", "acceptance": "manual acceptance"}); isErr {
		t.Fatalf("human set_goals failed: %s", text)
	}
	goals, _ = store.ListByKind(db.KindGoal, 10)
	if len(goals) != 2 {
		t.Fatalf("goals after human add = %d", len(goals))
	}
	var hp map[string]any
	_ = json.Unmarshal(goals[0].Payload, &hp)
	if hp["source"] != "human" || hp["acceptance"] != "manual acceptance" {
		t.Fatalf("human goal payload = %#v", hp)
	}
}

// TestBoundarySourcesAndPromotion covers boundary attribution by source and the
// conflict promotion semantics of uq_task_scope_v2 (boundary not swallowed).
func TestBoundarySourcesAndPromotion(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := mustScratchTask(t, d, "ga-boundary")
	as := d.Assets()

	// auto scope → boundary=false.
	if err := as.AddAutoScope(task.ID, "subdomain", "auto-only.example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	// manual → boundary=true.
	if _, err := as.AddAgentScope(task.ID, "subdomain", "manual.example.com", "operator", "manual"); err != nil {
		t.Fatal(err)
	}
	// goals → boundary=true.
	if _, err := as.AddAgentScope(task.ID, "subdomain", "goals.example.com", "from goal", "goals"); err != nil {
		t.Fatal(err)
	}
	// agent (planner/legacy) → boundary=false.
	if _, err := as.AddAgentScope(task.ID, "subdomain", "agent-only.example.com", "agent", "agent"); err != nil {
		t.Fatal(err)
	}
	// promotion: auto subdomain then a goals/manual row for the SAME host → boundary becomes true.
	if err := as.AddAutoScope(task.ID, "subdomain", "promote.example.com", "", ""); err != nil {
		t.Fatal(err)
	}
	promoted, err := as.AddAgentScope(task.ID, "subdomain", "promote.example.com", "operator confirmed", "manual")
	if err != nil {
		t.Fatal(err)
	}
	if !promoted.Boundary {
		t.Fatal("AddAgentScope(manual) must report boundary=true")
	}
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	byDomain := map[string]db.TaskScope{}
	for _, r := range rows {
		if r.Domain != "" {
			byDomain[r.Domain] = r
		}
	}
	if byDomain["auto-only.example.com"].Boundary {
		t.Error("auto scope must stay boundary=false")
	}
	if byDomain["agent-only.example.com"].Boundary {
		t.Error("agent scope must stay boundary=false")
	}
	for _, dom := range []string{"manual.example.com", "goals.example.com", "promote.example.com"} {
		r, ok := byDomain[dom]
		if !ok || !r.Boundary {
			t.Errorf("%s boundary not true: %+v", dom, r)
		}
	}
	if p := byDomain["promote.example.com"]; p.Source != "manual" || p.Reason != "operator confirmed" {
		t.Errorf("promotion did not update source/reason: %+v", p)
	}
	if n := len(rows); n != 5 {
		t.Errorf("promotion created a duplicate row: len=%d %+v", n, rows)
	}

	// BuildTaskBoundary: enforced with matchable entries, summary includes entries.
	snap := BuildTaskBoundary(as, task.ID)
	if snap.Status != "enforced" {
		t.Fatalf("boundary status = %s, want enforced: %+v", snap.Status, snap)
	}
	joined := strings.Join(snap.Entries, ",")
	for _, want := range []string{"manual.example.com", "goals.example.com", "promote.example.com"} {
		if !strings.Contains(joined, want) {
			t.Errorf("boundary entries missing %s: %s", want, joined)
		}
	}
	if strings.Contains(joined, "auto-only.example.com") || strings.Contains(joined, "agent-only.example.com") {
		t.Errorf("coverage-only scope leaked into boundary: %s", joined)
	}

	// flag off → status=off, no hard guard.
	oldFlag := guard.TaskBoundaryGuardEnabled
	guard.TaskBoundaryGuardEnabled = func() bool { return false }
	t.Cleanup(func() { guard.TaskBoundaryGuardEnabled = oldFlag })
	if off := BuildTaskBoundary(as, task.ID); off.Status != "off" {
		t.Errorf("flag off → status=%s want off", off.Status)
	}
}

// TestIntentBudgetExhaustedPerGoalSaturation verifies that saturating every open
// goal's per-goal budget also counts as "budget exhausted" (even when total
// budget still has room), so the engine can pause instead of spinning.
func TestIntentBudgetExhaustedPerGoalSaturation(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := mustScratchTask(t, d, "ga-budget-pergoal-saturation")
	store := d.Exploration(task.ExplorationID)
	setIntentBudgetForTest(t, 10, 2)

	g1, _ := store.AddGoal(map[string]any{"text": "g1", "acceptance": "a"}, "human")
	g2, _ := store.AddGoal(map[string]any{"text": "g2", "acceptance": "a"}, "human")
	for _, gid := range []int64{g1, g2} {
		for i := 0; i < 2; i++ {
			if _, err := store.AddIntent(map[string]any{"summary": fmt.Sprintf("g%d direction %d", gid, i), "goal_id": gid}, 5, nil, "planner"); err != nil {
				t.Fatal(err)
			}
		}
	}
	if !IntentBudgetExhaustedFor(store) {
		t.Fatal("all open goals saturated at per-goal cap → must count as exhausted (total still has room)")
	}
	// A fresh open goal with room makes the task dispatchable again.
	if _, err := store.AddGoal(map[string]any{"text": "g3", "acceptance": "a"}, "human"); err != nil {
		t.Fatal(err)
	}
	if IntentBudgetExhaustedFor(store) {
		t.Fatal("an open goal with per-goal room must make the budget non-exhausted")
	}
}
