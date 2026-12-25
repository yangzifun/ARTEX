package agent

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestPlannerPromptGoalAlignmentV20(t *testing.T) {
	tmpl := plannerDefaultTmpl
	for _, want := range []string{
		"带预算前提",
		"intent_budget.remaining>0",
		"仅限任务目标边界内",
		"任务目标边界内、指向 open goal",
		"不得为边界外或无 goal 归属的资产开意图",
		"goal_id",
		"acceptance",
		"lead_facts",
		"ARTEX_TASK_BOUNDARY_DENIED",
		"intent_budget",
	} {
		if !strings.Contains(tmpl, want) {
			t.Errorf("planner prompt missing v20 phrase %q", want)
		}
	}
	for _, bad := range []string{
		"别把 0 意图当偷懒的默认",
		"该派就派",
		"本轮就【必须】产出至少一个向目标推进的意图",
	} {
		if strings.Contains(tmpl, bad) {
			t.Errorf("planner prompt still contains old absolute wording %q", bad)
		}
	}
	// The heartbeat lead is code (Plan), not in the template: it must not force intents.
	src, err := os.ReadFile("planner.go")
	if err != nil {
		t.Fatalf("read planner.go: %v", err)
	}
	text := string(src)
	if strings.Contains(text, "不得产出 0 意图") {
		t.Error("planner.go still contains the v19 forced-heartbeat wording 不得产出 0 意图")
	}
	if !strings.Contains(text, "无新事实或预算用尽时可不派新意图") {
		t.Error("planner.go lost the v20 heartbeat wording allowing 0 intents")
	}
}

func TestWorkerPromptGoalAndBoundaryV20(t *testing.T) {
	got := workerSystem("", "", "/data", "/work", 0, "拿下管理员权限", "a.example.com、10.0.0.0/24")
	for _, want := range []string{
		"【本任务目标】拿下管理员权限",
		"【授权边界（硬）】a.example.com、10.0.0.0/24",
		"ARTEX_TASK_BOUNDARY_DENIED",
		"只做你领到的这一条意图",
		"record_fact(lead:true)",
		"动手验证/扩展侧枝",
		"为侧枝新建目标或扩大范围",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("worker prompt missing v20 phrase %q", want)
		}
	}
	if strings.Contains(got, "发散是好事") {
		t.Error("worker prompt still contains 发散是好事")
	}
	// No boundary → clear "unset" marker, never empty.
	plain := workerSystem("", "", "/data", "/work", 0, "g", "")
	if !strings.Contains(plain, "【授权边界（硬）】未设定（硬边界未生效）") {
		t.Errorf("worker prompt without boundary must state 未设定: %q", plain[:minInt(len(plain), 260)])
	}
}

func TestWorkerVarsGoalAndScopeRender(t *testing.T) {
	old := PromptOverride
	t.Cleanup(func() { PromptOverride = old })
	PromptOverride = func(string) (string, bool) { return "G={{.Goal}}|S={{.Scope}}", true }
	got := workerSystem("", "", "/d", "/w", 0, "目标X", "b.example.com")
	if !strings.Contains(got, "G=目标X|S=b.example.com") {
		t.Fatalf("WorkerVars Goal/Scope not rendered: %q", got)
	}
}

func TestGoalsPromptRequiresAcceptance(t *testing.T) {
	sys := goalsSystemPrompt("/data", true)
	for _, want := range []string{"acceptance", "EVERY goal MUST carry", "set_goals"} {
		if !strings.Contains(sys, want) {
			t.Errorf("goals prompt missing %q", want)
		}
	}
}

func TestGoalsResolvedForDone(t *testing.T) {
	mk := func(states ...string) []*db.Node {
		out := make([]*db.Node, len(states))
		for i, s := range states {
			out[i] = &db.Node{ID: int64(i + 1), Kind: db.KindGoal, State: s}
		}
		return out
	}
	cases := []struct {
		name string
		in   []*db.Node
		ok   bool
		met  int
	}{
		{"all met", mk("met", "met"), true, 2},
		{"met+superseded", mk("met", "superseded"), true, 1},
		{"only superseded", mk("superseded", "superseded"), false, 0},
		{"open remains", mk("met", "open"), false, 1},
		{"abandoned not counted", mk("met", "abandoned"), false, 1},
		{"empty", nil, false, 0},
	}
	for _, tc := range cases {
		ok, met := goalsResolvedForDone(tc.in)
		if ok != tc.ok || met != tc.met {
			t.Errorf("%s: got ok=%v met=%d want ok=%v met=%d", tc.name, ok, met, tc.ok, tc.met)
		}
	}
}

func TestIntentAnchorsEqualOrSubset(t *testing.T) {
	old := map[int64]bool{1: true, 2: true}
	if !intentAnchorsEqualOrSubset([]int64{1, 2}, old) {
		t.Error("equal anchors should match")
	}
	if !intentAnchorsEqualOrSubset([]int64{1}, old) {
		t.Error("subset anchors should match")
	}
	if intentAnchorsEqualOrSubset([]int64{1, 2, 3}, old) {
		t.Error("superset anchors must not be treated as duplicate")
	}
	if intentAnchorsEqualOrSubset(nil, old) {
		t.Error("empty new anchors vs non-empty existing must not match")
	}
	if !intentAnchorsEqualOrSubset(nil, map[int64]bool{}) {
		t.Error("empty vs empty should match")
	}
}

func TestBuildIntentBudget(t *testing.T) {
	goals := []*db.Node{{ID: 7, Kind: db.KindGoal}, {ID: 8, Kind: db.KindGoal}}
	counts := map[int64]db.GoalIntentCounts{
		7: {GoalID: 7, Total: 3, Open: 1, Running: 1, Done: 1},
		8: {GoalID: 8, Total: 9, Open: 0, Running: 0, Done: 9},
	}
	b := BuildIntentBudget(goals, counts, 24, 8)
	if b.Total != 24 || b.Used != 12 || b.Remaining != 12 || b.Exhausted() {
		t.Fatalf("budget totals wrong: %+v", b)
	}
	if len(b.PerGoal) != 2 || b.PerGoal[0].GoalID != 7 || b.PerGoal[0].Used != 3 || b.PerGoal[0].Remaining != 5 {
		t.Fatalf("per-goal wrong: %+v", b.PerGoal)
	}
	if b.PerGoal[1].Used != 9 || b.PerGoal[1].Remaining != 0 {
		t.Fatalf("per-goal exhaustion not clamped: %+v", b.PerGoal[1])
	}
	// total/per-goal 0 disables the cap.
	off := BuildIntentBudget(goals, counts, 0, 0)
	if off.Exhausted() || off.Remaining != 0 || off.PerGoal[0].Remaining != 0 {
		t.Fatalf("disabled budget should not claim remaining: %+v", off)
	}
	if !BuildIntentBudget(goals, counts, 12, 100).Exhausted() {
		t.Error("used==total must be exhausted")
	}
}

func TestPlannerToolsCannotWidenBoundary(t *testing.T) {
	ts := NewToolSet(nil, "")
	planner := ts.PlannerTools()
	main := ts.MainAgentTools()
	worker := ts.WorkerTools()
	has := func(list []string, name string) bool {
		for _, n := range list {
			if n == name {
				return true
			}
		}
		return false
	}
	pn := make([]string, 0, len(planner))
	for _, tool := range planner {
		pn = append(pn, tool.Name())
	}
	for _, forbidden := range []string{"add_task_scope", "add_company_scope", "supersede_goal"} {
		if has(pn, forbidden) {
			t.Errorf("planner tool set must not expose %q: %v", forbidden, pn)
		}
	}
	// Main agent keeps the human-only governance/widening tools.
	mn := make([]string, 0, len(main))
	for _, tool := range main {
		mn = append(mn, tool.Name())
	}
	for _, want := range []string{"add_task_scope", "supersede_goal", "set_goals", "add_intent"} {
		if !has(mn, want) {
			t.Errorf("main agent missing %q", want)
		}
	}
	for _, tool := range worker {
		if tool.Name() == "supersede_goal" || tool.Name() == "add_task_scope" {
			t.Errorf("worker must not expose %q", tool.Name())
		}
	}
}

func TestAddIntentSchemaGoalAndLeadAndAcceptance(t *testing.T) {
	ts := NewToolSet(nil, "")
	ai := ts.addIntent().InputSchema()
	raw, _ := json.Marshal(ai)
	if !strings.Contains(string(raw), `"goal_id"`) {
		t.Fatalf("add_intent schema missing goal_id: %s", raw)
	}
	sg := ts.setGoals().InputSchema()
	sraw, _ := json.Marshal(sg)
	if !strings.Contains(string(sraw), `"acceptance"`) {
		t.Fatalf("set_goals schema missing acceptance: %s", sraw)
	}
	rf := ts.recordFact().InputSchema()
	rraw, _ := json.Marshal(rf)
	if !strings.Contains(string(rraw), `"lead"`) {
		t.Fatalf("record_fact schema missing lead: %s", rraw)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
