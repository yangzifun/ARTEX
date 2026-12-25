package agent

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// ---- task boundary view (v20) ------------------------------------------------

// TaskBoundarySnapshot is the human/machine-readable view of ONE task's
// authorization boundary. It is shared by the guard resolver (server), the
// planner/worker prompts (graph_overview), and the task DTO/UI.
//
// Status:
//   - "enforced": there are matchable domain/IP/CIDR boundary entries → the
//     task-level hard guard + egress check are active for this task.
//   - "unset": the guard is on, but no enforceable boundary entry exists
//     (legacy tasks). Only a warning is shown; nothing is blocked (legacy).
//   - "off": the guard switch (task_boundary_guard / env) is off.
type TaskBoundarySnapshot struct {
	Status  string   `json:"status"`
	Summary string   `json:"summary"`
	Entries []string `json:"entries"`
	Notes   []string `json:"notes,omitempty"` // icp/keyword: display-only, never hard-matched
	Total   int      `json:"total"`
}

// Enforced reports whether the hard boundary is active for this task.
func (s TaskBoundarySnapshot) Enforced() bool { return s.Status == "enforced" }

func sortedStringSet(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func summarizeBoundary(entries, notes []string) string {
	all := make([]string, 0, len(entries)+len(notes))
	all = append(all, entries...)
	all = append(all, notes...)
	const maxShown = 6
	if len(all) <= maxShown {
		return strings.Join(all, "、")
	}
	return fmt.Sprintf("%s 等 %d 项", strings.Join(all[:maxShown], "、"), len(all))
}

// BuildTaskBoundary reads a task's task_scope rows with boundary=true and builds
// its authorization-boundary snapshot. Only domain/IP/CIDR entries are matchable;
// icp/keyword rows are kept as display-only notes (they cannot be hard-matched
// against arbitrary tool input). company rows expand to the company's scope
// domain/IP/CIDR rules. A boundary with only notes is NOT enforced (fail-open,
// matching the documented icp/keyword limitation).
func BuildTaskBoundary(as *db.AssetStore, taskID int64) TaskBoundarySnapshot {
	out := TaskBoundarySnapshot{Status: "unset", Entries: []string{}, Notes: []string{}}
	if !guard.TaskBoundaryEnabled() {
		out.Status = "off"
		out.Summary = "目标边界硬闸已关闭（task_boundary_guard=false / ARTEX_TASK_BOUNDARY_GUARD=0）"
		return out
	}
	if as == nil || taskID <= 0 {
		out.Summary = "未设定目标边界（硬边界未生效）"
		return out
	}
	rows, err := as.ListTaskScope(taskID)
	if err != nil {
		out.Summary = "未设定目标边界（边界读取失败，硬边界未生效）"
		return out
	}
	entrySet := map[string]struct{}{}
	noteSet := map[string]struct{}{}
	for _, r := range rows {
		if !r.Boundary {
			continue
		}
		switch r.Kind {
		case "root_domain", "subdomain":
			if d := strings.ToLower(strings.TrimSpace(r.Domain)); d != "" {
				entrySet[d] = struct{}{}
			}
		case "ip", "cidr":
			if n := strings.TrimSpace(r.Net); n != "" {
				entrySet[n] = struct{}{}
			}
		case "company":
			if r.CompanyID == nil || as.Companies() == nil {
				continue
			}
			rules, err := as.Companies().GetScope(*r.CompanyID)
			if err != nil {
				continue
			}
			for _, rule := range rules {
				switch rule.Kind {
				case "domain":
					if d := strings.ToLower(strings.TrimSpace(rule.Domain)); d != "" {
						entrySet[d] = struct{}{}
					}
				case "ip", "cidr":
					if n := strings.TrimSpace(rule.Net); n != "" {
						entrySet[n] = struct{}{}
					}
				case "icp":
					if v := strings.TrimSpace(rule.Value); v != "" {
						noteSet["ICP:"+v] = struct{}{}
					}
				case "keyword":
					if v := strings.TrimSpace(rule.Value); v != "" {
						noteSet["关键词:"+v] = struct{}{}
					}
				}
			}
		case "icp":
			if v := strings.TrimSpace(r.Value); v != "" {
				noteSet["ICP:"+v] = struct{}{}
			}
		case "keyword":
			if v := strings.TrimSpace(r.Value); v != "" {
				noteSet["关键词:"+v] = struct{}{}
			}
		}
	}
	out.Entries = sortedStringSet(entrySet)
	out.Notes = sortedStringSet(noteSet)
	out.Total = len(out.Entries) + len(out.Notes)
	if len(out.Entries) == 0 {
		if len(out.Notes) > 0 {
			out.Summary = "边界仅有 ICP/关键词（无法硬匹配，硬闸未生效）：" + strings.Join(out.Notes, "、")
			return out
		}
		out.Summary = "未设定目标边界（硬边界未生效）"
		return out
	}
	out.Status = "enforced"
	out.Summary = summarizeBoundary(out.Entries, out.Notes)
	return out
}

// ---- intent budget (v20) -----------------------------------------------------

const (
	defaultIntentBudgetTotal   = 24
	defaultIntentBudgetPerGoal = 8
)

// TaskIntentBudgetDefault / TaskIntentBudgetPerGoal are wired by the server to
// the persisted settings + env overrides (0 = disabled). nil → built-in default
// (24 / 8). Read per call so settings changes take effect without rebuilding.
var (
	TaskIntentBudgetDefault func() int
	TaskIntentBudgetPerGoal func() int
	// TaskBoundaryDenials returns the in-memory boundary-denial count for a task
	// (wired by the server from the task Guard audit ring); nil → 0.
	TaskBoundaryDenials func(taskID int64) int
)

func intentBudgetTotal() int {
	if TaskIntentBudgetDefault != nil {
		if n := TaskIntentBudgetDefault(); n >= 0 {
			return n
		}
	}
	return defaultIntentBudgetTotal
}

func intentBudgetPerGoal() int {
	if TaskIntentBudgetPerGoal != nil {
		if n := TaskIntentBudgetPerGoal(); n >= 0 {
			return n
		}
	}
	return defaultIntentBudgetPerGoal
}

// GoalIntentBudget is one goal's budget usage in the intent_budget snapshot.
type GoalIntentBudget struct {
	GoalID    int64 `json:"goal_id"`
	Used      int   `json:"used"`
	Remaining int   `json:"remaining"`
}

// IntentBudgetSnapshot is the machine-readable budget injected into
// graph_overview and (as a struct) task DTOs. total/per-goal 0 = limit disabled
// (remaining is then 0; the planner prompt explains that 0 disables the cap).
type IntentBudgetSnapshot struct {
	Total     int                `json:"total"`
	Used      int                `json:"used"`
	Remaining int                `json:"remaining"`
	PerGoal   []GoalIntentBudget `json:"per_goal"`
}

// Exhausted reports whether the task-level total budget has been used up.
func (b IntentBudgetSnapshot) Exhausted() bool { return b.Total > 0 && b.Used >= b.Total }

// BuildIntentBudget builds the budget snapshot from per-goal intent counts. It
// lists every goal (open/met/...); remaining is clamped at 0.
func BuildIntentBudget(goals []*db.Node, counts map[int64]db.GoalIntentCounts, total, perGoal int) IntentBudgetSnapshot {
	out := IntentBudgetSnapshot{Total: total, PerGoal: make([]GoalIntentBudget, 0, len(goals))}
	used := 0
	for _, c := range counts {
		used += c.Total
	}
	out.Used = used
	if total > 0 {
		out.Remaining = total - used
		if out.Remaining < 0 {
			out.Remaining = 0
		}
	}
	for _, g := range goals {
		var u int
		if c, ok := counts[g.ID]; ok {
			u = c.Total
		}
		rem := 0
		if perGoal > 0 {
			rem = perGoal - u
			if rem < 0 {
				rem = 0
			}
		}
		out.PerGoal = append(out.PerGoal, GoalIntentBudget{GoalID: g.ID, Used: u, Remaining: rem})
	}
	return out
}

// IntentBudgetExhaustedFor reports whether a task has no usable intent budget
// left: the total budget is used up, or every open goal has already reached the
// per-goal cap. Used by the engine to pause the task when no active intent
// remains, so further wakes do not call the planner in a loop.
func IntentBudgetExhaustedFor(ts *db.ExplorationStore) bool {
	if ts == nil {
		return false
	}
	total := intentBudgetTotal()
	perGoal := intentBudgetPerGoal()
	if total <= 0 && perGoal <= 0 {
		return false
	}
	counts, err := ts.IntentCountsByGoal()
	if err != nil {
		return false
	}
	used := 0
	for _, c := range counts {
		used += c.Total
	}
	if total > 0 && used >= total {
		return true
	}
	if perGoal > 0 {
		goals, gerr := ts.ListByKind(db.KindGoal, 1000)
		if gerr == nil && len(goals) > 0 {
			hasOpen, hasRoom := false, false
			for _, g := range goals {
				if g.State != "open" {
					continue
				}
				hasOpen = true
				if counts[g.ID].Total < perGoal {
					hasRoom = true
					break
				}
			}
			if hasOpen && !hasRoom {
				return true
			}
		}
	}
	return false
}

// planAnnotationForGoal returns a stable one-line annotation surfacing v20 goal
// fields in compact forms (acceptance/source/fallback).
func goalPayloadExtras(payload map[string]any) map[string]any {
	out := map[string]any{}
	if a, ok := payload["acceptance"].(string); ok && strings.TrimSpace(a) != "" {
		out["acceptance"] = a
	}
	if s, ok := payload["source"].(string); ok && s != "" {
		out["source"] = s
	}
	if f, ok := payload["fallback"].(bool); ok && f {
		out["fallback"] = true
	}
	return out
}

// goalsResolvedForDone implements the v20 auto-done rule: every goal is in
// {met, superseded} and at least one goal is met. Empty goal lists are NOT done
// (goalless tasks have their own completion path).
func goalsResolvedForDone(goals []*db.Node) (ok bool, met int) {
	if len(goals) == 0 {
		return false, 0
	}
	for _, g := range goals {
		switch g.State {
		case "met":
			met++
		case "superseded":
			// 人工废弃的目标不计入未完成
		default:
			return false, met
		}
	}
	return met > 0, met
}

// GoalsResolvedForDone is the exported form used by server goal APIs.
func GoalsResolvedForDone(goals []*db.Node) (bool, int) { return goalsResolvedForDone(goals) }
