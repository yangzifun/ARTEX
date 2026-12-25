package server

import (
	"context"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

// v20 task-level goal alignment settings. Precedence: env > persisted setting >
// built-in default. All are read per call so changes take effect immediately
// (the guard resolver cache is only 3 seconds).
const (
	settingTaskBoundaryGuard       = "task_boundary_guard"
	settingTaskIntentBudgetDefault = "task_intent_budget_default"
	settingTaskIntentBudgetPerGoal = "task_intent_budget_per_goal"

	envTaskBoundaryGuard       = "ARTEX_TASK_BOUNDARY_GUARD"
	envTaskIntentBudgetDefault = "ARTEX_TASK_INTENT_BUDGET_DEFAULT"
	envTaskIntentBudgetPerGoal = "ARTEX_TASK_INTENT_BUDGET_PER_GOAL"

	defaultTaskIntentBudgetDefault = 24
	defaultTaskIntentBudgetPerGoal = 8

	taskBoundaryCacheTTL = 3 * time.Second
)

type cachedTaskBoundary struct {
	snap   agent.TaskBoundarySnapshot
	policy *guard.TargetPolicy
	at     time.Time
}

// taskBoundaryCache holds taskID → resolved boundary snapshot/policy for 3s
// (mirrors taskEgressRulesCache). Empty boundaries are cached too, but the
// resolver is only consulted when the flag is on and a task is known.
var taskBoundaryCache sync.Map

// taskBoundaryUnsetLogged ensures the "boundary unset → task-level guard inactive"
// line is logged once per task instead of on every tool call.
var taskBoundaryUnsetLogged sync.Map

func invalidateTaskBoundaryCache(taskID int64) {
	if taskID > 0 {
		taskBoundaryCache.Delete(taskID)
	}
}

func invalidateAllTaskBoundaryCache() {
	taskBoundaryCache.Range(func(k, _ any) bool {
		taskBoundaryCache.Delete(k)
		return true
	})
}

// envParseBool reads a boolean env override. ok=false when unset/invalid.
func envParseBool(name string) (value, ok bool) {
	raw := strings.TrimSpace(strings.ToLower(os.Getenv(name)))
	if raw == "" {
		return false, false
	}
	switch raw {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	}
	return false, false
}

// envParseNonNegInt reads a non-negative integer env override.
func envParseNonNegInt(name string) (int, bool) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0, false
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		log.Printf("[task-boundary] invalid %s=%q; ignoring", name, raw)
		return 0, false
	}
	return n, true
}

// taskBoundaryGuardEnabled resolves the task_boundary_guard switch. env
// ARTEX_TASK_BOUNDARY_GUARD=0 turns it off; otherwise the setting (default true).
func (s *Server) taskBoundaryGuardEnabled() bool {
	if v, ok := envParseBool(envTaskBoundaryGuard); ok {
		return v
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		return s.m.pg.GetBool(settingTaskBoundaryGuard, true)
	}
	return true
}

// taskIntentBudgetDefault resolves the per-task total intent budget (0=off).
func (s *Server) taskIntentBudgetDefault() int {
	if n, ok := envParseNonNegInt(envTaskIntentBudgetDefault); ok {
		return n
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if raw, ok, err := s.m.pg.GetSetting(settingTaskIntentBudgetDefault); err == nil && ok {
			if n, e := strconv.Atoi(strings.TrimSpace(raw)); e == nil && n >= 0 {
				return n
			}
		}
	}
	return defaultTaskIntentBudgetDefault
}

// taskIntentBudgetPerGoal resolves the per-goal intent budget (0=off).
func (s *Server) taskIntentBudgetPerGoal() int {
	if n, ok := envParseNonNegInt(envTaskIntentBudgetPerGoal); ok {
		return n
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if raw, ok, err := s.m.pg.GetSetting(settingTaskIntentBudgetPerGoal); err == nil && ok {
			if n, e := strconv.Atoi(strings.TrimSpace(raw)); e == nil && n >= 0 {
				return n
			}
		}
	}
	return defaultTaskIntentBudgetPerGoal
}

// taskBoundaryFor resolves (with 3s caching) one task's boundary snapshot and its
// guard policy. policy is non-nil only when the boundary is enforceable
// (status=enforced and at least one matchable entry).
func (s *Server) taskBoundaryFor(taskID int64) (agent.TaskBoundarySnapshot, *guard.TargetPolicy, bool) {
	if taskID <= 0 {
		return agent.TaskBoundarySnapshot{Status: "unset"}, nil, false
	}
	if v, ok := taskBoundaryCache.Load(taskID); ok {
		if c, ok2 := v.(cachedTaskBoundary); ok2 && time.Since(c.at) < taskBoundaryCacheTTL {
			return c.snap, c.policy, c.policy != nil
		}
	}
	var as *db.AssetStore
	if s != nil && s.m != nil {
		as = s.m.Assets()
	}
	snap := agent.BuildTaskBoundary(as, taskID)
	var policy *guard.TargetPolicy
	if snap.Enforced() && len(snap.Entries) > 0 {
		policy = guard.NewTargetPolicy(snap.Entries)
	}
	taskBoundaryCache.Store(taskID, cachedTaskBoundary{snap: snap, policy: policy, at: time.Now()})
	if snap.Status == "unset" {
		if _, seen := taskBoundaryUnsetLogged.LoadOrStore(taskID, struct{}{}); !seen {
			log.Printf("[task-boundary] task=%d boundary unset → task-level guard inactive", taskID)
		}
	}
	return snap, policy, policy != nil
}

// resolveTaskBoundary is the guard.TaskBoundaryResolver closure. The task id
// comes from the current run's RunInfo (attached by planner/worker/mainagent),
// so the guard package never needs to import agent/db.
func (s *Server) resolveTaskBoundary(ctx context.Context) (*guard.TargetPolicy, bool) {
	if s == nil {
		return nil, false
	}
	taskID := agent.RunInfoFrom(ctx).TaskID
	if taskID <= 0 {
		return nil, false
	}
	_, policy, ok := s.taskBoundaryFor(taskID)
	return policy, ok
}

// installTaskBoundaryGuard wires the process-level guard/agent hooks. Called from
// New unconditionally — the task boundary must work even when vulnhub.scopeGuard
// is false (the current deployment reality) and irrespective of VulnHub config.
func (s *Server) installTaskBoundaryGuard() {
	guard.TaskBoundaryGuardEnabled = func() bool { return s.taskBoundaryGuardEnabled() }
	guard.TaskBoundaryResolver = s.resolveTaskBoundary
	agent.TaskIntentBudgetDefault = s.taskIntentBudgetDefault
	agent.TaskIntentBudgetPerGoal = s.taskIntentBudgetPerGoal
	agent.TaskBoundaryDenials = func(taskID int64) int {
		if s == nil || s.m == nil || taskID <= 0 {
			return 0
		}
		t, ok := s.m.Task(strconv.FormatInt(taskID, 10))
		if !ok || t == nil || t.Guard == nil {
			return 0
		}
		return t.Guard.BoundaryDenialCount()
	}
}

// pauseTaskIntentBudgetExhausted persists the v20 automatic pause: the intent
// budget is used up and no open/running intent remains, so the engine parks the
// task with pause_reason=intent_budget_exhausted (shown in the UI banner, with
// "continue / raise budget / end" as the operator decision). Reusing the normal
// pause path keeps resume semantics: an operator raising the budget then resumes
// the task via the usual control endpoint.
func (e *Engine) pauseTaskIntentBudgetExhausted(t *Task) {
	if e == nil || t == nil || e.IsDeleting(t.ID) || e.IsPaused(t.ID) || isTerminalStatus(e.taskStatus(t)) {
		return
	}
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)
	e.Pause(t.ID, agent.AbortPausedByIntentBudget)
	if err := e.m.ApplyTaskPauseOriginReason(t.ID, "intent_budget_exhausted", false); err != nil {
		log.Printf("[intent-budget] task %s pause failed: %v", t.ID, err)
		// 竞态下若数据库已是 paused（例如用户刚暂停）就不要误恢复 engine barrier。
		if !t.lifecycleSnapshot().Paused {
			e.Resume(t)
		}
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: "意图预算已用尽，任务已暂停。人工决定：继续（提高 task_intent_budget_default 后恢复）/ 加预算 / 结束任务。"})
	log.Printf("[intent-budget] task %s paused: intent_budget_exhausted", t.ID)
}
