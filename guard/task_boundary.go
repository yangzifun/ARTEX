// Package guard — v20 task-level target boundary hard gate.
//
// The global target policy (guard.CheckTool) enforces the VulnHub *project*
// authorization. The task boundary is narrower: it is the authorization edge of
// ONE task (task_scope rows with boundary=true). When a task boundary is installed,
// every target-bearing tool call must be inside BOTH the task boundary and the
// global project policy (intersection). A boundary violation is blocked locally
// with ARTEX_TASK_BOUNDARY_DENIED before any request leaves the host.
//
// The resolver is injected by the server (server/task_boundary.go) so this package
// never imports agent/db (no import cycle): the server closure reads the current
// run's TaskID from agent.RunInfoFrom(ctx) and returns a *TargetPolicy built from
// the task's boundary rows. A nil/false resolver means "no task boundary defined"
// → legacy behaviour (only the global project check applies).
package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// TaskBoundaryDeniedCode is the stable code embedded in the model-facing block
// message for a target outside the task's goal boundary.
const TaskBoundaryDeniedCode = "ARTEX_TASK_BOUNDARY_DENIED"

// TaskBoundaryGuardEnabled reports whether the task-level hard boundary is on
// (setting task_boundary_guard / env ARTEX_TASK_BOUNDARY_GUARD). nil = enabled.
var TaskBoundaryGuardEnabled func() bool

// TaskBoundaryResolver resolves the current run's task boundary policy. Installed
// by the server at startup. Returns (nil, false) when there is no task context
// or the task has no enforceable boundary row → legacy behaviour.
var TaskBoundaryResolver func(ctx context.Context) (*TargetPolicy, bool)

// TaskBoundaryEnabled reports whether the task boundary gate is active.
func TaskBoundaryEnabled() bool {
	return TaskBoundaryGuardEnabled == nil || TaskBoundaryGuardEnabled()
}

// CheckTaskBoundary evaluates a tool call against a task boundary policy. It
// reuses the same textual target extraction as the project guard so the two
// layers agree on what a call intends to reach. A nil policy allows.
func CheckTaskBoundary(policy *TargetPolicy, toolName string, input json.RawMessage) Decision {
	if policy == nil {
		return Decision{Allowed: true}
	}
	d := policy.CheckTool(toolName, input)
	if d.Allowed {
		return d
	}
	d.Code = TaskBoundaryDeniedCode
	d.Reason = "target outside task goal boundary: " + strings.Join(d.Blocked, ", ")
	d.Message = taskBoundaryDeniedMessage(d.Blocked, d.Targets, policy)
	return d
}

// EntryList returns the normalized, sorted allow-list entries of this policy
// (domains, wildcards, IPs, CIDRs). Used for the boundary summary shown to
// operators/planners and in denial messages.
func (p *TargetPolicy) EntryList() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.domains)+len(p.wildcards)+len(p.ips)+len(p.prefixes))
	for d := range p.domains {
		out = append(out, d)
	}
	for w := range p.wildcards {
		out = append(out, "*."+w)
	}
	for ip := range p.ips {
		out = append(out, ip.String())
	}
	for _, pref := range p.prefixes {
		out = append(out, pref.String())
	}
	sort.Strings(out)
	return out
}

// allowedBrief renders the allow-list for the denial message (capped).
func (p *TargetPolicy) allowedBrief() string {
	entries := p.EntryList()
	if len(entries) == 0 {
		return "（边界清单为空，请操作员在任务页确认目标范围）"
	}
	const maxShown = 8
	if len(entries) <= maxShown {
		return strings.Join(entries, "、")
	}
	return fmt.Sprintf("%s 等 %d 项", strings.Join(entries[:maxShown], "、"), len(entries))
}

func taskBoundaryDeniedMessage(blocked, all []string, policy *TargetPolicy) string {
	shown := blocked
	const maxShown = 8
	suffix := ""
	if len(shown) > maxShown {
		shown = shown[:maxShown]
		suffix = " 等"
	}
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截（" + TaskBoundaryDeniedCode + "）。" +
		"目标不在本任务目标边界内：" + strings.Join(shown, ", ") + suffix +
		"（本次调用识别到的目标：" + strings.Join(all, ", ") + "）。" +
		"本任务只允许：" + policy.allowedBrief() + "。" +
		"这是任务目标边界治理决策（task boundary decision），不是目标侧防御。" +
		"此操作被禁止，请勿绕过或改写目标继续尝试。" +
		"如需扩大范围，请操作员在任务页确认后添加（人工动作，可审计）。"
}

// checkTaskBoundaryForRun runs the task-boundary gate for one tool call, returning
// (decision, enforced). enforced=false means no boundary is installed for this run
// (no task context, task has no boundary rows, or the guard flag is off) → the
// caller falls through to the legacy project check.
func checkTaskBoundaryForRun(ctx context.Context, toolName string, input json.RawMessage) (Decision, bool) {
	if !TaskBoundaryEnabled() || TaskBoundaryResolver == nil {
		return Decision{}, false
	}
	policy, ok := TaskBoundaryResolver(ctx)
	if !ok || policy == nil {
		return Decision{}, false
	}
	return CheckTaskBoundary(policy, toolName, input), true
}

// BoundaryDenialCount counts task-boundary blocks recorded in this guard's audit
// ring (tool + reason + command are retained by the normal audit entry).
func (g *Guard) BoundaryDenialCount() int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, e := range g.audit {
		if e.Action == "block" && strings.Contains(e.Reason, TaskBoundaryDeniedCode) {
			n++
		}
	}
	return n
}
