package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// intentDedupeRecentDone is how many of the newest finished intents take part in
// the structural duplicate check ("recent done" window, matching the
// recent_done_intents overview window).
const intentDedupeRecentDone = 12

// intentAnchorsEqualOrSubset reports whether the new anchor set equals the
// existing intent's anchor set or is a subset of it. Empty anchors compare equal
// only to empty anchors. This is the machine-checkable "same direction" signal:
// same goal + (same or narrower) target assets.
func intentAnchorsEqualOrSubset(newAnchors []int64, oldAnchors map[int64]bool) bool {
	if len(newAnchors) == 0 {
		return len(oldAnchors) == 0
	}
	for _, id := range newAnchors {
		if !oldAnchors[id] {
			return false
		}
	}
	return true
}

// hasNewEvidence reports whether at least one parent fact/finding was produced
// AFTER the given intent finished (completed_at). Only such parents justify
// re-dispatching a direction that was already tried.
func (t *ToolSet) hasNewEvidenceAfterIntent(parents []int64, intentID int64, parentTimes map[int64]time.Time) (bool, error) {
	if len(parents) == 0 {
		return false, nil
	}
	completedAt, err := t.ts.IntentCompletedAt(intentID)
	if err != nil {
		return false, err
	}
	for _, pidv := range parents {
		tv, ok := parentTimes[pidv]
		if !ok {
			n, e := t.ts.GetNodeWithSources(pidv)
			if e != nil || n == nil {
				continue
			}
			tv = n.CreatedAt
			parentTimes[pidv] = tv
		}
		if !tv.IsZero() && tv.After(completedAt) {
			return true, nil
		}
	}
	return false, nil
}

// rejectDuplicateIntent applies v20 structural dedup: within the same task and
// goal, an existing open/running (or recently finished) intent with the same or
// a superset anchor set blocks a re-dispatch. A finished intent can be re-issued
// only when the caller supplies a parent fact/finding produced after that intent
// ended ("new evidence", machine-checked via node timestamps).
func (t *ToolSet) rejectDuplicateIntent(goalID int64, anchors, parents []int64) error {
	all, err := t.ts.ListByKind(db.KindIntent, 1000) // newest first
	if err != nil || len(all) == 0 {
		return nil
	}
	cands := make([]*db.Node, 0, intentDedupeRecentDone+8)
	doneSeen := 0
	for _, n := range all {
		switch n.State {
		case "open", "running", "paused":
			cands = append(cands, n)
		case "done", "blocked", "exhausted", "stopped":
			if doneSeen < intentDedupeRecentDone {
				cands = append(cands, n)
				doneSeen++
			}
		}
	}
	// Only intents under the SAME goal are structural duplicates.
	cands = filterIntentsByGoal(cands, goalID)
	if len(cands) == 0 {
		return nil
	}
	ids := make([]int64, len(cands))
	for i, n := range cands {
		ids[i] = n.ID
	}
	anchorsByNode, _ := t.ts.AnchorsForNodes(ids)
	parentTimes := map[int64]time.Time{}
	var blocked *db.Node
	var blockedAt string
	for _, c := range cands {
		oldSet := map[int64]bool{}
		for _, a := range anchorsByNode[c.ID] {
			oldSet[a] = true
		}
		if !intentAnchorsEqualOrSubset(anchors, oldSet) {
			continue
		}
		if c.State == "open" || c.State == "running" || c.State == "paused" {
			return fmt.Errorf("与已有意图 #%d 重复（同 goal #%d、锚点相同或为子集，该意图状态 %s，尚未结束）。请勿重复派发；等待它产出新事实后再评估。", c.ID, goalID, c.State)
		}
		fresh, e := t.hasNewEvidenceAfterIntent(parents, c.ID, parentTimes)
		if e != nil {
			continue // best-effort: a lookup failure must not block legitimate work
		}
		if fresh {
			continue
		}
		if blocked == nil {
			blocked = c
			if at, e2 := t.ts.IntentCompletedAt(c.ID); e2 == nil {
				blockedAt = at.Format("2006-01-02 15:04:05")
			}
		}
	}
	if blocked != nil {
		return fmt.Errorf("与已有意图 #%d 重复（同 goal #%d、锚点相同或为子集，状态 %s，结束于 %s）。仅当你能带上该意图结束之后新产出的 fact/finding 作为 parent_ids 时才允许重派（机器判定：parent 节点创建时间须晚于该意图结束时间）。",
			blocked.ID, goalID, blocked.State, blockedAt)
	}
	return nil
}

func filterIntentsByGoal(in []*db.Node, goalID int64) []*db.Node {
	out := make([]*db.Node, 0, len(in))
	for _, n := range in {
		if n.GoalID == goalID {
			out = append(out, n)
		}
	}
	return out
}

// checkIntentBudget enforces the v20 intent budget (total and per-goal). 0
// disables the corresponding cap. Errors carry the operator decision hint.
func (t *ToolSet) checkIntentBudget(goalID int64) error {
	total := intentBudgetTotal()
	perGoal := intentBudgetPerGoal()
	if total <= 0 && perGoal <= 0 {
		return nil
	}
	counts, err := t.ts.IntentCountsByGoal()
	if err != nil {
		return nil // budget accounting must never block on a read error
	}
	used := 0
	for _, c := range counts {
		used += c.Total
	}
	if total > 0 && used >= total {
		return fmt.Errorf("本任务意图预算已用尽（%d/%d）。请汇总现状；如需继续，由操作员决定：继续（提高 task_intent_budget_default）/ 加预算 / 结束。", used, total)
	}
	if goalID > 0 && perGoal > 0 {
		if gu := counts[goalID].Total; gu >= perGoal {
			return fmt.Errorf("目标 #%d 的意图预算已用尽（%d/%d）。请转向其它 open 目标，或由操作员提高 task_intent_budget_per_goal；预算用尽时请汇总现状并交操作员决定（继续/加预算/结束）。", goalID, gu, perGoal)
		}
	}
	return nil
}

// intentGoalBrief lists goals for actionable validation errors.
func intentGoalBrief(goals []*db.Node) string {
	const maxShown = 6
	parts := make([]string, 0, maxShown+1)
	for i, g := range goals {
		if i >= maxShown {
			parts = append(parts, "…")
			break
		}
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(g.Payload, &p)
		txt := []rune(strings.TrimSpace(p.Text))
		if len(txt) > 40 {
			txt = append(txt[:40], '…')
		}
		parts = append(parts, fmt.Sprintf("#%d(%s) %s", g.ID, g.State, string(txt)))
	}
	return strings.Join(parts, "；")
}
