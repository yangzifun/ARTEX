package server

import (
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// applyTaskGovernanceDTO fills the additive v20 observability fields on a task
// DTO: boundary status/summary/entries, boundary denial count, intent-budget
// snapshot, intents total / without goal, lead-fact count. All best-effort —
// a lookup failure leaves the zero values and never breaks the task response.
func (s *Server) applyTaskGovernanceDTO(dto *TaskDTO, t *Task) {
	if dto == nil || t == nil {
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	if taskID <= 0 {
		return
	}
	if snap, _, _ := s.taskBoundaryFor(taskID); true {
		dto.BoundaryStatus = snap.Status
		dto.BoundarySummary = snap.Summary
		entries := make([]string, 0, len(snap.Entries)+len(snap.Notes))
		entries = append(entries, snap.Entries...)
		entries = append(entries, snap.Notes...)
		dto.BoundaryEntries = entries
	}
	if t.Guard != nil {
		dto.BoundaryDenials = t.Guard.BoundaryDenialCount()
	}
	if t.Store == nil {
		return
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 1000)
	if err != nil {
		goals = nil
	}
	counts, err := t.Store.IntentCountsByGoal()
	if err != nil {
		counts = map[int64]db.GoalIntentCounts{}
	}
	b := agent.BuildIntentBudget(goals, counts, s.taskIntentBudgetDefault(), s.taskIntentBudgetPerGoal())
	dto.IntentBudget = &IntentBudgetDTO{Total: b.Total, Used: b.Used, Remaining: b.Remaining, PerGoal: make([]GoalIntentBudgetDTO, 0, len(b.PerGoal))}
	for _, pg := range b.PerGoal {
		dto.IntentBudget.PerGoal = append(dto.IntentBudget.PerGoal, GoalIntentBudgetDTO{GoalID: pg.GoalID, Used: pg.Used, Remaining: pg.Remaining})
	}
	total := 0
	for _, c := range counts {
		total += c.Total
	}
	dto.IntentsTotal = total
	dto.BudgetRemaining = b.Remaining
	if n, e := t.Store.CountIntentsWithoutGoal(); e == nil {
		dto.IntentsWithoutGoal = n
	}
	if n, e := t.Store.CountLeadFacts(); e == nil {
		dto.LeadFacts = n
	}
}
