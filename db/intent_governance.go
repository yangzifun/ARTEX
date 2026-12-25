package db

import (
	"fmt"
	"strings"
	"time"
)

// GoalIntentCounts is the per-goal intent rollup used by graph_overview
// (goals[].intents) and the task goals API.
type GoalIntentCounts struct {
	GoalID  int64 `json:"goal_id,omitempty"`
	Total   int   `json:"total"`
	Open    int   `json:"open"`
	Running int   `json:"running"`
	Done    int   `json:"done"` // 已结束（done/blocked/exhausted/stopped）
}

// IntentCountsByGoal groups this exploration's non-deleted intents by goal_id
// (0 = unanchored). v20: used for intent budget accounting, per-goal overview
// counts and dedup bookkeeping. Soft-deleted intents are excluded so an operator
// deleting an intent frees its budget slot.
func (s *ExplorationStore) IntentCountsByGoal() (map[int64]GoalIntentCounts, error) {
	rows, err := s.db.Query(`
SELECT COALESCE(goal_id,0),
       count(*),
       count(*) FILTER (WHERE state='open'),
       count(*) FILTER (WHERE state='running'),
       count(*) FILTER (WHERE state IN ('done','blocked','exhausted','stopped'))
FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state <> 'deleted'
GROUP BY COALESCE(goal_id,0)`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]GoalIntentCounts{}
	for rows.Next() {
		var c GoalIntentCounts
		if err := rows.Scan(&c.GoalID, &c.Total, &c.Open, &c.Running, &c.Done); err != nil {
			return nil, err
		}
		out[c.GoalID] = c
	}
	return out, rows.Err()
}

// CountIntentsWithoutGoal counts non-deleted intents not anchored to a goal.
// Should be 0 for tasks that have goals; > 0 flags legacy/anchor-drift data.
func (s *ExplorationStore) CountIntentsWithoutGoal() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' AND state <> 'deleted' AND goal_id IS NULL`, s.expID).Scan(&n)
	return n, err
}

// CountLeadFacts counts facts flagged as side-leads (payload.lead=true).
func (s *ExplorationStore) CountLeadFacts() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM exploration_nodes
WHERE exploration_id=$1 AND kind='fact' AND COALESCE(payload->>'lead','') IN ('true','1')`, s.expID).Scan(&n)
	return n, err
}

// AnchorsForNodes returns node_id → sorted asset ids for the given nodes.
func (s *ExplorationStore) AnchorsForNodes(ids []int64) (map[int64][]int64, error) {
	out := map[int64][]int64{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := s.db.Query(`SELECT node_id, asset_id FROM exploration_anchors
WHERE node_id = ANY($1::bigint[]) ORDER BY node_id, asset_id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var nid, aid int64
		if err := rows.Scan(&nid, &aid); err != nil {
			return nil, err
		}
		out[nid] = append(out[nid], aid)
	}
	return out, rows.Err()
}

// EvidenceSourceIntents returns the intent ids that yielded an evidence node
// (exploration_edges rel='yields'). Used by prove_goal structural validation.
func (s *ExplorationStore) EvidenceSourceIntents(evidenceID int64) ([]int64, error) {
	rows, err := s.db.Query(`SELECT src_id FROM exploration_edges
WHERE exploration_id=$1 AND dst_id=$2 AND rel='yields' ORDER BY src_id`, s.expID, evidenceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// IntentCompletedAt returns when an intent finished (falls back to created_at
// for legacy rows that never stamped completed_at). Used to decide whether a
// parent fact/finding was produced AFTER the intent ended ("new evidence").
func (s *ExplorationStore) IntentCompletedAt(id int64) (time.Time, error) {
	var ts time.Time
	err := s.db.QueryRow(`SELECT COALESCE(completed_at, created_at) FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='intent'`, id, s.expID).Scan(&ts)
	return ts, err
}

// SupersedeGoal marks an open goal as superseded (v20 human governance: 人工废弃
// 目标). The reason is kept in the payload for audit; a met/abandoned/superseded
// goal is rejected. Only the main agent / operator may call this.
func (s *ExplorationStore) SupersedeGoal(id int64, reason string) error {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return fmt.Errorf("废弃目标必须填写 reason（废弃理由）")
	}
	res, err := s.db.Exec(`UPDATE exploration_nodes
SET state='superseded',
    payload = payload || jsonb_build_object('superseded_reason', $3::text, 'superseded_at', to_char(now(), 'YYYY-MM-DD"T"HH24:MI:SSOF')),
    content_version=content_version+1
WHERE id=$1 AND exploration_id=$2 AND kind='goal' AND state='open'`, id, s.expID, reason)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		n2, _ := s.GetNode(id)
		if n2 == nil || n2.Kind != KindGoal {
			return fmt.Errorf("目标不存在")
		}
		return fmt.Errorf("目标 #%d 当前状态为 %s，只有 open 目标可以废弃", id, n2.State)
	}
	return nil
}
