package db

import (
	"strings"
	"testing"
)

// TestTaskScopeBoundaryBackfillAndSchemaIdempotent verifies the v20 schema
// additions on a live database: source CHECK accepts the new labels, the
// one-time backfill promotes legacy manual/company/agent rows (not auto), a
// second startup does not re-promote newly written agent rows, and goal
// superseded + exploration_nodes.goal_id are accepted.
func TestTaskScopeBoundaryBackfillAndSchemaIdempotent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("boundary migration", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	// Legacy rows (before v20) look like boundary=false with these sources.
	for _, src := range []string{"manual", "company", "agent", "auto", "goals", "human", "planner"} {
		if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, boundary) VALUES ($1,'subdomain',$2,$3,false)`,
			task.ID, src+".migrate.example.com", src); err != nil {
			t.Fatalf("insert source=%s: %v", src, err)
		}
	}
	// Simulate a pre-backfill database: clear the one-time flag, then re-run
	// the full idempotent startup schema.
	if _, err := d.Exec(`DELETE FROM settings WHERE key='task_boundary_backfill_v1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("re-apply schema: %v", err)
	}
	getBoundary := func(domain string) bool {
		t.Helper()
		var b bool
		if err := d.QueryRow(`SELECT boundary FROM task_scope WHERE task_id=$1 AND domain=$2`, task.ID, domain).Scan(&b); err != nil {
			t.Fatalf("read %s: %v", domain, err)
		}
		return b
	}
	for _, src := range []string{"manual", "company", "agent"} {
		if !getBoundary(src + ".migrate.example.com") {
			t.Errorf("backfill must promote legacy source=%s to boundary=true", src)
		}
	}
	if getBoundary("auto.migrate.example.com") {
		t.Error("auto must stay boundary=false after backfill")
	}
	for _, src := range []string{"goals", "human", "planner"} {
		if getBoundary(src + ".migrate.example.com") {
			t.Errorf("new-source rows written boundary=false must not be promoted by the legacy backfill (%s)", src)
		}
	}

	// One-time flag: a NEW agent row written boundary=false after the backfill
	// must NOT become boundary=true on the next startup.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, boundary) VALUES ($1,'subdomain','new-agent.example.com','agent',false)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(schemaSQL); err != nil {
		t.Fatalf("re-apply schema (2nd): %v", err)
	}
	if getBoundary("new-agent.example.com") {
		t.Error("second startup re-ran the legacy backfill and promoted a new agent row")
	}

	// The new source CHECK must reject unknown labels and accept all v20 labels.
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES ($1,'subdomain','bogus.example.com','bogus')`, task.ID); err == nil {
		t.Error("source CHECK did not reject unknown source 'bogus'")
	}

	// goal superseded state + goal_id column.
	expID, err := d.CreateExploration("v20 schema", "goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)
	g, err := es.AddGoal(map[string]any{"text": "schema goal", "acceptance": "a"}, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SupersedeGoal(g, "no longer applicable"); err != nil {
		t.Fatalf("goal superseded not accepted by ck_node_state: %v", err)
	}
	n, _ := es.GetNode(g)
	if n == nil || n.State != "superseded" {
		t.Fatalf("goal state = %v, want superseded", n)
	}
	if !strings.Contains(string(n.Payload), "superseded_reason") {
		t.Errorf("superseded reason missing from payload: %s", n.Payload)
	}

	intent, err := es.AddIntent(map[string]any{"summary": "anchored", "goal_id": g}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	in, _ := es.GetNode(intent)
	if in == nil || in.GoalID != g {
		t.Fatalf("intent goal_id = %v, want %d", in, g)
	}
	if _, err := es.AddIntent(map[string]any{"summary": "no goal"}, 5, nil, "planner"); err != nil {
		t.Fatalf("goalless intent insert failed: %v", err)
	}
}
