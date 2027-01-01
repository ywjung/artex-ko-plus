package agent

import (
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A worker writes its 'result' row last. A long run has more rows than one
// list page, so the conclusion must not be looked for in the oldest page only.
func TestWorkerConclusionReadFromNewestResult(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() }) // after what the test cleans up
	expID, err := d.CreateExploration("long worker run", "read the conclusion")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	store := d.Exploration(expID)
	tools := NewToolSet(store, "planner")
	toolOutput := func(intent int64) string {
		t.Helper()
		out := callReadJSON(t, tools.getWorkerOutput(), fmt.Sprintf(`{"intent_id":%d}`, intent)).(map[string]any)
		text, _ := out["final_text"].(string)
		return text
	}
	add := func(intent int64, kind, detail string) {
		t.Helper()
		if _, err := store.AppendActivity(db.Activity{NodeID: &intent, Worker: "work#1", Kind: kind, Summary: kind, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}

	long, err := store.AddIntent(map[string]any{"summary": "long work"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	add(long, "text", "opening remark")
	add(long, "result", "conclusion of the first run")
	if _, err := d.Exec(`INSERT INTO activity(exploration_id,node_id,worker,kind,summary)
		SELECT $1,$2,'work#1','tool_use','step' FROM generate_series(1,1005)`, expID, long); err != nil {
		t.Fatal(err)
	}
	add(long, "text", "closing remark")
	add(long, "result", "conclusion of the rerun")
	if got := workerOutput(store, long); got != "conclusion of the rerun" {
		t.Errorf("planner was given %q, want the newest result", got)
	}
	if got := toolOutput(long); got != "conclusion of the rerun" {
		t.Errorf("get_worker_output returned %q, want the newest result", got)
	}

	// Without a result row the fallbacks stay as they were: the planner's
	// trigger context takes the first text, the tool the last one.
	stopped, err := store.AddIntent(map[string]any{"summary": "stopped work"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	add(stopped, "text", "first remark")
	add(stopped, "tool_use", "")
	add(stopped, "text", "last remark")
	if got := workerOutput(store, stopped); got != "first remark" {
		t.Fatalf("planner fallback = %q, want the first text", got)
	}
	if got := toolOutput(stopped); got != "last remark" {
		t.Fatalf("get_worker_output fallback = %q, want the last text", got)
	}
}
