package db

import "testing"

// The unpaged task list is a legacy read with no page size. It must not grow
// with the task's whole approval history; the paged list reads beyond the cap.
func TestListTaskInterceptsIsCapped(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const scope = "approval-list-cap"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, scope) })
	if _, err := d.Exec(`INSERT INTO intercept_pending(task_id, agent_name, tool_name, status, reason, decided_at, decision_source, created_at)
		SELECT $1, 'test', 'Bash', 'allowed', 'fixture', NOW(), 'unknown', NOW() - make_interval(secs => n)
		FROM generate_series(1, 520) AS n`, scope); err != nil {
		t.Fatal(err)
	}
	var newest int64
	if err := d.QueryRow(`SELECT id FROM intercept_pending WHERE task_id=$1 ORDER BY created_at DESC LIMIT 1`, scope).Scan(&newest); err != nil {
		t.Fatal(err)
	}

	rows, err := d.ListTaskIntercepts(scope)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 500 {
		t.Fatalf("unpaged list returned %d rows, want it capped at 500", len(rows))
	}
	if rows[0].ID != newest {
		t.Fatalf("capped list starts at row %d, want the newest row %d", rows[0].ID, newest)
	}
	_, total, err := d.ListTaskInterceptsPage(scope, 1, 100, InterceptApprovalFilter{})
	if err != nil || total != 520 {
		t.Fatalf("paged total = %d, %v; want all 520 rows counted", total, err)
	}
}
