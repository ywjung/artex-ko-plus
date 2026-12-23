package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A repeated vulnerability is held back once. What the agent insists on is registered,
// and another vulnerability never waits.
func TestReportFindingHoldsBackARepeatOnce(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("repeat", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	worker := func() *ToolSet {
		ts := NewToolSet(d.Exploration(task.ExplorationID), "worker")
		ts.taskID = task.ID
		return ts
	}
	report := func(ts *ToolSet, class, name string) (string, bool) {
		t.Helper()
		in, _ := json.Marshal(map[string]string{"vulnclass": class, "name": name, "severity": "high", "summary": "확인함", "evidence": "HTTP 200"})
		res, err := ts.addFinding().Call(t.Context(), in, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten(), !res.IsError
	}
	count := func() (n int) {
		t.Helper()
		if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if out, ok := report(worker(), "SQL Injection", "/rest/user/login SQL Injection"); !ok {
		t.Fatal(out)
	}
	var first int64
	d.QueryRow(`SELECT id FROM findings WHERE task_id=$1`, task.ID).Scan(&first)

	second := worker()
	out, ok := report(second, "SQLi (인증 우회)", "/rest/user/login 관리자 로그인 우회")
	if ok || !strings.Contains(out, "NOT RECORDED") || !strings.Contains(out, fmt.Sprintf("finding_id %d ", first)) || count() != 1 {
		t.Fatalf("the repeat was not held back: %s", out)
	}
	if strings.Contains(out, "finding recorded") {
		t.Error("the notice looks like a registration to report triggers")
	}
	if out, ok := report(second, "XSS", "/search XSS"); !ok || count() != 2 {
		t.Errorf("another vulnerability waited: %s", out)
	}
	if out, ok := report(second, "SQLi (인증 우회)", "/rest/user/login 관리자 로그인 우회, 다른 파라미터"); !ok || count() != 3 {
		t.Errorf("the agent could not insist: %s", out)
	}

	// Seen again after a fix, it is news. A duplicate does not stand in for its original.
	if _, err := d.Exec(`UPDATE findings SET status=CASE WHEN id=$2 THEN $3 ELSE $4 END WHERE task_id=$1`, task.ID, first, db.FindingFixed, db.FindingDuplicate); err != nil {
		t.Fatal(err)
	}
	if out, ok := report(worker(), "SQL Injection", "/rest/user/login SQL Injection"); !ok || count() != 4 {
		t.Errorf("a vulnerability that came back was held back: %s", out)
	}
}
