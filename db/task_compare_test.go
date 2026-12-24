package db

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestCompareTaskFindings(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	ctx := t.Context()
	host := fmt.Sprintf("compare-%d.test", time.Now().UnixNano())
	start := time.Now().Add(-72 * time.Hour)
	var tasks []int64
	newTask := func(name string, hours int, sameTarget bool) int64 {
		task, err := d.CreateTaskWithOptions(name, "시험", TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		tasks = append(tasks, task.ID)
		if _, err := d.Exec(`UPDATE tasks SET first_run_at=$2 WHERE id=$1`, task.ID, start.Add(time.Duration(hours)*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if sameTarget {
			if _, err := d.Exec(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain',$1,ARRAY[$2::bigint])
ON CONFLICT DO NOTHING`, host, task.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Exec(`UPDATE assets SET task_ids=array_append(task_ids,$2) WHERE domain=$1 AND NOT $2=ANY(task_ids)`, host, task.ID); err != nil {
				t.Fatal(err)
			}
		}
		return task.ID
	}
	defer func() {
		for _, id := range tasks {
			d.Exec(`DELETE FROM findings WHERE task_id=$1`, id)
			d.Exec(`DELETE FROM tasks WHERE id=$1`, id)
		}
		d.Exec(`DELETE FROM assets WHERE domain=$1`, host)
	}()
	add := func(task int64, class, name, status string) int64 {
		id, err := d.AddFinding(task, 0, class, name, "high", "", "", "w", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE findings SET status=$2 WHERE id=$1`, id, status); err != nil {
			t.Fatal(err)
		}
		return id
	}

	oldest := newTask("첫 진단", 0, true)
	before := newTask("이전 진단", 1, true)
	newTask("다른 대상", 2, false)
	now := newTask("이번 진단", 3, true)

	oldSQL := add(before, "sqli", "SQL injection /rest/search", "pending")
	oldFixed := add(before, "idor", "IDOR /rest/basket/1", "fixed")
	oldFalse := add(before, "xss", "XSS /feedback", "false_positive")
	oldGone := add(before, "exposure", "Directory listing /ftp", "pending")
	oldFalseGone := add(before, "ssrf", "SSRF /profile/image", "false_positive")
	oldOther := add(before, "xss", "XSS /search", "pending")
	add(before, "sqli", "SQL injection /rest/search again", "duplicate")

	sql := add(now, "sql-injection", "/rest/search 파라미터 SQL 인젝션", "pending")
	idor := add(now, "bola", "BOLA /rest/basket/7", "pending")
	falseAgain := add(now, "xss", "XSS /feedback", "pending")
	fresh := add(now, "cors", "CORS wildcard", "pending")
	different := add(now, "xss", "XSS /search", "pending")
	add(now, "xxe", "XXE /upload", "false_positive")
	if err := d.MarkFindingsDistinct(ctx, []int64{oldOther, different}); err != nil {
		t.Fatal(err)
	}

	got, err := d.CompareTaskFindings(ctx, now, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got.Base == nil || got.Base.ID != before {
		t.Fatalf("base: %+v, want the newest earlier diagnosis of the target %d", got.Base, before)
	}
	if len(got.Candidates) != 2 || got.Candidates[1].ID != oldest {
		t.Errorf("candidates: %+v", got.Candidates)
	}
	type pair struct {
		current, previous int64
		returned          bool
	}
	var remaining []pair
	for _, r := range got.Remaining {
		remaining = append(remaining, pair{r.Current.ID, r.Previous.ID, r.Returned})
	}
	if want := []pair{{sql, oldSQL, false}, {idor, oldFixed, true}, {falseAgain, oldFalse, false}}; !slices.Equal(remaining, want) {
		t.Errorf("remaining: %v, want %v", remaining, want)
	}
	ids := func(list []SimilarFinding) (out []int64) {
		for _, f := range list {
			out = append(out, f.ID)
		}
		return
	}
	if want := []int64{fresh, different}; !slices.Equal(ids(got.Added), want) {
		t.Errorf("added: %v, want %v", ids(got.Added), want)
	}
	if want := []int64{oldGone, oldOther}; !slices.Equal(ids(got.Missing), want) {
		t.Errorf("missing: %v, want %v (not the false positive %d)", ids(got.Missing), want, oldFalseGone)
	}

	if got, err = d.CompareTaskFindings(ctx, now, oldest); err != nil || got.Base == nil || got.Base.ID != oldest || len(got.Added) != 5 {
		t.Errorf("a chosen base: %+v (%v)", got, err)
	}
	if got, err = d.CompareTaskFindings(ctx, oldest, 0); err != nil || got.Base != nil || len(got.Candidates) != 0 {
		t.Errorf("the first diagnosis has nothing to compare with: %+v (%v)", got, err)
	}
}
