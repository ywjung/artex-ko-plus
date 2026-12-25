package db

import (
	"strings"
	"testing"
)

func TestTokenByModelCountsOnlyTheTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	const task, other = "token-by-model-task", "token-by-model-other"
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id IN ($1,$2) OR profile_name='token-by-model'`, task, other)
	})
	for _, u := range []LLMUsage{
		{TaskID: task, Model: "model-a", InputTokens: 100, OutputTokens: 10, CacheRead: 5, CacheWrite: 1},
		{TaskID: task, Model: "model-a", InputTokens: 50, OutputTokens: 5},
		{TaskID: task, Model: "model-b", InputTokens: 7, OutputTokens: 3},
		{TaskID: task, Model: "", InputTokens: 1, OutputTokens: 1},
		{TaskID: other, Model: "model-a", InputTokens: 9000, OutputTokens: 9000},
		{TaskID: "", Model: "model-a", InputTokens: 7000, OutputTokens: 7000}, // stored with a NULL task
	} {
		u.ProfileName = "token-by-model"
		if err := d.InsertLLMUsage(&u); err != nil {
			t.Fatal(err)
		}
	}
	got, err := d.TokenByModel(task)
	if err != nil {
		t.Fatal(err)
	}
	want := []ModelTokenStat{
		{Model: "model-a", Calls: 2, InputTokens: 150, OutputTokens: 15, CacheReadTokens: 5, CacheWriteTokens: 1},
		{Model: "model-b", Calls: 1, InputTokens: 7, OutputTokens: 3},
		{Model: "(unknown)", Calls: 1, InputTokens: 1, OutputTokens: 1},
	}
	if len(got) != len(want) {
		t.Fatalf("TokenByModel = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("row %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// The task overview polls this every few seconds while the ledger grows with
// every LLM call of every task, so the task filter has to be an index condition.
func TestTokenByModelFilterCanUseTheTaskIndex(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	// On a near-empty table the planner prefers a sequential scan whatever the
	// predicate. With that choice penalised, it scans only if no index applies.
	if _, err := tx.Exec(`SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query(`EXPLAIN `+tokenByModelSQL, "token-by-model-plan")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plan.String(), "Seq Scan") || !strings.Contains(plan.String(), "idx_llm_usage_") {
		t.Fatalf("the task filter cannot use an index on llm_usage(task_id):\n%s", plan.String())
	}
}
