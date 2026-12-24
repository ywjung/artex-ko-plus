package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

// What a task sets off outside its own runtime (retests, triggered agents) is part of
// its token bill, under the name of the agent that spent it.
func TestConversationTokensCountTowardTheirTask(t *testing.T) {
	s, _ := newRetestServer(t)
	pg := s.m.pg
	exp, err := pg.CreateExploration("usage", "")
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	if err := pg.QueryRow(`INSERT INTO tasks(description, goal, exploration_id) VALUES('usage','',$1) RETURNING id`, exp).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	fid, err := pg.AddFinding(taskID, 0, "usage", "사용량 시험", "low", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1) OR agent_key='usage-reporter'`, fid)
		_, _ = pg.DeleteFinding(fid)
		_, _ = pg.Exec(`DELETE FROM llm_usage WHERE model='usage-test'`)
		_, _ = pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = pg.Exec(`DELETE FROM explorations WHERE id=$1`, exp)
	})
	provider := retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("끝")}}, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 1}, nil
	}}
	setRetestProvider(s, llmrec.Wrap(provider, pg, "usage-test", "", "", "", nil))

	if w := retestRequest(s.startFindingRetest, "POST", fid, `{}`); w.Code != 202 {
		t.Fatalf("retest: %d %s", w.Code, w.Body)
	}
	waitRetestIdle(t, s)
	s.runTriggeredRun(triggeredRun{agentKey: "usage-reporter", title: "보고서", message: "써라", taskID: taskID})
	s.runTriggeredRun(triggeredRun{agentKey: "usage-reporter", title: "정기", message: "써라"})

	rows, err := pg.Query(`SELECT COALESCE(task_id,''), COALESCE(worker,''), count(*) FROM llm_usage WHERE model='usage-test' GROUP BY 1,2`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]int{}
	for rows.Next() {
		var task, worker string
		var n int
		if err := rows.Scan(&task, &worker, &n); err != nil {
			t.Fatal(err)
		}
		got[task+"/"+worker] = n
	}
	id := strconv.FormatInt(taskID, 10)
	for _, want := range []string{id + "/" + db.FindingRetestAgentKey, id + "/usage-reporter", "/usage-reporter"} {
		if got[want] == 0 {
			t.Errorf("no tokens under %q: %v", want, got)
		}
	}
	if len(got) != 3 {
		t.Errorf("tokens filed elsewhere: %v", got)
	}
}
