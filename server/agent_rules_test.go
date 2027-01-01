package server

import (
	"context"
	"encoding/json"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// oneCommandModel asks for one shell command, then ends its turn.
type oneCommandModel struct {
	command string
	asked   bool
}

func (m *oneCommandModel) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	if !m.asked {
		m.asked = true
		input, _ := json.Marshal(map[string]string{"command": m.command})
		events = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("call-%d", time.Now().UnixNano()), ToolName: "Bash"},
			{Type: llm.SEToolInputJSON, Text: string(input)},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, event := range events {
			if !yield(event, nil) {
				return
			}
		}
	}
}

func (m *oneCommandModel) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range m.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// The intercept rules hold for the planner and the main agent of a task: a denied
// command does not run, and one that needs approval waits in the session of the agent.
func TestInterceptRulesCoverPlannerAndMainAgent(t *testing.T) {
	m := diagnosticManagerFixture(t)
	e := NewEngine(m)
	task, err := m.CreateTaskWithOptions("가로채기 규칙 시험", "시험", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true}) })
	word := fmt.Sprintf("needs-approval-%d", time.Now().UnixNano())
	rule, err := m.pg.CreateInterceptRule("승인 시험", "tool_input", "string", word, "ask", "확인하세요", 1000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
		_ = m.pg.DeleteInterceptRule(rule.ID)
		m.interceptor.Invalidate()
	})
	m.interceptor.Invalidate()

	var id int64
	fmt.Sscan(task.ID, &id)
	emit := func(a db.Activity) { e.emitActivity(task, a) }
	// run starts one turn of the agent with a command that leaves a marker file.
	run := func(ctx context.Context, who, comment string) (marker string, done chan error) {
		dir := t.TempDir()
		marker = filepath.Join(dir, "ran")
		model := &oneCommandModel{command: "touch '" + marker + "' # " + comment}
		ctx = withTaskRules(ctx, task, who, emit)
		done = make(chan error, 1)
		go func() {
			var err error
			if who == "planner" {
				_, _, err = agent.NewPlanner(model, "test-model", dir, nil, 0, 4).Plan(ctx, id, m.assets, task.Store, "시험", nil, emit)
			} else {
				_, err = agent.NewMainAgent(model, "test-model", dir, nil, 0, 4).Chat(ctx, id, 0, m.assets, task.Store, "시험", "실행", emit, func() {}, func([]int64) {}, func([]string) {}, func([]string) {})
			}
			done <- err
		}()
		return marker, done
	}
	ran := func(marker string) bool { _, err := os.Stat(marker); return err == nil }
	finish := func(t *testing.T, done chan error) {
		t.Helper()
		select {
		case <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("the run did not end")
		}
	}
	latest := func(t *testing.T) db.InterceptApprovalRow {
		t.Helper()
		rows, err := m.pg.ListTaskIntercepts(task.ID)
		if err != nil || len(rows) == 0 {
			t.Fatalf("no approval row (%v)", err)
		}
		newest := rows[0]
		for _, row := range rows {
			if row.ID > newest.ID {
				newest = row
			}
		}
		return newest
	}
	waitPending := func(t *testing.T, who string) int64 {
		t.Helper()
		for range 200 {
			rows, _ := m.pg.ListTaskIntercepts(task.ID)
			for _, row := range rows {
				if row.Status == "pending" && row.AgentName == who {
					return row.ID
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("no approval request appeared")
		return 0
	}

	// eventually waits for what the app records just after the state the test saw: the
	// request row is stored before its card, and a run can return before its wait has
	// written the outcome.
	eventually := func(ok func() bool) bool {
		for range 200 {
			if ok() {
				return true
			}
			time.Sleep(50 * time.Millisecond)
		}
		return false
	}

	for who, session := range map[string]string{"planner": "plan", "mainagent": "main:0"} {
		t.Run(who, func(t *testing.T) {
			marker, done := run(t.Context(), who, "rm -rf /tmp/artex-never-exists")
			finish(t, done)
			if row := latest(t); ran(marker) || row.Status != "denied" || row.AgentName != who || row.DecisionSource != "rule" {
				t.Errorf("a denied command: ran=%v %+v", ran(marker), row)
			}

			marker, done = run(t.Context(), who, word)
			pending := waitPending(t, who)
			if ran(marker) {
				t.Error("the command must wait for the approval")
			}
			// The request is an entry of the session of this agent.
			var worker string
			var err error
			if eventually(func() bool {
				err = m.pg.QueryRow(`SELECT COALESCE(worker,'') FROM activity WHERE exploration_id=$1 AND kind='intercept_request' AND summary LIKE $2`,
					task.ExpID, fmt.Sprintf("%%(#%d)", pending)).Scan(&worker)
				return err == nil
			}); err != nil || worker != who {
				t.Errorf("approval card of worker %q (%v), want %q", worker, err, who)
			}
			if err := m.interceptor.Decide(pending, true); err != nil {
				t.Fatal(err)
			}
			finish(t, done)
			if !ran(marker) {
				t.Error("an approved command must run")
			}
			if at, err := m.pg.GetInterceptExecution(pending); err != nil || at.Session != session {
				t.Errorf("link from the approval to its session: %+v (%v)", at, err)
			}

			// Stopping the turn or pausing the task ends the wait.
			ctx, stop := context.WithCancel(t.Context())
			marker, done = run(ctx, who, word)
			waitPending(t, who)
			stop()
			finish(t, done)
			if !eventually(func() bool { return latest(t).Status == "denied" }) || ran(marker) {
				t.Errorf("a stopped wait: ran=%v %+v", ran(marker), latest(t))
			}
		})
	}

	// The last planning round of a task whose time is up cannot wait: nothing would
	// ever end it.
	t.Run("final round", func(t *testing.T) {
		dir := t.TempDir()
		marker := filepath.Join(dir, "ran")
		model := &oneCommandModel{command: "touch '" + marker + "' # " + word}
		planner := agent.NewPlanner(model, "test-model", dir, nil, 0, 4)
		e.resolve = func(*Task) (*agent.Planner, *agent.Worker) { return planner, nil }
		e.resolveAuthoritative = true
		done := make(chan error, 1)
		go func() { e.runFinalPlannerRound(t.Context(), task); done <- nil }()
		finish(t, done)
		if row := latest(t); !model.asked || ran(marker) || row.Status != "denied" || row.Reason != "작업 시간이 끝나 승인을 기다리지 않고 막았습니다" {
			t.Errorf("asked=%v ran=%v %+v", model.asked, ran(marker), row)
		}
	})
}
