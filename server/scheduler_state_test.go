package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// schedulerFixture is a scheduler whose fires only queue up (the server context
// is already cancelled, so nothing is launched) and whose watermark reads can
// be made to fail for one key.
type schedulerFixture struct {
	sc      *Scheduler
	s       *Server
	task    *Task
	failKey string // reading this key fails
	lostKey string // this key reads as never stored
}

const schedulerTestAgent = "scheduler-state-test-agent"

func newSchedulerFixture(t *testing.T) *schedulerFixture {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	task, err := m.CreateTask("scheduler state", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := &schedulerFixture{task: task}
	f.s = &Server{m: m, ctx: ctx, chatAgent: new(agent.ChatAgent),
		triggerQ: map[string][]triggeredRun{}, triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{}}
	f.sc = &Scheduler{s: f.s, pg: m.pg}
	f.sc.getState = func(key string) (string, error) {
		if key == f.failKey {
			return "", errors.New("scheduler_state read failed")
		}
		if key == f.lostKey {
			return "", nil
		}
		return m.pg.GetSchedState(key)
	}
	return f
}

// queued returns the messages of the runs queued for the test agent and empties the queue.
func (f *schedulerFixture) queued() []string {
	var out []string
	for _, run := range f.s.triggerQ[schedulerTestAgent] {
		out = append(out, run.message)
	}
	delete(f.s.triggerQ, schedulerTestAgent)
	return out
}

func containsMessage(messages []string, part string) bool {
	for _, m := range messages {
		if strings.Contains(m, part) {
			return true
		}
	}
	return false
}

// A watermark that cannot be read is not a watermark of zero: treating it as one
// starts an agent run for every finding the install has ever recorded.
func TestSchedulerSkipsFindingTickWhenWatermarkCannotBeRead(t *testing.T) {
	f := newSchedulerFixture(t)
	pg := f.s.m.pg
	old, err := f.task.Store.AddNode(db.KindFinding, map[string]any{"summary": "scheduler-old-finding"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(old, 10)); err != nil {
		t.Fatal(err)
	}
	triggers := []*db.AgentTrigger{{OnFinding: true, AgentKey: schedulerTestAgent, FindingMessage: "look"}}

	f.failKey = schedKeyLastFinding
	f.sc.fireFindings(triggers)
	if got := f.queued(); len(got) != 0 {
		t.Fatalf("a failed watermark read fired %d run(s); the first: %q", len(got), got[0])
	}
	if got, err := pg.GetSchedState(schedKeyLastFinding); err != nil || got != strconv.FormatInt(old, 10) {
		t.Fatalf("watermark after the skipped tick = %q, %v; want it left at %d", got, err, old)
	}

	// Start-up seeding must not mistake the failed read for "never seeded" either.
	f.sc.init()
	if got, err := pg.GetSchedState(schedKeyLastFinding); err != nil || got != strconv.FormatInt(old, 10) {
		t.Fatalf("watermark after init with a failed read = %q, %v; want it left at %d", got, err, old)
	}

	// Once the read works again the tick picks up exactly what is new.
	f.failKey = ""
	if _, err := f.task.Store.AddNode(db.KindFinding, map[string]any{"summary": "scheduler-new-finding"}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	f.sc.fireFindings(triggers)
	got := f.queued()
	if !containsMessage(got, "scheduler-new-finding") || containsMessage(got, "scheduler-old-finding") {
		t.Fatalf("after recovery the tick queued %q; want the new finding and not the old one", got)
	}
}

func TestSchedulerSkipsGoalTickWhenFiredSetCannotBeRead(t *testing.T) {
	f := newSchedulerFixture(t)
	if _, err := f.task.Store.AddNode(db.KindGoal, map[string]any{"text": "scheduler-old-goal"}, 5, "met", "planner", nil); err != nil {
		t.Fatal(err)
	}
	triggers := []*db.AgentTrigger{{OnGoalMet: true, AgentKey: schedulerTestAgent, GoalMessage: "look"}}
	// Mark every goal met so far as already fired.
	f.sc.fireGoals(nil)
	before, err := f.s.m.pg.GetSchedState(schedKeyFiredGoals)
	if err != nil || before == "" {
		t.Fatalf("fired set = %q, %v", before, err)
	}

	f.failKey = schedKeyFiredGoals
	f.sc.fireGoals(triggers)
	if got := f.queued(); len(got) != 0 {
		t.Fatalf("a failed read of the fired set fired %d run(s); the first: %q", len(got), got[0])
	}
	if after, err := f.s.m.pg.GetSchedState(schedKeyFiredGoals); err != nil || after != before {
		t.Fatalf("the fired set was rewritten after a failed read: %v", err)
	}

	f.failKey = ""
	if _, err := f.task.Store.AddNode(db.KindGoal, map[string]any{"text": "scheduler-new-goal"}, 5, "met", "planner", nil); err != nil {
		t.Fatal(err)
	}
	f.sc.fireGoals(triggers)
	got := f.queued()
	if !containsMessage(got, "scheduler-new-goal") || containsMessage(got, "scheduler-old-goal") {
		t.Fatalf("after recovery the tick queued %q; want the new goal and not the old one", got)
	}
}

// A watermark that was never stored (its seeding at start-up did not happen) is
// seeded by the tick that finds it missing. That tick fires nothing: starting
// from zero would again be the whole history.
func TestSchedulerSeedsMissingWatermarkInsteadOfReplaying(t *testing.T) {
	f := newSchedulerFixture(t)
	pg := f.s.m.pg
	old, err := f.task.Store.AddNode(db.KindFinding, map[string]any{"summary": "scheduler-unseeded-old"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	triggers := []*db.AgentTrigger{{OnFinding: true, AgentKey: schedulerTestAgent, FindingMessage: "look"}}

	f.lostKey = schedKeyLastFinding
	f.sc.fireFindings(triggers)
	if got := f.queued(); len(got) != 0 {
		t.Fatalf("a missing watermark fired %d run(s); the first: %q", len(got), got[0])
	}
	f.lostKey = ""
	stored, err := pg.GetSchedState(schedKeyLastFinding)
	if err != nil {
		t.Fatal(err)
	}
	if seeded, _ := strconv.ParseInt(stored, 10, 64); seeded < old {
		t.Fatalf("watermark after the seeding tick = %q, want at least %d", stored, old)
	}

	if _, err := f.task.Store.AddNode(db.KindFinding, map[string]any{"summary": "scheduler-unseeded-new"}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	f.sc.fireFindings(triggers)
	got := f.queued()
	if !containsMessage(got, "scheduler-unseeded-new") || containsMessage(got, "scheduler-unseeded-old") {
		t.Fatalf("after seeding the tick queued %q; want the new finding and not the old one", got)
	}
}

func TestSchedulerSeedsMissingFiredGoalSetInsteadOfReplaying(t *testing.T) {
	f := newSchedulerFixture(t)
	if _, err := f.task.Store.AddNode(db.KindGoal, map[string]any{"text": "scheduler-unseeded-old-goal"}, 5, "met", "planner", nil); err != nil {
		t.Fatal(err)
	}
	triggers := []*db.AgentTrigger{{OnGoalMet: true, AgentKey: schedulerTestAgent, GoalMessage: "look"}}

	f.lostKey = schedKeyFiredGoals
	f.sc.fireGoals(triggers)
	if got := f.queued(); len(got) != 0 {
		t.Fatalf("a missing fired set fired %d run(s); the first: %q", len(got), got[0])
	}
	f.lostKey = ""

	if _, err := f.task.Store.AddNode(db.KindGoal, map[string]any{"text": "scheduler-unseeded-new-goal"}, 5, "met", "planner", nil); err != nil {
		t.Fatal(err)
	}
	f.sc.fireGoals(triggers)
	got := f.queued()
	if !containsMessage(got, "scheduler-unseeded-new-goal") || containsMessage(got, "scheduler-unseeded-old-goal") {
		t.Fatalf("after seeding the tick queued %q; want the new goal and not the old one", got)
	}
}

// TestTriggerTurnedOnDoesNotReplay: while no trigger is on, what happens is passed over as
// well. The next trigger that is turned on does not run for all of it at once.
func TestTriggerTurnedOnDoesNotReplay(t *testing.T) {
	f := newSchedulerFixture(t)
	pg := f.s.m.pg
	on, err := pg.ListEnabledTriggers()
	if err != nil {
		t.Fatal(err)
	}
	turn := func(id int64, enabled bool) {
		t.Helper()
		if _, err := pg.Exec(`UPDATE agent_triggers SET enabled=$2 WHERE id=$1`, id, enabled); err != nil {
			t.Fatal(err)
		}
	}
	for _, tr := range on {
		turn(tr.ID, false)
		t.Cleanup(func() { turn(tr.ID, true) })
	}
	trigger, err := pg.CreateTrigger(&db.AgentTrigger{AgentKey: schedulerTestAgent, Enabled: false, OnFinding: true, OnGoalMet: true, OnToolCall: true,
		ToolNames: []string{"report_finding"}, FindingMessage: "look", GoalMessage: "look", ToolCallMessage: "look"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTrigger(trigger.ID) })
	happens := func(what string) {
		t.Helper()
		if _, err := f.task.Store.AddNode(db.KindFinding, map[string]any{"summary": "finding " + what}, 5, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := f.task.Store.AddNode(db.KindGoal, map[string]any{"text": "goal " + what}, 5, "met", "planner", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := f.task.Store.AppendActivity(db.Activity{Worker: "w", Kind: "tool_result", Tool: "report_finding", Detail: "call " + what}); err != nil {
			t.Fatal(err)
		}
	}
	f.sc.init()
	happens("while it is off")
	f.sc.step()
	turn(trigger.ID, true)
	f.sc.step()
	if got := f.queued(); len(got) != 0 {
		t.Errorf("turned on, it runs for %q", got)
	}
	happens("while it is on")
	f.sc.step()
	if got := f.queued(); len(got) != 3 {
		t.Errorf("it runs for %q", got)
	}
}

// TestEditedGoalFiresAgain: a goal keeps its id when it gets another text, and meeting that
// one is news.
func TestEditedGoalFiresAgain(t *testing.T) {
	f := newSchedulerFixture(t)
	f.s.engine = NewEngine(f.s.m)
	goal, err := f.task.Store.AddGoal(map[string]any{"text": "scheduler-first-text"}, "system")
	if err != nil {
		t.Fatal(err)
	}
	f.sc.fireGoals(nil)
	triggers := []*db.AgentTrigger{{OnGoalMet: true, AgentKey: schedulerTestAgent, GoalMessage: "look"}}
	meet := func() []string {
		t.Helper()
		if _, err := f.s.m.pg.Exec(`UPDATE exploration_nodes SET state='met' WHERE id=$1`, goal); err != nil {
			t.Fatal(err)
		}
		f.sc.fireGoals(triggers)
		return f.queued()
	}
	edit := func(text string) {
		t.Helper()
		req, rec := httptest.NewRequest("PUT", "/", strings.NewReader(`{"text":"`+text+`"}`)), httptest.NewRecorder()
		req.SetPathValue("id", f.task.ID)
		req.SetPathValue("gid", strconv.FormatInt(goal, 10))
		if f.s.editGoal(rec, req); rec.Code != 200 {
			t.Fatal(rec.Code, rec.Body)
		}
	}
	if got := meet(); !containsMessage(got, "scheduler-first-text") {
		t.Fatalf("the goal is met, and the tick queued %q", got)
	}
	edit("scheduler-first-text")
	if got := meet(); len(got) != 0 {
		t.Errorf("the text is the same, and the tick queued %q", got)
	}
	edit("scheduler-second-text")
	if got := meet(); !containsMessage(got, "scheduler-second-text") {
		t.Errorf("the edited goal is met, and the tick queued %q", got)
	}
	if got := meet(); len(got) != 0 {
		t.Errorf("the next tick queued %q again", got)
	}
}
