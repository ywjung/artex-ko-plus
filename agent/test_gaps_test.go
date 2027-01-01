package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/wstg"
)

// TestCoverTests: a task that is to go through every test shows the planner which are
// left, keeps its last goal open while there is time for them, and gives them out itself
// when the planner does not.
func TestCoverTests(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() }) // after what the test cleans up
	task, err := d.CreateTaskWithOptions("cover tests", "http://lab.local", db.TaskCreateOptions{CoverTests: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if again, err := d.GetTask(task.ID); err != nil || !again.CoverTests || !d.Assets().CoverTests(task.ID) || d.Assets().CoverTests(0) {
		t.Fatalf("the option was not kept: %+v %v", again, err)
	}
	store := d.Exploration(task.ExplorationID)
	planner := NewToolSet(store, "planner")
	planner.SetTaskID(task.ID)
	planner.SetCoverTests(true)
	var goals [2]int64
	for i := range goals {
		if goals[i], err = store.AddNode(db.KindGoal, map[string]any{"text": fmt.Sprint("goal ", i)}, 5, "open", "test", nil); err != nil {
			t.Fatal(err)
		}
	}
	plenty := WithTaskClock(t.Context(), TaskClock{DeadlineUnix: time.Now().Add(time.Hour).Unix()})
	call := func(ctx context.Context, name string, in any) string {
		t.Helper()
		raw, _ := json.Marshal(in)
		tool := map[string]func() string{
			"intent": func() string { r, _ := planner.addIntent().Call(ctx, raw, nil); return r.Flatten() },
			"prove":  func() string { r, _ := planner.proveGoal().Call(ctx, raw, nil); return r.Flatten() },
			"met":    func() string { r, _ := planner.goalMet().Call(ctx, raw, nil); return r.Flatten() },
			"fact":   func() string { r, _ := planner.recordFact().Call(ctx, raw, nil); return r.Flatten() },
		}[name]
		return tool()
	}
	last := func(kind string) *db.Node {
		t.Helper()
		nodes, err := store.ListByKind(kind, 100)
		if err != nil || len(nodes) == 0 {
			t.Fatal(nodes, err)
		}
		return slices.MaxFunc(nodes, func(a, b *db.Node) int { return int(a.ID - b.ID) })
	}
	gaps := func() testGaps {
		t.Helper()
		g, err := loadTestGaps(store)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}

	// An intent takes tests, and the worker gets the list of what to try.
	call(plenty, "intent", map[string]any{"summary": "인증", "tests": []string{"ATHN-08", "WSTG-ATHN-09", "ATHN-08", "없음"}})
	intent := last(db.KindIntent)
	if list := renderIntentTests(intent); strings.Count(list, "\n- ") != 2 || !strings.Contains(list, "ATHN-09 비밀번호 변경과 재설정: ") {
		t.Fatalf("list %q of %s", list, intent.Payload)
	}
	if list := renderIntentTests(&db.Node{Payload: json.RawMessage(`{"summary":"x"}`)}); list != "" {
		t.Fatalf("a list without tests: %q", list)
	}
	if g := gaps(); !slices.Equal(g.Active, []string{"ATHN-08", "ATHN-09"}) || len(g.Untested) != len(wstg.Tests)-2 {
		t.Fatalf("gaps %+v", g)
	}

	// The worker came to one of them. The other is there to give out again, but not for ever.
	call(plenty, "fact", map[string]any{"summary": "보안 질문", "wstg": []string{"ATHN-08"}, "intent_id": intent.ID})
	fact := last(db.KindFact)
	if !strings.Contains(strings.ReplaceAll(string(fact.Payload), " ", ""), `"wstg":["ATHN"]`) {
		t.Fatalf("the report's areas are gone: %s", fact.Payload)
	}
	if err := store.SetNodeState(intent.ID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	untested := func(code string) bool {
		return slices.ContainsFunc(gaps().Untested, func(test wstg.Test) bool { return test.Code == code })
	}
	if untested("ATHN-08") || !untested("ATHN-09") || gaps().Done != 1 {
		t.Fatalf("gaps %+v", gaps())
	}
	call(plenty, "intent", map[string]any{"summary": "다시", "tests": "ATHN-09"})
	if err := store.SetNodeState(last(db.KindIntent).ID, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if untested("ATHN-09") {
		t.Fatal("a test is given out for ever")
	}

	// The planner sees them, a worker does not.
	overview := planner.graphOverviewData()
	if tests, _ := overview["tests"].(map[string]any); tests["tested"] != 1 || len(tests["untested"].(map[string][]string)) != 12 {
		t.Fatalf("overview %v", overview["tests"])
	}
	if strings.Contains(renderWorkerGraphOverview(planner.graphOverviewData()), "untested") {
		t.Fatal("the worker is told of tests that are not its own")
	}

	// The first goal is met as always. The last stays open while there is time.
	prove := func(ctx context.Context, goal int64) string {
		return call(ctx, "prove", map[string]any{"goal_id": goal, "evidence_id": fact.ID})
	}
	state := func(id int64) string {
		t.Helper()
		n, err := store.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		return n.State
	}
	if out := prove(plenty, goals[0]); state(goals[0]) != "met" || planner.GoalMet {
		t.Fatal(out)
	}
	if out := prove(plenty, goals[1]); state(goals[1]) != "open" || planner.GoalMet || !strings.Contains(out, "BUSL-01 값 검증") {
		t.Fatalf("the last goal is %s: %s", state(goals[1]), out)
	}
	if out := call(plenty, "met", map[string]any{"reason": "x"}); planner.GoalMet || !strings.Contains(out, "아직 끝내지 않습니다") {
		t.Fatal(out)
	}
	if raw, _ := json.Marshal(planner.graphOverviewData()["goals"]); !strings.Contains(string(raw), fmt.Sprintf(`"proven_by":[%d]`, fact.ID)) {
		t.Fatalf("the planner is not told: %s", raw)
	}

	// An empty queue is filled, once.
	if n, err := planner.addGapIntents(plenty, true); err != nil || n != gapIntents {
		t.Fatal(n, err)
	}
	if n, err := planner.addGapIntents(plenty, false); err != nil || n != 0 {
		t.Fatal("made more on top of waiting ones", n, err)
	}
	if len(gaps().Active) < gapIntents*(testsPerIntent-2) {
		t.Fatalf("gaps %+v", gaps())
	}

	// With the time gone the goal that was proven is met, and nothing new is started.
	for _, clock := range []TaskClock{{DeadlineUnix: time.Now().Add(time.Minute).Unix()}, {DeadlineUnix: time.Now().Add(time.Hour).Unix(), Final: true}} {
		if _, worth := planner.gapsWorthTime(WithTaskClock(t.Context(), clock)); worth {
			t.Errorf("starts a test with %+v", clock)
		}
	}
	// Not even with time for a test, when it would run into the time kept for the wrap-up.
	if _, worth := planner.gapsWorthTime(WithTaskClock(t.Context(), TaskClock{DeadlineUnix: time.Now().Add(8 * time.Minute).Unix(), WrapUp: 5 * time.Minute})); worth {
		t.Error("starts a test that has no time left")
	}
	// The task does not end under a worker that is writing down what it found.
	running, late := last(db.KindIntent).ID, TaskClock{DeadlineUnix: time.Now().Add(time.Minute).Unix()}
	if ok, err := store.ClaimIntent(running, "w"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if out := prove(WithTaskClock(t.Context(), late), goals[1]); state(goals[1]) != "open" || planner.GoalMet || !strings.Contains(out, "결과를 기다리세요") {
		t.Fatalf("ended with a worker running: %s", out)
	}
	if n, err := planner.addGapIntents(WithTaskClock(t.Context(), late), false); err != nil || n != 0 {
		t.Fatal("new tests with no time left", n, err)
	}
	late.Final = true
	if _, worth := planner.gapsWorthTime(WithTaskClock(t.Context(), late)); worth {
		t.Error("the last round waits for a worker")
	}
	if err := store.SetNodeState(running, "exhausted"); err != nil {
		t.Fatal(err)
	}
	if all, err := planner.closeProvenGoals(); err != nil || !all || !planner.GoalMet || state(goals[1]) != "met" {
		t.Fatal(all, err, state(goals[1]))
	}
	if records, err := d.TaskTestRecords(t.Context(), task.ID); err != nil || !records.Tests["ATHN-08"] || records.Facts["ATHN"] != 1 {
		t.Fatalf("%+v %v", records, err)
	}

	// Without the option the last goal ends the task.
	plain := NewToolSet(store, "planner")
	if held, err := plain.holdLastGoal(plenty, goals[1]); err != nil || held != "" {
		t.Fatal(held, err)
	}
	if plain.graphOverviewData()["tests"] != nil {
		t.Fatal("tests in the overview of a task without the option")
	}
}

// coverTask makes a task that goes through every test. Its goal is proven, and all but the
// last n tests are done.
func coverTask(t *testing.T, n int) (d *db.DB, task *db.Task, goal int64, last []string) {
	t.Helper()
	d = testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("cover tests", "http://lab.local", db.TaskCreateOptions{CoverTests: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	var codes []string
	for _, test := range wstg.Tests {
		codes = append(codes, test.Code)
	}
	store := d.Exploration(task.ExplorationID)
	if goal, err = store.AddGoal(map[string]any{"text": "관리자 권한 얻기"}, "system"); err != nil {
		t.Fatal(err)
	}
	fact, err := store.AddNode(db.KindFact, map[string]any{"summary": "근거", "wstg_tests": codes[:len(codes)-n]}, 5, "confirmed", "w", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Link(fact, db.RelProves, goal); err != nil {
		t.Fatal(err)
	}
	return d, task, goal, codes[len(codes)-n:]
}

// planOnce runs a round of the planner, whose model has nothing to add.
func planOnce(t *testing.T, d *db.DB, task *db.Task, clock TaskClock, triggers ...TriggerEvent) (met bool, asked int, said string) {
	t.Helper()
	model := newScriptedAgent()
	planner := NewPlanner(model, "test", t.TempDir(), nil, 0, 8)
	met, _, err := planner.Plan(WithTaskClock(t.Context(), clock), task.ID, d.Assets(), d.Exploration(task.ExplorationID), "", triggers,
		func(a db.Activity) { said += a.Summary })
	if err != nil {
		t.Fatal(err)
	}
	return met, *model.turn, said
}

// TestPlanWaits: with every goal proven and no test to hand out there is nothing to plan.
// The task ends when what still runs has ended, for its end would cut that off, and the
// model is not asked in between.
func TestPlanWaits(t *testing.T) {
	d, task, goal, last := coverTask(t, 3)
	store := d.Exploration(task.ExplorationID)
	add := func(payload map[string]any) int64 {
		t.Helper()
		payload["summary"] = "x"
		id, err := store.AddIntent(payload, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	waits := func(what, why string) {
		t.Helper()
		if met, asked, said := planOnce(t, d, task, TaskClock{}); met || asked != 0 || !strings.Contains(said, why) {
			t.Errorf("%s: ended %v, asked the model %d times, said %q", what, met, asked, said)
		}
	}
	tests, own := add(map[string]any{"wstg_tests": last}), add(map[string]any{})
	set := func(id int64, state string) {
		t.Helper()
		if err := store.SetIntentState(id, state); err != nil {
			t.Fatal(err)
		}
	}
	set(own, "done")
	set(tests, "paused")
	waits("the user paused the last tests", "일시정지")
	near := WithTaskClock(t.Context(), TaskClock{DeadlineUnix: time.Now().Add(time.Minute).Unix()})
	planner := NewToolSet(store, "planner")
	planner.SetCoverTests(true)
	if _, worth := planner.gapsWorthTime(near); worth {
		t.Error("waits for the user with no time left")
	}
	set(tests, "open")
	waits("resumed", "워커")
	set(tests, "running")
	waits("at work", "워커")
	if _, asked, _ := planOnce(t, d, task, TaskClock{}, TriggerEvent{Kind: "hint", Hints: []string{"x"}}); asked == 0 {
		t.Error("the planner did not hear what the user said")
	}
	set(tests, "done")
	if _, asked, _ := planOnce(t, d, task, TaskClock{}); asked == 0 {
		t.Error("tests were left, and nobody planned them")
	}
	for _, n := range mustNodes(t, store, db.KindIntent) { // the round made intents for them
		set(n.ID, "done")
	}
	if _, err := store.AddNode(db.KindFact, map[string]any{"summary": "시험함", "wstg_tests": last}, 5, "confirmed", "w", nil); err != nil {
		t.Fatal(err)
	}
	set(own, "running")
	waits("another worker has not written down what it found", "워커")
	set(own, "open")
	waits("an intent waits for a worker", "워커")
	set(own, "done")
	if met, asked, _ := planOnce(t, d, task, TaskClock{}); !met || asked != 0 {
		t.Errorf("nothing is left: ended %v, asked the model %d times", met, asked)
	}
	if n, err := store.GetNode(goal); err != nil || n.State != "met" {
		t.Error(n, err)
	}
	// A goal nobody has proven is for the model to judge.
	if _, err := store.AddGoal(map[string]any{"text": "또 하나"}, "user"); err != nil {
		t.Fatal(err)
	}
	if met, asked, _ := planOnce(t, d, task, TaskClock{}); met || asked == 0 {
		t.Errorf("a new goal: ended %v, asked the model %d times", met, asked)
	}
}

// TestBlockedIntentsGoOn: an intent that no model answered keeps its tests, so it must get
// another try, also when it was the quota that ran out.
func TestBlockedIntentsGoOn(t *testing.T) {
	for _, reason := range []string{db.IntentBlockedLLMDown, db.IntentBlockedLLMQuota} {
		t.Run(reason, func(t *testing.T) {
			d, task, _, last := coverTask(t, 3)
			store := d.Exploration(task.ExplorationID)
			id, err := store.AddIntent(map[string]any{"summary": "x", "wstg_tests": last}, 5, nil, "planner")
			if err != nil {
				t.Fatal(err)
			}
			if err := store.SetIntentBlockedReason(id, reason); err != nil {
				t.Fatal(err)
			}
			if met, asked, _ := planOnce(t, d, task, TaskClock{}); met || asked != 0 {
				t.Errorf("ended %v, asked the model %d times", met, asked)
			}
			if nodes := mustNodes(t, store, db.KindIntent); len(nodes) != 1 || nodes[0].State != "open" {
				t.Errorf("%d intents, the first is %s", len(nodes), nodes[0].State)
			}
		})
	}
}

// TestDeleteReasonIsRead: the planner reads why the user deleted an intent, also when it has
// nothing else to do. Without an answer to it the task ends then and there.
func TestDeleteReasonIsRead(t *testing.T) {
	d, task, _, last := coverTask(t, 3)
	store := d.Exploration(task.ExplorationID)
	id, err := store.AddIntent(map[string]any{"summary": "x", "wstg_tests": last}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SoftDeleteIntent(id, "나눠서 다시 내 주세요"); err != nil {
		t.Fatal(err)
	}
	deleted := TriggerEvent{Kind: "cancelled", IntentID: id, Summary: "x", Detail: "나눠서 다시 내 주세요"}
	model := newScriptedAgent()
	planner := NewPlanner(model, "test", t.TempDir(), nil, 0, 8)
	met, _, err := planner.Plan(t.Context(), task.ID, d.Assets(), store, "", []TriggerEvent{deleted}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if sent := strings.Join(*model.sent, ""); !met || *model.turn != 1 || !strings.Contains(sent, "나눠서 다시 내 주세요") {
		t.Errorf("ended %v, asked the model %d times", met, *model.turn)
	}
}

// TestFinalRoundOfProvenGoals: at the end of its time the task has met the goals that are
// proven, whatever the user said last.
func TestFinalRoundOfProvenGoals(t *testing.T) {
	d, task, _, _ := coverTask(t, 3)
	if met, asked, _ := planOnce(t, d, task, TaskClock{Final: true}, TriggerEvent{Kind: "hint", Hints: []string{"x"}}); !met || asked != 0 {
		t.Errorf("ended %v, asked the model %d times", met, asked)
	}
}

func mustNodes(t *testing.T, store *db.ExplorationStore, kind string) []*db.Node {
	t.Helper()
	nodes, err := store.ListByKind(kind, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return nodes
}

// TestEditedGoalIsJudged: the proof of the old text does not end the task with the new one.
func TestEditedGoalIsJudged(t *testing.T) {
	d, task, goal, _ := coverTask(t, 0)
	if err := d.Exploration(task.ExplorationID).UpdateGoalPayload(goal, "결제 금액을 바꿔 주문하기", ""); err != nil {
		t.Fatal(err)
	}
	if met, asked, _ := planOnce(t, d, task, TaskClock{Final: true}); met || asked == 0 {
		t.Errorf("ended %v, asked the model %d times", met, asked)
	}
}

// TestGoalEditedAsItIsMet: the edit may come between the look at the goal and its end.
func TestGoalEditedAsItIsMet(t *testing.T) {
	for how, end := range map[string]func(t *testing.T, planner *ToolSet, goal, proof int64) error{
		"proven": func(t *testing.T, planner *ToolSet, goal, proof int64) error {
			out, err := planner.proveGoal().Call(t.Context(), json.RawMessage(fmt.Sprintf(`{"goal_id":%d,"evidence_id":%d}`, goal, proof)), nil)
			if !out.IsError || !strings.Contains(out.Flatten(), "결제 금액을 바꿔 주문하기") {
				t.Errorf("the planner was told: %s", out.Flatten())
			}
			return err
		},
		"held until then": func(t *testing.T, planner *ToolSet, _, _ int64) error {
			all, err := planner.closeProvenGoals()
			if all || planner.GoalMet {
				t.Error("the task ends")
			}
			return err
		},
	} {
		t.Run(how, func(t *testing.T) {
			d, task, goal, _ := coverTask(t, 0)
			store := d.Exploration(task.ExplorationID)
			proven, err := store.ProvenGoals()
			if err != nil {
				t.Fatal(err)
			}
			planner := NewToolSet(store, "planner")
			if err := planner.rememberGoals(); err != nil {
				t.Fatal(err)
			}
			edit, err := d.Begin() // as UpdateGoalPayload does it
			if err != nil {
				t.Fatal(err)
			}
			defer edit.Rollback()
			for _, query := range []string{
				`UPDATE exploration_nodes SET payload='{"text":"결제 금액을 바꿔 주문하기"}' WHERE id=$1`,
				`DELETE FROM exploration_edges WHERE rel='proves' AND dst_id=$1`,
			} {
				if _, err := edit.Exec(query, goal); err != nil {
					t.Fatal(err)
				}
			}
			done := make(chan error, 1)
			go func() { done <- end(t, planner, goal, proven[goal][0]) }()
			for waits := 0; waits == 0; time.Sleep(10 * time.Millisecond) {
				if err := d.QueryRow(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND wait_event<>'advisory'`).Scan(&waits); err != nil {
					t.Fatal(err)
				}
			}
			if err := edit.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			node, err := store.GetNode(goal)
			if err != nil {
				t.Fatal(err)
			}
			if proven, err = store.ProvenGoals(); err != nil || node.State != "open" || len(proven[goal]) != 0 {
				t.Errorf("the edited goal is %s with %d proofs (%v)", node.State, len(proven[goal]), err)
			}
		})
	}
}

// TestDeletedTests: the app does not hand out again what the user deleted, and the task can
// end without it.
func TestDeletedTests(t *testing.T) {
	for _, how := range []string{"soft", "hard"} {
		t.Run(how, func(t *testing.T) {
			d, task, _, last := coverTask(t, 3)
			store := d.Exploration(task.ExplorationID)
			id, err := store.AddIntent(map[string]any{"summary": "x", "wstg_tests": last}, 5, nil, "planner")
			if err != nil {
				t.Fatal(err)
			}
			if how == "soft" {
				_, err = store.SoftDeleteIntent(id, "계정이 잠깁니다")
			} else {
				_, err = store.CancelIntent(id)
			}
			if err != nil {
				t.Fatal(err)
			}
			planner := NewToolSet(store, "planner")
			planner.SetCoverTests(true)
			if raw, _ := json.Marshal(planner.graphOverviewData()["tests"]); !strings.Contains(string(raw), `"untested":{}`) || strings.Count(string(raw), last[0]) != 1 {
				t.Errorf("the planner sees %s", raw)
			}
			if met, asked, _ := planOnce(t, d, task, TaskClock{}); !met || asked != 0 {
				t.Errorf("ended %v, asked the model %d times", met, asked)
			}
			for _, n := range mustNodes(t, store, db.KindIntent) {
				if n.ID != id {
					t.Errorf("handed out again: %s", n.Payload)
				}
			}
			// The planner may, when the user wants it after all.
			if _, err := planner.addOneIntent(intentItem{Summary: "다시", Tests: json.RawMessage(`"` + last[0] + `"`)}); err != nil {
				t.Fatal(err)
			}
			if g, err := loadTestGaps(store); err != nil || !slices.Equal(g.Active, last[:1]) {
				t.Error(g, err)
			}
		})
	}
}

func TestBundleTests(t *testing.T) {
	seen := map[string]bool{}
	bundles := bundleTests(wstg.Tests)
	for i, bundle := range bundles {
		if len(bundle) > testsPerIntent || len(bundle) < 3 && i < len(bundles)-1 {
			t.Errorf("bundle %d has %d tests", i, len(bundle))
		}
		for _, test := range bundle {
			if seen[test.Code] {
				t.Errorf("%s twice", test.Code)
			}
			seen[test.Code] = true
		}
	}
	if len(seen) != len(wstg.Tests) {
		t.Errorf("%d of %d tests", len(seen), len(wstg.Tests))
	}
}
