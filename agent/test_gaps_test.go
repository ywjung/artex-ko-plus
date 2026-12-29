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
	defer d.Close()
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
	if n, err := planner.addGapIntents(plenty); err != nil || n != gapIntents {
		t.Fatal(n, err)
	}
	if n, err := planner.addGapIntents(plenty); err != nil || n != 0 {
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
	if n, err := planner.addGapIntents(WithTaskClock(t.Context(), late)); err != nil || n != 0 {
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
