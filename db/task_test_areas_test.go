package db

import (
	"maps"
	"slices"
	"testing"
)

func testExploration(t *testing.T) (*DB, *ExplorationStore) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("test", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	return d, d.Exploration(expID)
}

func intentWithTests(t *testing.T, es *ExplorationStore, state string, tests ...string) int64 {
	t.Helper()
	id, err := es.AddIntent(map[string]any{"summary": "x", "wstg_tests": tests}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := es.SetIntentState(id, state); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestTestProgress: an intent has tried its tests when it came to its end. One that the
// user stopped or deleted, or that no model answered, has not.
func TestTestProgress(t *testing.T) {
	_, es := testExploration(t)
	for _, state := range []string{"open", "running", "paused", "done", "exhausted", "stopped", "blocked"} {
		intentWithTests(t, es, state, state)
	}
	noModel := intentWithTests(t, es, "running", "no model")
	if err := es.SetIntentBlockedReason(noModel, IntentBlockedLLMDown); err != nil {
		t.Fatal(err)
	}
	if _, err := es.SoftDeleteIntent(intentWithTests(t, es, "open", "deleted", "stopped"), "reason"); err != nil {
		t.Fatal(err)
	}
	if none, err := es.LastIntentHadNoModel(); err != nil || !none {
		t.Fatal(none, err) // the deletion says nothing of the model
	}
	intentWithTests(t, es, "done")
	if none, err := es.LastIntentHadNoModel(); err != nil || none {
		t.Fatal(none, err)
	}
	// Deleted for good, with an intent that came of it.
	parent, child := intentWithTests(t, es, "running", "erased", "erased"), intentWithTests(t, es, "open", "erased with it")
	fact := mustNode(t, es, KindFact, "fact")
	mustLink(t, es, parent, RelYields, fact)
	mustLink(t, es, fact, RelDerivedFrom, child)
	for _, id := range []int64{parent, intentWithTests(t, es, "open"), intentWithTests(t, es, "paused", "erased", "erased later")} {
		if _, err := es.CancelIntent(id); err != nil {
			t.Fatal(err)
		}
	}
	got, err := es.TestProgress()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		got  map[string]bool
		want []string
	}{
		"active":  {got.Active, []string{"no model", "open", "running"}},
		"paused":  {got.Paused, []string{"paused"}},
		"removed": {got.Removed, []string{"deleted", "erased", "erased later", "erased with it", "stopped"}},
		"done":    {got.Done, nil},
	} {
		if codes := slices.Sorted(maps.Keys(c.got)); !slices.Equal(codes, c.want) {
			t.Errorf("%s: %q, want %q", name, codes, c.want)
		}
	}
	if want := map[string]int{"done": 1, "exhausted": 1, "stopped": 1, "blocked": 1}; !maps.Equal(got.Tries, want) {
		t.Errorf("tries %v, want %v", got.Tries, want)
	}
}

// TestEditedGoalIsJudgedAnew: what proved a goal says nothing of another one.
func TestEditedGoalIsJudgedAnew(t *testing.T) {
	_, es := testExploration(t)
	for _, state := range []string{"open", "met"} {
		goal, err := es.AddNode(KindGoal, map[string]any{"text": "관리자 권한 얻기"}, 0, state, "user", nil)
		if err != nil {
			t.Fatal(err)
		}
		mustLink(t, es, mustNode(t, es, KindFact, "fact"), RelProves, goal)
		for _, edit := range []struct {
			text, state string
			proofs      int
		}{{"관리자 권한 얻기", state, 1}, {"결제 금액을 바꿔 주문하기", "open", 0}} {
			if err := es.UpdateGoalPayload(goal, edit.text, "SQL Injection"); err != nil {
				t.Fatal(err)
			}
			node, err := es.GetNode(goal)
			if err != nil {
				t.Fatal(err)
			}
			proven, err := es.ProvenGoals()
			if err != nil {
				t.Fatal(err)
			}
			if node.State != edit.state || len(proven[goal]) != edit.proofs {
				t.Errorf("a goal that is %s, now %q: %s with %d proofs, want %s with %d", state, edit.text, node.State, len(proven[goal]), edit.state, edit.proofs)
			}
		}
	}
	if err := es.UpdateGoalPayload(mustIntent(t, es, "x"), "y", ""); err == nil {
		t.Error("an intent was edited as a goal")
	}
}

// TestProveGoal: evidence proves the text that was judged, and no other one.
func TestProveGoal(t *testing.T) {
	_, es := testExploration(t)
	goal, err := es.AddGoal(map[string]any{"text": "관리자 권한 얻기"}, "user")
	if err != nil {
		t.Fatal(err)
	}
	fact := mustNode(t, es, KindFact, "fact")
	for _, c := range []struct {
		text    string
		met, ok bool
		state   string
		proofs  int
	}{
		{"결제 금액을 바꿔 주문하기", true, false, "open", 0},
		{"관리자 권한 얻기", false, true, "open", 1},
		{"관리자 권한 얻기", true, true, "met", 1},
	} {
		ok, err := es.ProveGoal(goal, c.text, fact, c.met)
		if err != nil {
			t.Fatal(err)
		}
		node, err := es.GetNode(goal)
		if err != nil {
			t.Fatal(err)
		}
		proven, err := es.ProvenGoals()
		if err != nil {
			t.Fatal(err)
		}
		if ok != c.ok || node.State != c.state || len(proven[goal]) != c.proofs {
			t.Errorf("%q, met %v: %v, %s with %d proofs, want %v, %s with %d", c.text, c.met, ok, node.State, len(proven[goal]), c.ok, c.state, c.proofs)
		}
	}
	if ok, err := es.ProveGoal(mustIntent(t, es, "x"), "", fact, true); ok || err != nil {
		t.Error("an intent was proven as a goal: ", err)
	}
}

// TestStartedIntents: only what a worker once began, however much waits before it.
func TestStartedIntents(t *testing.T) {
	_, es := testExploration(t)
	begun := intentWithTests(t, es, "open")
	if ok, err := es.ClaimIntent(begun, "w"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := es.SetIntentState(begun, "open"); err != nil {
		t.Fatal(err)
	}
	for range 25 {
		if _, err := es.AddIntent(map[string]any{"summary": "x"}, 9, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := es.StartedIntents(20); err != nil || len(got) != 1 || got[0].ID != begun {
		t.Fatal(got, err)
	}
}
