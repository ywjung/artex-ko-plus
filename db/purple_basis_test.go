package db

import (
	"slices"
	"testing"
)

// What someone wrote down is never counted as what a run showed, and every count on the
// dashboard is the length of the list it opens.
func TestDefenseVerdictSaysWhatItRestsOn(t *testing.T) {
	d, id := purpleDB(t)
	ctx := t.Context()
	source := defenseExecutionSource(t, d)
	if _, err := d.SaveDefensePlan(ctx, id, purplePlan()); err != nil {
		t.Fatal(err)
	}
	listed := func(filter string) (ids []int64, total int64) {
		t.Helper()
		for page := 1; ; page++ {
			got, err := d.GetPurpleOverview(ctx, page, 100, filter)
			if err != nil {
				t.Fatalf("%q: %v", filter, err)
			}
			for _, item := range got.Items {
				ids = append(ids, item.FindingID)
			}
			if total = got.Total; len(got.Items) < 100 {
				return ids, total
			}
		}
	}
	expect := func(what, basis, result string, lists ...string) {
		t.Helper()
		flow, err := d.GetAegisOverview(ctx)
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int64{"checked": flow.Flow.Checked, "manual": flow.Flow.Manual, "missed": flow.Flow.Missed, "unchecked": flow.Flow.Open - flow.Flow.Checked - flow.Flow.Manual}
		for filter, count := range counts {
			ids, total := listed(filter)
			if total != count || int64(len(ids)) != count {
				t.Errorf("%s: %s counts %d, its list says %d and has %d", what, filter, count, total, len(ids))
			}
			if slices.Contains(ids, id) != slices.Contains(lists, filter) {
				t.Errorf("%s: in list %s: %v", what, filter, slices.Contains(ids, id))
			}
		}
		all, err := d.GetPurpleOverview(ctx, 1, 1, "")
		if err != nil {
			t.Fatal(err)
		}
		if item := all.Items[0]; item.FindingID != id || item.Basis != basis || item.Result != result {
			t.Errorf("%s: %q %q, want %q %q", what, all.Items[0].Basis, all.Items[0].Result, basis, result)
		}
	}
	record := func(detection string) {
		t.Helper()
		state, err := d.GetFindingDefense(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		in := purpleObservation(state)
		in.Detection, in.Prevention = detection, "blocked"
		if _, err := d.AddDefenseValidation(ctx, id, in); err != nil {
			t.Fatal(err)
		}
	}
	judge := func(e *DefenseExecution, detection string) {
		t.Helper()
		if _, err := d.Exec(`INSERT INTO finding_defense_assessments(finding_id,execution_id,detection,prevention,reasons,recommendations,evidence)
			VALUES($1,$2,$3,'inconclusive','[]','[]','{}')`, id, e.ID, detection); err != nil {
			t.Fatal(err)
		}
	}

	expect("only a plan", "", "", "unchecked")
	record("missed")
	expect("written down", "manual", "missed", "manual", "missed")

	e := createDefenseExecutionFixture(t, d, id, defenseExecutionInput(t, d, id, source.ID))
	expect("a run under way decides nothing yet", "manual", "missed", "manual", "missed")
	completeDefenseExecutionFixture(t, d, e)
	expect("nor does one whose logs were not read", "manual", "missed", "manual", "missed")
	judge(e, "detected")
	expect("the run is newer", "run", "detected", "checked")
	record("missed")
	expect("a record after the run", "manual", "missed", "manual", "missed")
	judge(e, "missed")
	expect("the logs read again", "run", "missed", "checked", "missed")
	record("not_tested")
	expect("a record without a verdict", "run", "missed", "checked", "missed")
	record("detected")
	judge(e, "inconclusive")
	expect("a newer run without a verdict", "", "", "unchecked")

	if _, err := d.Exec(`UPDATE findings SET status='fixed' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	expect("closed", "", "")
	if _, err := d.GetPurpleOverview(ctx, 1, 20, "nonsense"); err != ErrDefenseInvalid {
		t.Errorf("unknown filter: %v", err)
	}
}
