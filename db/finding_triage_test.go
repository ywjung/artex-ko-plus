package db

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
)

func mustFinding(t *testing.T, d *DB, id int64) *DBFinding {
	t.Helper()
	f, err := d.GetFinding(id)
	if err != nil || f == nil {
		t.Fatalf("finding %d: %v, %v", id, f, err)
	}
	return f
}

func eventsOf(t *testing.T, d *DB, id int64, kind string) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id=$1 AND kind=$2`, id, kind).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestTriageRisk: a risk is accepted for a reason and until a day, both gone with the
// state; what was decided stays in the history.
func TestTriageRisk(t *testing.T) {
	d, id := retestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, id) })
	until := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	past := time.Now().Add(-time.Hour)
	for want, change := range map[error]StatusChange{
		ErrAcceptReason: {Status: FindingRiskAccepted, Reason: "  "},
		ErrAcceptUntil:  {Status: FindingRiskAccepted, Reason: "낡은 장비", Until: &past},
		ErrReasonLong:   {Status: FindingRiskAccepted, Reason: strings.Repeat("가", 2001)},
	} {
		if _, _, _, err := d.TriageFinding(t.Context(), id, change); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
	if f := mustFinding(t, d, id); f.Status != FindingPending || f.AcceptedReason != "" {
		t.Fatalf("a refused decision was kept: %+v", f)
	}
	if changes, err := d.FindingChanges(t.Context(), id); err != nil || len(changes) != 0 {
		t.Fatalf("a refused decision is in the history: %+v, %v", changes, err)
	}

	if _, _, _, err := d.TriageFinding(t.Context(), id, StatusChange{Status: FindingRiskAccepted, Reason: " 낡은 장비 ", Until: &until}); err != nil {
		t.Fatal(err)
	}
	f := mustFinding(t, d, id)
	if f.Status != FindingRiskAccepted || f.AcceptedReason != "낡은 장비" || f.AcceptedUntil == nil || !f.AcceptedUntil.Equal(until) || f.DueAt != nil {
		t.Fatalf("accepted: %+v", f)
	}
	// Kept as it is: the reason and the end stand.
	if _, _, _, err := d.TriageFinding(t.Context(), id, StatusChange{Status: FindingRiskAccepted}); err != nil {
		t.Fatal(err)
	}
	if f = mustFinding(t, d, id); f.AcceptedReason != "낡은 장비" || f.AcceptedUntil == nil {
		t.Fatalf("kept: %+v", f)
	}
	// Decided anew, without an end.
	if _, _, _, err := d.TriageFinding(t.Context(), id, StatusChange{Status: FindingRiskAccepted, Reason: "교체 예정"}); err != nil {
		t.Fatal(err)
	}
	if f = mustFinding(t, d, id); f.AcceptedReason != "교체 예정" || f.AcceptedUntil != nil {
		t.Fatalf("decided anew: %+v", f)
	}
	if _, _, _, err := d.TriageFinding(t.Context(), id, StatusChange{Status: FindingInProgress, Reason: "장비를 바꿨다"}); err != nil {
		t.Fatal(err)
	}
	if f = mustFinding(t, d, id); f.AcceptedReason != "" || f.DueAt == nil || time.Until(*f.DueAt) < 29*24*time.Hour {
		t.Fatalf("opened again: %+v", f)
	}
	changes, err := d.FindingChanges(t.Context(), id)
	if err != nil || len(changes) != 3 {
		t.Fatalf("history: %+v, %v", changes, err)
	}
	for i, want := range []FindingChange{
		{Before: FindingRiskAccepted, After: FindingInProgress, Reason: "장비를 바꿨다"},
		{Before: FindingRiskAccepted, After: FindingRiskAccepted, Reason: "교체 예정"},
		{Before: FindingPending, After: FindingRiskAccepted, Reason: "낡은 장비 (" + dayText(until) + "까지)"},
	} {
		got := changes[i]
		if got.Field != "status" || got.Actor != ChangeByUser || got.Before != want.Before || got.After != want.After || got.Reason != want.Reason || got.At.IsZero() {
			t.Fatalf("change %d: %+v, want %+v", i, got, want)
		}
	}
}

// TestSweepFindingDeadlines: an accepted risk is opened again when its end passes, and an
// open finding past its deadline is told of once for each deadline.
func TestSweepFindingDeadlines(t *testing.T) {
	d, id := retestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, id) })
	sweep := func() {
		t.Helper()
		if _, _, err := d.SweepFindingDeadlines(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	until := time.Now().Add(time.Hour)
	if _, _, _, err := d.TriageFinding(t.Context(), id, StatusChange{Status: FindingRiskAccepted, Reason: "낡은 장비", Until: &until}); err != nil {
		t.Fatal(err)
	}
	sweep()
	if f := mustFinding(t, d, id); f.Status != FindingRiskAccepted {
		t.Fatalf("opened before its end: %s", f.Status)
	}
	if _, err := d.Exec(`UPDATE findings SET accepted_until=now()-interval '1 minute',created_at=now()-interval '1 year' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	sweep()
	f := mustFinding(t, d, id)
	if f.Status != FindingConfirmed || f.AcceptedReason != "" || f.AcceptedUntil != nil {
		t.Fatalf("after its end: %+v", f)
	}
	changes, err := d.FindingChanges(t.Context(), id)
	if err != nil || changes[0].Actor != ChangeBySystem || !strings.Contains(changes[0].Reason, "낡은 장비") {
		t.Fatalf("history: %+v, %v", changes, err)
	}
	// The deadline counts from now, not from the day it was found.
	if f.DueAt == nil || f.DueAt.Before(time.Now()) || eventsOf(t, d, id, notify.EventFindingOverdue) != 0 {
		t.Fatalf("due %v", f.DueAt)
	}

	late := time.Now().Add(-48 * time.Hour)
	for want := 1; want <= 2; want++ {
		if found, err := d.SetFindingDue(t.Context(), id, &late); err != nil || !found {
			t.Fatal(found, err)
		}
		sweep()
		sweep()
		if n := eventsOf(t, d, id, notify.EventFindingOverdue); n != want {
			t.Fatalf("%d notices of a passed deadline, want %d", n, want)
		}
		late = late.Add(time.Hour)
	}
	if _, _, _, err := d.TriageFinding(t.Context(), id, StatusChange{Status: FindingFixed}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingDue(t.Context(), id, nil); !errors.Is(err, ErrDueStatus) {
		t.Fatalf("a deadline on a finished finding: %v", err)
	}
	if found, err := d.SetFindingDue(t.Context(), 1<<60, nil); err != nil || found {
		t.Fatal(found, err)
	}
}

// TestFindingDuePolicy: the days of each severity give the deadline, 0 gives none, and a
// day that was chosen stands over both.
func TestFindingDuePolicy(t *testing.T) {
	d, id := retestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, settingFindingDueDays) })
	days := func() float64 {
		t.Helper()
		f := mustFinding(t, d, id)
		if f.DueAt == nil {
			return 0
		}
		return f.DueAt.Sub(f.CreatedAt).Hours() / 24
	}
	if got := days(); got < 29.9 || got > 30.1 {
		t.Fatalf("a high one has %v days", got)
	}
	if n, err := d.SetFindingSeverity(id, SeverityCritical); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if got := days(); got < 6.9 || got > 7.1 {
		t.Fatalf("a critical one has %v days", got)
	}
	if err := d.SetFindingDuePolicy(FindingDuePolicy{Critical: 0, High: 5, Medium: 10, Low: 20}); err != nil {
		t.Fatal(err)
	}
	if got := days(); got != 0 {
		t.Fatalf("0 days gives a deadline: %v", got)
	}
	if err := d.SetFindingDuePolicy(FindingDuePolicy{Critical: -1}); err == nil {
		t.Fatal("negative days were kept")
	}
	if p, err := d.FindingDuePolicy(); err != nil || p.High != 5 || p.Low != 20 {
		t.Fatalf("%+v, %v", p, err)
	}
	chosen := time.Now().Add(72 * time.Hour).Truncate(time.Second)
	if _, err := d.SetFindingDue(t.Context(), id, &chosen); err != nil {
		t.Fatal(err)
	}
	if f := mustFinding(t, d, id); !f.DueChosen || f.DueAt == nil || !f.DueAt.Equal(chosen) {
		t.Fatalf("chosen: %v, %v", f.DueChosen, f.DueAt)
	}
	changes, err := d.FindingChanges(t.Context(), id)
	if err != nil || len(changes) != 2 || changes[0].Field != "due" || changes[1].Field != "severity" || changes[1].Before != SeverityHigh || changes[1].After != SeverityCritical {
		t.Fatalf("history: %+v, %v", changes, err)
	}
}

// TestFindingOrder: priority puts what is open before the rest, then the worst, then what
// was seen to work, then what the defense missed; and the due filters count open ones only.
func TestFindingOrder(t *testing.T) {
	d, first := retestDB(t)
	class := "order-test"
	add := func(severity, set string) int64 {
		t.Helper()
		id, err := d.AddFinding(0, 0, class, "순서", severity, "", "", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.DeleteFinding(id) })
		if set != "" {
			if _, err := d.Exec(`UPDATE findings SET `+set+` WHERE id=$1`, id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	closed := add(SeverityCritical, `status='fixed',due_at=now()-interval '9 days'`)
	low := add(SeverityLow, `due_at=now()-interval '1 day'`)
	inferred := add(SeverityHigh, `confidence='inferred'`)
	later := add(SeverityHigh, `confidence='observed',due_at=now()+interval '6 days'`)
	sooner := add(SeverityHigh, `confidence='observed',due_at=now()+interval '2 days'`)
	unmarked := add(SeverityHigh, ``)
	list := func(f FindingFilter) []int64 {
		t.Helper()
		f.VulnClass = class
		page, total, err := d.ListFindingsPage(f, 1, 50)
		if err != nil || total != len(page) {
			t.Fatal(total, len(page), err)
		}
		var ids []int64
		for _, f := range page {
			ids = append(ids, f.ID)
		}
		return ids
	}
	for name, tc := range map[string]struct {
		filter FindingFilter
		want   []int64
	}{
		"priority": {FindingFilter{Sort: "priority"}, []int64{sooner, later, unmarked, inferred, low, closed}},
		"due":      {FindingFilter{Sort: "due"}, []int64{low, sooner, later, inferred, unmarked, closed}},
		"overdue":  {FindingFilter{Due: FindingOverdue}, []int64{low}},
		"soon":     {FindingFilter{Due: FindingDueSoon, Sort: "due"}, []int64{sooner, later}},
	} {
		if got := list(tc.filter); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	if st, err := d.FindingStats(); err != nil || st.Overdue < 1 {
		t.Fatalf("%+v, %v", st, err)
	}
	_ = first
}
