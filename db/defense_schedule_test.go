package db

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// A defense that stops noticing what it noticed is told of once, whatever comes between.
func TestDefenseRegression(t *testing.T) {
	d, fid := purpleDB(t)
	source := defenseExecutionSource(t, d)
	if _, err := d.SaveDefensePlan(t.Context(), fid, purplePlan()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid) })
	events := func() (n int, last string) {
		t.Helper()
		if err := d.QueryRow(`SELECT count(*),COALESCE(max(snapshot->>'summary'),'') FROM notification_events WHERE finding_id=$1 AND kind=$2`, fid, notify.EventDefenseRegressed).Scan(&n, &last); err != nil {
			t.Fatal(err)
		}
		return
	}
	regressed := func() int64 {
		t.Helper()
		out, err := d.GetPurpleOverview(t.Context(), 1, 100, "regressed")
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range out.Items {
			if item.FindingID == fid && item.Regression == "" {
				t.Error("on the list without a word on what it lost")
			}
		}
		return out.Total
	}
	run := func(alert bool, action string) *DefenseExecution {
		t.Helper()
		e := completeDefenseExecutionFixture(t, d, createDefenseExecutionFixture(t, d, fid, defenseExecutionInput(t, d, fid, source.ID)))
		if _, err := d.SaveDefenseAssessment(t.Context(), fid, e.ID, defenseExecutionEvidence(e, alert, action)); err != nil {
			t.Fatal(err)
		}
		e, err := d.GetDefenseExecution(t.Context(), fid, e.ID)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	before := regressed()

	if e := run(false, "allowed"); e.Regression != "" { // the first one: nothing to lose
		t.Fatalf("first run: %q", e.Regression)
	}
	if e := run(true, "blocked"); e.Regression != "" {
		t.Fatalf("a better one: %q", e.Regression)
	}
	if e := run(true, "unknown"); e.Regression != "" { // says nothing on blocking
		t.Fatalf("without a verdict on blocking: %q", e.Regression)
	}
	lost := run(false, "allowed")
	if lost.Regression != "detection+prevention" {
		t.Fatalf("lost both: %q", lost.Regression)
	}
	n, summary := events()
	if n != 1 || strings.Count(summary, "이번 실행") != 2 || !strings.Contains(summary, "탐지하지 못했습니다") || !strings.Contains(summary, "차단하지 못했습니다") {
		t.Errorf("%d events, %q", n, summary)
	}
	if got := regressed(); got != before+1 {
		t.Errorf("%d on the list, want %d", got, before+1)
	}
	// Reading the same logs again does not tell it twice; an alert that turns up takes it back.
	if _, err := d.SaveDefenseAssessment(t.Context(), fid, lost.ID, defenseExecutionEvidence(lost, false, "allowed")); err != nil {
		t.Fatal(err)
	}
	if n, _ := events(); n != 1 {
		t.Errorf("told %d times", n)
	}
	if _, err := d.SaveDefenseAssessment(t.Context(), fid, lost.ID, defenseExecutionEvidence(lost, true, "blocked")); err != nil {
		t.Fatal(err)
	}
	if e, err := d.GetDefenseExecution(t.Context(), fid, lost.ID); err != nil || e.Regression != "" {
		t.Errorf("after the alert turned up: %q %v", e.Regression, err)
	}
	// Still missed in the next one: only the run that lost it says so.
	if e := run(false, "blocked"); e.Regression != "detection" {
		t.Errorf("lost the alert: %q", e.Regression)
	}
	if e := run(false, "blocked"); e.Regression != "" {
		t.Errorf("missed again: %q", e.Regression)
	}
	if n, _ := events(); n != 2 {
		t.Errorf("told %d times", n)
	}
}

func TestDefenseSchedule(t *testing.T) {
	d, fid := purpleDB(t)
	schedule := func() *DefenseSchedule {
		t.Helper()
		out, err := d.GetFindingDefense(t.Context(), fid)
		if err != nil {
			t.Fatal(err)
		}
		return out.Schedule
	}
	due := func() (found bool) {
		t.Helper()
		list, err := d.DueDefenseSchedules(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range list {
			found = found || s.FindingID == fid && s.SourceID == 7
		}
		return
	}
	in := func(days int) bool {
		s := schedule()
		left := time.Until(s.NextAt)
		return left > time.Duration(days)*24*time.Hour-time.Minute && left <= time.Duration(days)*24*time.Hour+time.Minute
	}

	if schedule() != nil {
		t.Fatal("a schedule nobody set")
	}
	if err := d.SetDefenseSchedule(t.Context(), fid, 7, 8); !errors.Is(err, ErrDefenseSchedule) || !errors.Is(err, ErrDefenseInvalid) {
		t.Errorf("8 days: %v", err)
	}
	if err := d.SetDefenseSchedule(t.Context(), fid+1000000, 7, 7); !errors.Is(err, ErrFindingNotFound) {
		t.Errorf("no such finding: %v", err)
	}
	if err := d.SetDefenseSchedule(t.Context(), fid, 7, 30); err != nil || !in(30) || due() {
		t.Fatalf("%+v %v", schedule(), err)
	}
	if _, err := d.Exec(`UPDATE finding_defense_schedules SET next_at=now() WHERE finding_id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	if !due() {
		t.Error("not due at its time")
	}
	if _, _, _, err := d.TriageFinding(t.Context(), fid, StatusChange{Status: "false_positive"}); err != nil {
		t.Fatal(err)
	}
	if due() {
		t.Error("a wrong report is tested again")
	}
	if _, _, _, err := d.TriageFinding(t.Context(), fid, StatusChange{Status: "fixed"}); err != nil {
		t.Fatal(err)
	}
	if !due() {
		t.Error("a repaired one is not")
	}
	if err := d.AdvanceDefenseSchedule(t.Context(), fid, "연결 없음", time.Hour); err != nil || schedule().Note != "연결 없음" || time.Until(schedule().NextAt) > time.Hour || due() {
		t.Errorf("after a failure: %+v %v", schedule(), err)
	}
	if err := d.AdvanceDefenseSchedule(t.Context(), fid, "", time.Hour); err != nil || schedule().Note != "" || !in(30) {
		t.Errorf("after a start: %+v %v", schedule(), err)
	}
	if err := d.SetDefenseSchedule(t.Context(), fid, 0, 0); err != nil || schedule() != nil {
		t.Errorf("turned off: %+v %v", schedule(), err)
	}
}
