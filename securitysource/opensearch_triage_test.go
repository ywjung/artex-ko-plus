package securitysource

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func triageFixture(at time.Time) OverviewDetectionGroup {
	groups := triageGroups{}
	for i := range 3 {
		groups.add("SQL injection", "high", "10.0.0.7", "/s", at.Add(time.Duration(i)*time.Minute), "", false)
	}
	list, _ := groups.list()
	return list[0]
}

// A review sets the state; matches after the latest one seen reopen a closed
// group, and are counted on one in progress.
func TestApplyTriage(t *testing.T) {
	at := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	g := triageFixture(at)
	if g.Count != 3 || !g.First.Equal(at) || !g.Last.Equal(at.Add(2*time.Minute)) || g.State != TriageStateNew ||
		!slices.Equal(g.Paths, []OverviewTerm{{"/s", 3}}) {
		t.Fatalf("group = %+v", g)
	}
	for _, tc := range []struct {
		status  string
		through time.Duration
		state   string
		fresh   int
	}{
		{TriageOpen, 2 * time.Minute, TriageStateNew, 0},
		{TriageInProgress, 2 * time.Minute, TriageStateInProgress, 0},
		{TriageInProgress, time.Minute, TriageStateInProgress, 1},
		{TriageClosed, 2 * time.Minute, TriageStateClosed, 0},
		{TriageClosed, 0, TriageStateReopened, 2},
		{TriageClosed, -time.Minute, TriageStateReopened, 3},
	} {
		g.ApplyTriage(&DetectionTriage{Status: tc.status, Verdict: "false_positive", ReviewedThrough: at.Add(tc.through)})
		if g.State != tc.state || g.New != tc.fresh || g.Triage == nil {
			t.Errorf("%s through +%v: state %s new %d, want %s %d", tc.status, tc.through, g.State, g.New, tc.state, tc.fresh)
		}
	}
	g.ApplyTriage(nil)
	if g.State != TriageStateNew || g.New != 0 || g.Triage != nil {
		t.Fatalf("unreviewed group = %+v", g)
	}
}

// A group of ARTEX's own requests waits as test traffic only while nobody
// reviewed it and no one else's request is in it.
func TestApplyTriageARTEX(t *testing.T) {
	at := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	groups := triageGroups{}
	groups.add("Scanner", "low", "10.0.0.8", "/", at, OriginARTEX, false)
	groups.add("Scanner", "low", "10.0.0.9", "/", at, OriginARTEX, false)
	groups.add("Scanner", "low", "10.0.0.9", "/", at, OriginUnverified, false)
	list, _ := groups.list()
	states := map[string]string{}
	for _, g := range list {
		states[g.SourceIP] = g.State
	}
	if states["10.0.0.8"] != TriageStateARTEX || states["10.0.0.9"] != TriageStateNew {
		t.Fatalf("states = %v", states)
	}
	g := list[len(list)-1]
	g.ApplyTriage(&DetectionTriage{Status: TriageClosed, Verdict: "test", ReviewedThrough: at})
	if g.State != TriageStateClosed {
		t.Fatalf("closed ARTEX group state = %s", g.State)
	}
}

// The queue: what needs a look first, then the most severe, then the latest;
// a long list keeps the most severe and latest groups.
func TestSortTriageGroups(t *testing.T) {
	at := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	groups := []OverviewDetectionGroup{
		{Rule: "a", Level: "low", State: TriageStateClosed, Last: at},
		{Rule: "b", Level: "low", State: TriageStateNew, Last: at},
		{Rule: "c", Level: "high", State: TriageStateNew, Last: at},
		{Rule: "d", Level: "high", State: TriageStateNew, Last: at.Add(time.Minute)},
		{Rule: "e", Level: "low", State: TriageStateReopened, Last: at},
		{Rule: "f", Level: "critical", State: TriageStateARTEX, Last: at},
		{Rule: "g", Level: "medium", State: TriageStateInProgress, Last: at},
	}
	SortTriageGroups(groups)
	var order string
	for _, g := range groups {
		order += g.Rule
	}
	if order != "edcbgaf" {
		t.Fatalf("queue order = %s", order)
	}

	many := triageGroups{}
	for i := range overviewTriageGroups + 5 {
		many.add("r", "low", fmt.Sprintf("10.0.%d.%d", i/250, i%250), "", at.Add(time.Duration(i)*time.Second), "", false)
	}
	many.add("r", "high", "10.9.9.9", "", at, "", false)
	list, truncated := many.list()
	if !truncated || len(list) != overviewTriageGroups || list[0].SourceIP != "10.9.9.9" || !list[1].Last.Equal(at.Add(time.Duration(overviewTriageGroups+4)*time.Second)) {
		t.Fatalf("truncated %v, %d groups, first %+v, second %+v", truncated, len(list), list[0], list[1])
	}
}
