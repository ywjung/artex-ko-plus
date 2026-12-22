package securitysource

import (
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"
)

var incidentAt = time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)

func minute(m int) time.Time { return incidentAt.Add(time.Duration(m) * time.Minute) }

type incidentHit struct {
	minute      int
	rule, level string
	recon       bool
	status      int
	ip, origin  string
}

func incidentRecords(hits ...incidentHit) *outcomeRecords {
	o := &outcomeRecords{}
	for _, h := range hits {
		if h.ip == "" {
			h.ip = "10.0.0.1"
		}
		doc := outcomeDoc(h.status, 100, "allowed")
		doc["target"] = "juice-shop:3000"
		o.add(doc, OverviewFields{Status: "status", Action: "action", Target: "target"}, h.rule, h.level, h.ip, "/p"+h.rule[:1], h.origin, minute(h.minute), h.recon)
	}
	return o
}

// TestIncidents splits addresses' detections where they pause for an hour,
// keeps each one's rules in order, and lists a whole chain first.
func TestIncidents(t *testing.T) {
	o := incidentRecords(
		// Read out of order: the findings of each rule come together.
		incidentHit{minute: 124, rule: "SQL injection", level: "high", status: 500},
		incidentHit{minute: 126, rule: "SQL injection", level: "high", status: 200},
		incidentHit{minute: 120, rule: "Scanner", level: "medium", recon: true, status: 404},
		incidentHit{minute: 127, rule: "Scanner", level: "medium", recon: true, status: 404},
		// An hour's pause before it, less a minute: still one incident.
		incidentHit{minute: 186, rule: "FTP access", level: "low", status: 200},
		// The same address much earlier: another incident.
		incidentHit{minute: 10, rule: "SQL injection", level: "high", status: 403},
		incidentHit{minute: 200, rule: "Scanner", level: "medium", recon: true, status: 404, ip: "10.0.0.2"},
		// ARTEX's own diagnosis and documents without an address are no incident.
		incidentHit{minute: 30, rule: "SQL injection", level: "high", status: 200, ip: "10.0.0.3", origin: OriginARTEX},
	)
	o.list = append(o.list, &outcomeRecord{rule: "Scanner", level: "medium", at: minute(5)})
	list, total := o.incidents(incidentAt, minute(24*60))
	var order []string
	for _, i := range list {
		order = append(order, fmt.Sprintf("%s %s-%s %d %s", i.SourceIP, i.Start.Format("15:04"), i.End.Format("15:04"), i.Count, i.Stage))
	}
	if want := []string{"10.0.0.1 05:00-06:06 5 success", "10.0.0.1 03:10-03:10 1 attempt", "10.0.0.2 06:20-06:20 1 recon"}; total != 3 || !slices.Equal(order, want) {
		t.Fatalf("incidents = %q (total %d)", order, total)
	}
	got := list[0]
	if got.Chain == nil || *got.Chain != (IncidentChain{Recon: minute(120), Attempt: minute(124), Success: minute(126)}) {
		t.Fatalf("chain = %+v", got.Chain)
	}
	success := minute(126)
	if want := []IncidentRule{
		{Rule: "Scanner", Level: "medium", Stage: StageRecon, Count: 2, First: minute(120), Last: minute(127), Outcomes: OverviewOutcomes{Rejected: 2}},
		{Rule: "SQL injection", Level: "high", Stage: StageSuccess, Count: 2, First: minute(124), Last: minute(126), Success: &success,
			Outcomes: OverviewOutcomes{OK: 1, Error: 1, Success: 1}},
		{Rule: "FTP access", Level: "low", Stage: StageAttempt, Count: 1, First: minute(186), Last: minute(186), Outcomes: OverviewOutcomes{OK: 1}},
	}; !reflect.DeepEqual(got.Rules, want) {
		t.Fatalf("rules = %+v", got.Rules)
	}
	// Scanner twice 16, SQL injection twice 33, FTP access 5, a success 30.
	if got.Risk != (OverviewRisk{Score: 84, Level: RiskLevelHigh, Detections: 54, Success: 30}) || got.Level != "high" || got.Target != "juice-shop:3000" ||
		!got.Recon.Equal(minute(120)) || !got.Attempt.Equal(minute(124)) || !got.Success.Equal(success) || got.Cut || got.Ongoing || got.State != TriageStateNew {
		t.Fatalf("incident = %+v", got)
	}
	// The early one began within an hour of the range's start: it may have
	// begun before it.
	if !list[1].Cut || list[1].Chain != nil {
		t.Fatalf("early incident = %+v", list[1])
	}
	if late, _ := o.incidents(incidentAt, minute(230)); !late[0].Ongoing || !late[2].Ongoing || late[1].Ongoing {
		t.Fatalf("ongoing = %v %v %v", late[0].Ongoing, late[1].Ongoing, late[2].Ongoing)
	}
}

func TestIncidentChain(t *testing.T) {
	recon := func(m int) incidentHit {
		return incidentHit{minute: m, rule: "Scanner", level: "medium", recon: true, status: 404}
	}
	attack := func(m, status int) incidentHit {
		return incidentHit{minute: m, rule: "SQL injection", level: "high", status: status}
	}
	for name, tc := range map[string]struct {
		hits []incidentHit
		want *IncidentChain
	}{
		"in order":            {[]incidentHit{recon(0), attack(5, 500), attack(6, 200)}, &IncidentChain{minute(0), minute(5), minute(6)}},
		"first try answered":  {[]incidentHit{recon(0), attack(5, 200)}, &IncidentChain{minute(0), minute(5), minute(5)}},
		"never answered":      {[]incidentHit{recon(0), attack(5, 403)}, nil},
		"no reconnaissance":   {[]incidentHit{attack(5, 200)}, nil},
		"reconnaissance last": {[]incidentHit{attack(5, 200), recon(6)}, nil},
		"the same request":    {[]incidentHit{recon(5), attack(5, 200)}, nil},
		"too long between":    {[]incidentHit{recon(0), attack(31, 200)}, nil},
		// The scan far before it does not count, the one near it does.
		"a later scan":      {[]incidentHit{recon(0), attack(2, 403), recon(40), attack(50, 200)}, &IncidentChain{minute(40), minute(50), minute(50)}},
		"a later success":   {[]incidentHit{attack(0, 200), recon(10), attack(20, 200)}, &IncidentChain{minute(10), minute(20), minute(20)}},
		"at the window end": {[]incidentHit{recon(0), attack(30, 200)}, &IncidentChain{minute(0), minute(30), minute(30)}},
	} {
		if got := incidentChain(incidentRecords(tc.hits...).list); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: chain = %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestIncidentReviews(t *testing.T) {
	list, _ := incidentRecords(
		incidentHit{minute: 100, rule: "Scanner", level: "medium", recon: true, status: 404},
		incidentHit{minute: 130, rule: "SQL injection", level: "high", status: 403},
		incidentHit{minute: 140, rule: "SQL injection", level: "high", status: 403},
	).incidents(incidentAt, minute(600))
	review := func(start, through int, status, verdict string, saved int) IncidentReview {
		return IncidentReview{StartedAt: minute(start), DetectionTriage: DetectionTriage{Status: status, Verdict: verdict,
			ReviewedThrough: minute(through), UpdatedAt: minute(saved)}}
	}
	group := func(through map[string]int, verdicts map[string]string) func(string) *DetectionTriage {
		return func(rule string) *DetectionTriage {
			m, ok := through[rule]
			if !ok {
				return nil
			}
			return &DetectionTriage{Status: TriageClosed, Verdict: verdicts[rule], ReviewedThrough: minute(m), UpdatedAt: minute(m)}
		}
	}
	both := map[string]string{"Scanner": "test", "SQL injection": "test"}
	for name, tc := range map[string]struct {
		reviews []IncidentReview
		group   func(string) *DetectionTriage
		state   string
		fresh   int
		verdict string
		groups  bool
	}{
		"none":             {state: TriageStateNew},
		"closed":           {reviews: []IncidentReview{review(100, 140, TriageClosed, "benign", 141)}, state: TriageStateClosed, verdict: "benign"},
		"went on":          {reviews: []IncidentReview{review(100, 130, TriageClosed, "benign", 131)}, state: TriageStateReopened, fresh: 1, verdict: "benign"},
		"looking":          {reviews: []IncidentReview{review(100, 130, TriageInProgress, "", 131)}, state: TriageStateInProgress, fresh: 1},
		"back to new":      {reviews: []IncidentReview{review(100, 140, TriageOpen, "", 141)}, state: TriageStateNew},
		"began before":     {reviews: []IncidentReview{review(0, 60, TriageClosed, "benign", 61)}, state: TriageStateReopened, fresh: 3, verdict: "benign"},
		"another incident": {reviews: []IncidentReview{review(0, 40, TriageClosed, "benign", 41)}, state: TriageStateNew},
		"latest saved wins": {reviews: []IncidentReview{review(100, 140, TriageClosed, "test", 150), review(100, 140, TriageClosed, "benign", 145)},
			state: TriageStateClosed, verdict: "test"},
		"every group closed": {group: group(map[string]int{"Scanner": 100, "SQL injection": 300}, both), state: TriageStateClosed, verdict: "test", groups: true},
		"verdicts differ": {group: group(map[string]int{"Scanner": 100, "SQL injection": 140},
			map[string]string{"Scanner": "benign", "SQL injection": "true_positive"}), state: TriageStateClosed, groups: true},
		"a group not closed":     {group: group(map[string]int{"SQL injection": 300}, both), state: TriageStateNew},
		"a group closed earlier": {group: group(map[string]int{"Scanner": 100, "SQL injection": 130}, both), state: TriageStateNew},
		// Closing a later incident set the groups: nobody looked at this one.
		"groups of another incident": {reviews: []IncidentReview{review(250, 300, TriageClosed, "test", 301)},
			group: group(map[string]int{"Scanner": 300, "SQL injection": 300}, both), state: TriageStateNew},
		// The incident's own review says more than its groups do.
		"own review first": {reviews: []IncidentReview{review(100, 140, TriageInProgress, "", 141)},
			group: group(map[string]int{"Scanner": 300, "SQL injection": 300}, both), state: TriageStateInProgress},
	} {
		i := list[0]
		i.ApplyReviews(tc.reviews, tc.group)
		verdict := ""
		if i.Review != nil {
			verdict = i.Review.Verdict
		}
		if i.State != tc.state || i.New != tc.fresh || verdict != tc.verdict || i.ByGroups != tc.groups {
			t.Errorf("%s: %s, %d new, verdict %q, by groups %v", name, i.State, i.New, verdict, i.ByGroups)
		}
	}
	closed, open := list[0], list[0]
	closed.State, closed.Chain, open.Stage = TriageStateClosed, &IncidentChain{}, StageRecon
	sorted := []OverviewIncident{closed, open}
	if SortIncidents(sorted); sorted[0].State == TriageStateClosed {
		t.Error("a closed incident came before an open one")
	}
}

func TestIncidentHandling(t *testing.T) {
	change := func(start, through int, status string, saved int) IncidentChange {
		return IncidentChange{StartedAt: minute(start), ReviewedThrough: minute(through), Status: status, At: minute(saved)}
	}
	at := func(m int) *time.Time { t := minute(m); return &t }
	for name, tc := range map[string]struct {
		state   string
		changes []IncidentChange
		kept    int
		want    *IncidentHandling
	}{
		"nobody looked": {state: TriageStateNew},
		"taken up then closed": {TriageStateClosed, []IncidentChange{change(100, 140, TriageInProgress, 150), change(100, 140, TriageClosed, 200)},
			2, &IncidentHandling{Detected: minute(100), Started: at(150), Closed: at(200)}},
		"closed at once": {TriageStateClosed, []IncidentChange{change(100, 140, TriageClosed, 200)},
			1, &IncidentHandling{Detected: minute(100), Started: at(200), Closed: at(200)}},
		// Editing the note of a closed incident does not close it later.
		"note edited": {TriageStateClosed, []IncidentChange{change(100, 140, TriageClosed, 200), change(100, 140, TriageClosed, 900)},
			2, &IncidentHandling{Detected: minute(100), Started: at(200), Closed: at(200)}},
		"went on and closed again": {TriageStateClosed, []IncidentChange{change(100, 130, TriageClosed, 135), change(100, 140, TriageClosed, 210)},
			2, &IncidentHandling{Detected: minute(100), Started: at(135), Closed: at(210)}},
		"went on": {TriageStateReopened, []IncidentChange{change(100, 130, TriageClosed, 135)},
			1, &IncidentHandling{Detected: minute(100), Started: at(135)}},
		"put back": {TriageStateNew, []IncidentChange{change(100, 140, TriageOpen, 150)}, 1, &IncidentHandling{Detected: minute(100)}},
		// The range cut the incident's start off; the review remembers it.
		"began before the range": {TriageStateInProgress, []IncidentChange{change(20, 60, TriageInProgress, 65)},
			1, &IncidentHandling{Detected: minute(20), Started: at(65)}},
		"another incident": {TriageStateNew, []IncidentChange{change(0, 40, TriageClosed, 45), change(200, 210, TriageClosed, 215)}, 0, nil},
	} {
		i := OverviewIncident{Start: minute(100), End: minute(140), State: tc.state}
		i.ApplyHistory(tc.changes)
		if len(i.History) != tc.kept || !reflect.DeepEqual(i.Handling, tc.want) {
			t.Errorf("%s: %d changes, %+v, want %d, %+v", name, len(i.History), i.Handling, tc.kept, tc.want)
		}
	}
	// Closed by its triage groups: when is known, who took it up is not.
	i := OverviewIncident{Start: minute(100), End: minute(140), State: TriageStateClosed, ByGroups: true,
		Review: &IncidentReview{DetectionTriage: DetectionTriage{UpdatedAt: minute(170)}}}
	if i.ApplyHistory(nil); !reflect.DeepEqual(i.Handling, &IncidentHandling{Detected: minute(100), Closed: at(170)}) {
		t.Errorf("by groups: %+v", i.Handling)
	}
}
