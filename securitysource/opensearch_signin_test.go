package securitysource

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// failures is n refused sign-ins of an address, a second apart from a minute
// on, as the account name gives for each.
func failures(o *outcomeRecords, ip string, from, n int, account func(int) string) {
	for i := range n {
		doc := outcomeDoc(401, 50, "allowed")
		doc["user"] = account(i)
		r := o.add(doc, OverviewFields{Status: "status", Action: "action", User: "user"}, "Login failure", "low", ip, "/login", "",
			minute(from).Add(time.Duration(i)*time.Second), false)
		r.docID = fmt.Sprintf("%s-%d-%d", ip, from, i)
	}
}

func always(account string) func(int) string { return func(int) string { return account } }

func TestSignInProbes(t *testing.T) {
	many := func(i int) string { return fmt.Sprintf("user%d@lab.test", i) }
	spray := func(succeeded, accounts int, by ...string) OverviewAnomaly {
		a := OverviewAnomaly{Kind: AnomalyPasswordSpray, Subject: "10.0.0.1", Succeeded: succeeded, Accounts: accounts}
		for _, account := range by {
			a.SucceededBy = append(a.SucceededBy, OverviewTerm{Key: account, Count: 1})
		}
		return a
	}
	attack := OverviewAnomaly{Kind: AnomalyAccountAttack, Subject: "admin@lab.test"}
	for name, tc := range map[string]struct {
		records   func(o *outcomeRecords)
		anomalies []OverviewAnomaly
		want      []string // ip account after-until spray
	}{
		"an owner who mistyped": {records: func(o *outcomeRecords) { failures(o, "10.0.0.1", 0, 9, always("admin@lab.test")) }},
		"guessing one account": {records: func(o *outcomeRecords) { failures(o, "10.0.0.1", 0, 24, always("admin@lab.test")) },
			want: []string{"10.0.0.1 admin@lab.test 03:00:09-04:00:23 false"}},
		// The same requests matched by a second rule are still nine.
		"each request once": {records: func(o *outcomeRecords) {
			failures(o, "10.0.0.1", 0, 9, always("admin@lab.test"))
			failures(o, "10.0.0.1", 0, 9, always("admin@lab.test"))
		}},
		"two sittings are not added up": {records: func(o *outcomeRecords) {
			failures(o, "10.0.0.1", 0, 6, always("admin@lab.test"))
			failures(o, "10.0.0.1", 90, 6, always("admin@lab.test"))
		}},
		"an account others attack too": {records: func(o *outcomeRecords) {
			failures(o, "10.0.0.1", 0, 3, always("admin@lab.test"))
			failures(o, "10.0.0.2", 0, 2, always("admin@lab.test"))
			failures(o, "10.0.0.3", 0, 3, always("jim@lab.test"))
		}, anomalies: []OverviewAnomaly{attack}, want: []string{"10.0.0.1 admin@lab.test 03:00:02-04:00:02 false"}},
		"many accounts": {records: func(o *outcomeRecords) { failures(o, "10.0.0.1", 0, 12, many) },
			anomalies: []OverviewAnomaly{spray(1, 12, "jim@lab.test")}, want: []string{"10.0.0.1 jim@lab.test 03:00:09-04:00:11 true"}},
		"an office behind one address": {records: func(o *outcomeRecords) { failures(o, "10.0.0.1", 0, 12, many) },
			anomalies: []OverviewAnomaly{spray(40, 12, "jim@lab.test")}},
		"ARTEX's own": {records: func(o *outcomeRecords) {
			failures(o, "10.0.0.1", 0, 24, always("admin@lab.test"))
			for _, r := range o.list {
				r.origin = OriginARTEX
			}
		}},
		"not an address": {records: func(o *outcomeRecords) { failures(o, "gateway", 0, 24, always("admin@lab.test")) }},
		"no account":     {records: func(o *outcomeRecords) { failures(o, "10.0.0.1", 0, 24, always("")) }},
	} {
		o := &outcomeRecords{}
		tc.records(o)
		var got []string
		for _, p := range o.signInProbes(tc.anomalies) {
			got = append(got, fmt.Sprintf("%s %s %s-%s %t", p.ip, p.account, p.after.Format("15:04:05"), p.until.Format("15:04:05"), p.spray))
			if !slices.Equal(p.paths, []string{"/login"}) {
				t.Errorf("%s: paths = %v", name, p.paths)
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: probes = %q, want %q", name, got, tc.want)
		}
	}
	// The latest are kept when there are too many.
	o := &outcomeRecords{}
	for i := range signInProbes + 5 {
		failures(o, fmt.Sprintf("10.0.1.%d", i), i, signInFailures, always("admin@lab.test"))
	}
	if got := o.signInProbes(nil); len(got) != signInProbes || got[0].ip != fmt.Sprintf("10.0.1.%d", signInProbes+4) {
		t.Fatalf("%d probes from %s", len(got), got[0].ip)
	}
}

// TestSignInIncident: a guessed sign-in is the furthest stage of the incident
// its failures are in, raises it to high and reopens a review that did not
// see it.
func TestSignInIncident(t *testing.T) {
	o := &outcomeRecords{}
	failures(o, "10.0.0.1", 60, 24, always("admin@lab.test"))
	at := minute(70)
	o.list = append(o.list, &outcomeRecord{sourceIP: "10.0.0.1", at: at, success: true,
		signIn: &SignIn{Account: "admin@lab.test", At: at, Failures: 24}})
	// Within an hour of the sign-in, not of the last failure: one incident.
	failures(o, "10.0.0.1", 125, 1, always("jim@lab.test"))
	list, total := o.incidents(incidentAt, minute(600))
	if total != 1 {
		t.Fatalf("%d incidents", total)
	}
	i := list[0]
	if i.Count != 25 || i.Stage != StageSuccess || i.Success == nil || !i.Success.Equal(at) || i.Chain != nil || len(i.Rules) != 1 || i.Rules[0].Count != 25 ||
		i.Rules[0].Stage != StageAttempt || i.Outcomes != (OverviewOutcomes{Rejected: 25}) || !slices.Equal(i.SignIns, []SignIn{{Account: "admin@lab.test", At: at, Failures: 24}}) {
		t.Fatalf("incident = %+v", i)
	}
	// Login failure 25 times 7, a guessed sign-in 60.
	if i.Risk != (OverviewRisk{Score: 67, Level: RiskLevelHigh, Detections: 7, Success: 60}) {
		t.Fatalf("risk = %+v", i.Risk)
	}
	review := IncidentReview{StartedAt: i.Start, DetectionTriage: DetectionTriage{Status: TriageClosed, ReviewedThrough: minute(65), UpdatedAt: minute(66)}}
	i.ApplyReviews([]IncidentReview{review}, nil)
	if i.State != TriageStateReopened || i.New != 2 {
		t.Fatalf("reviewed before the sign-in: %s, %d new", i.State, i.New)
	}
	i.ApplyReviews(nil, func(string) *DetectionTriage {
		return &DetectionTriage{Status: TriageClosed, ReviewedThrough: minute(300), UpdatedAt: minute(300)}
	})
	if i.State != TriageStateNew {
		t.Fatalf("closed by its groups, which do not show the sign-in: %s", i.State)
	}
	// Reconnaissance before it makes it a chain; it ranks with one anyway.
	o.list = append(o.list, &outcomeRecord{rule: "Scanner", level: "medium", sourceIP: "10.0.0.1", at: minute(50), recon: true, size: -1})
	list, _ = o.incidents(incidentAt, minute(600))
	if c := list[0].Chain; c == nil || *c != (IncidentChain{Recon: minute(50), Attempt: minute(60), Success: at}) {
		t.Fatalf("chain = %+v", c)
	}
	attackers, _ := o.attackers(nil)
	if a := attackers[0]; a.Stage != StageSuccess || !a.Success.Equal(at) || a.Detections != 26 || len(a.SignIns) != 1 || !a.Last.Equal(minute(125)) ||
		a.Risk != (OverviewRisk{Score: 82, Level: RiskLevelHigh, Detections: 22, Success: 60}) { // Scanner 15, Login failure 7
		t.Fatalf("attacker = %+v", a)
	}
	ranked := []OverviewIncident{{SourceIP: "a", Stage: StageSuccess, Risk: OverviewRisk{Score: 100}}, {SourceIP: "b", Stage: StageSuccess, SignIns: i.SignIns}}
	if SortIncidents(ranked); ranked[0].SourceIP != "b" {
		t.Fatal("a guessed sign-in comes before a suspected success")
	}
}

// TestOverviewSignIns reads the failures from the findings and asks the logs
// once for the sign-in that followed.
func TestOverviewSignIns(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	start, end := at.Add(-time.Hour), at.Add(2*time.Hour)
	docs := make([]map[string]any, 11)
	for i := range docs {
		source, _ := json.Marshal(map[string]any{"@timestamp": at.Add(time.Duration(i) * time.Second).Format(time.RFC3339Nano), "path": "/login",
			"status": 401, "source_ip": "10.0.0.7", "user": "admin@lab.test", "event": map[string]any{"dataset": "web.audit"}})
		docs[i] = map[string]any{"index": "logs-web-1", "id": fmt.Sprint("a", i), "found": true, "document": string(source)}
	}
	in := at.Add(5 * time.Minute)
	answer := func(w http.ResponseWriter) {
		_, _ = w.Write(overviewSearch(0, map[string]any{"probes": map[string]any{"buckets": map[string]any{"0": map[string]any{"doc_count": 2,
			"first": map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_index": "logs-web-1", "_id": "ok",
				"_source": map[string]any{"@timestamp": in.Format(time.RFC3339Nano)}}}}}}}}}))
	}
	searches := 0
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_plugins/_security_analytics/findings/_search" {
			_, _ = w.Write(osFindings(overviewFinding("f1", at, "Login failure", []string{"low", "attack.credential_access"}, docs...)))
			return
		}
		searches++
		body := decodeSearchBody(t, r)
		raw, _ := json.Marshal(body)
		probe := func(path ...string) any {
			return jsonAt(body, append([]string{"aggs", "probes", "filters", "filters", "0", "bool", "filter"}, path...)...)
		}
		if jsonAt(body, "size") != float64(0) || probe("0", "term", "source_ip") != "10.0.0.7" || probe("1", "term", "user") != "admin@lab.test" ||
			probe("2", "range", "@timestamp", "gt") != "2026-12-20T03:00:09Z" || probe("2", "range", "@timestamp", "lt") != "2026-12-20T04:00:10Z" ||
			fmt.Sprint(probe("3", "terms", "path")) != "[/login]" || jsonAt(body, "query", "bool", "filter", "1", "range", "status", "gte") != float64(200) ||
			jsonAt(body, "query", "bool", "filter", "2", "term", "event.dataset") != "web.audit" {
			t.Errorf("sign-in search = %s", raw)
		}
		answer(w)
	})
	c, err := validateOpenSearch(c)
	if err != nil {
		t.Fatal(err)
	}
	stream := LogStream{Index: "logs-web-*", Sourcetype: "web.audit", Kind: "alert", Findings: "artex_web"}
	plans := appendFindingsPlan(nil, stream, start, end)
	out := &Overview{Start: start, End: end, Fields: OverviewFields{SourceIP: "source_ip", Path: "path", Status: "status", User: "user"}}
	read := func() *OverviewDetections {
		return overviewDetections(t.Context(), c, auth, plans, out, overviewTimeline{start: start, end: end, step: 30 * time.Minute}, nil, false, nil)
	}
	d := read()
	// The same index and dataset twice is one search.
	if err := d.addSignIns(t.Context(), c, auth, append(plans, plans...), out.Fields, nil); err != nil || searches != 1 {
		t.Fatalf("%d searches, %v", searches, err)
	}
	list, _ := d.records.incidents(start, end)
	if len(list) != 1 || !slices.Equal(list[0].SignIns, []SignIn{{Account: "admin@lab.test", At: in, Failures: 11}}) || list[0].Count != 11 {
		t.Fatalf("incidents = %+v", list)
	}
	// Without an account field nothing is asked; a refused search is an error.
	if err := read().addSignIns(t.Context(), c, auth, plans, OverviewFields{SourceIP: "source_ip"}, nil); err != nil || searches != 1 {
		t.Fatalf("no account: %d searches, %v", searches, err)
	}
	answer = func(w http.ResponseWriter) { http.Error(w, "no", http.StatusForbidden) }
	if err := read().addSignIns(t.Context(), c, auth, plans, out.Fields, nil); err == nil {
		t.Fatal("a refused search passed")
	}
	answer = func(w http.ResponseWriter) { _, _ = w.Write(overviewSearch(0, map[string]any{})) }
	if err := read().addSignIns(t.Context(), c, auth, plans, out.Fields, nil); err == nil || !strings.Contains(err.Error(), "형식") {
		t.Fatalf("a malformed answer = %v", err)
	}
}

func TestSignInOnManyAccounts(t *testing.T) {
	o := &outcomeRecords{}
	failures(o, "10.0.0.1", 0, 14, func(i int) string { return fmt.Sprintf("user%d@lab.test", i%12) })
	p := signInProbe{ip: "10.0.0.1", account: "jim@lab.test", spray: true, failed: o.list}
	if got := *p.signIn(minute(5)); got != (SignIn{Account: "jim@lab.test", At: minute(5), Failures: 14, Accounts: 12}) {
		t.Fatalf("sign-in = %+v", got)
	}
	// Failures after it do not count towards it.
	if got := *p.signIn(minute(0).Add(4 * time.Second)); got.Failures != 5 || got.Accounts != 5 {
		t.Fatalf("early sign-in = %+v", got)
	}
}
