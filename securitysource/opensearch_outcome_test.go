package securitysource

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestRequestOutcome(t *testing.T) {
	for _, tc := range []struct{ status, action, want string }{
		{"200", "allowed", OutcomeOK},
		{"204", "", OutcomeOK},
		{"200", "Blocked", OutcomeBlocked}, // the action wins over the status
		{"403", "deny", OutcomeBlocked},
		{"403", "allowed", OutcomeRejected}, // an upstream 403 is no block
		{"404", "", OutcomeRejected},
		{"500", "", OutcomeError},
		{"302", "", OutcomeOther},
		{"", "", OutcomeOther},
		{"abc", "", OutcomeOther},
	} {
		if got := requestOutcome(tc.status, tc.action); got != tc.want {
			t.Errorf("requestOutcome(%q, %q) = %s, want %s", tc.status, tc.action, got, tc.want)
		}
	}
}

func outcomeDoc(status any, size any, action string) map[string]any {
	doc := map[string]any{"status": json.Number(fmt.Sprint(status)), "action": action}
	if size != nil {
		doc["response_bytes"] = json.Number(fmt.Sprint(size))
	}
	return doc
}

// TestOutcomeAttackers: each address's furthest stage, with the time each
// stage was first seen, and the anomalies that name addresses.
func TestOutcomeAttackers(t *testing.T) {
	at := time.Date(2026, 12, 22, 3, 0, 0, 0, time.UTC)
	f := OverviewFields{Status: "status", Action: "action"}
	o := &outcomeRecords{}
	add := func(rule, level, ip string, minute int, recon bool, status int, origin string) {
		o.add(outcomeDoc(status, 100, "allowed"), f, rule, level, ip, "/p", origin, at.Add(time.Duration(minute)*time.Minute), recon)
	}
	// Scanned, tried, then an attempt was answered.
	add("Scanner", "medium", "10.0.0.1", 0, true, 404, "")
	add("SQL injection", "high", "10.0.0.1", 5, false, 500, "")
	add("SQL injection", "high", "10.0.0.1", 6, false, 200, "")
	// Tried, every attempt refused; a low rule's 200 is no success.
	add("Path traversal", "medium", "10.0.0.2", 1, false, 403, "")
	add("FTP access", "low", "10.0.0.2", 2, false, 200, "")
	// Only scanned, though the scanner got 200s.
	add("Scanner", "medium", "10.0.0.3", 3, true, 200, "")
	// ARTEX's own diagnosis, answered.
	add("SQL injection", "high", "10.0.0.4", 4, false, 200, OriginARTEX)
	attackers, total := o.attackers([]OverviewAnomaly{
		{Kind: AnomalyPathScan, Severity: "medium", Subject: "10.0.0.5", Count: 40},
		{Kind: AnomalyAuthFailures, Severity: "high", Subject: "10.0.0.6", Count: 30},
		// The same failures, counted by account: an attempt, and no more risk.
		{Kind: AnomalyPasswordSpray, Severity: "medium", Subject: "10.0.0.6", Count: 30, Accounts: 30},
		// An account is nobody's address.
		{Kind: AnomalyAccountAttack, Severity: "high", Subject: "admin@lab.test", Count: 30, SourceCount: 9},
		{Kind: AnomalyAttackTool, Severity: "medium", Subject: "sqlmap", Count: 9, Sources: []OverviewTerm{{"10.0.0.1", 9}}},
		// ARTEX explains it all: it names nobody.
		{Kind: AnomalyPathScan, Severity: "high", Subject: "10.0.0.7", Count: 25, Artex: 25},
	})
	got := map[string]OverviewAttacker{}
	var order []string
	for _, a := range attackers {
		got[a.SourceIP] = a
		order = append(order, a.SourceIP)
	}
	// Riskiest first; at equal risk the further stage, then the more severe.
	if total != 6 || !slices.Equal(order, []string{"10.0.0.1", "10.0.0.6", "10.0.0.2", "10.0.0.3", "10.0.0.5", "10.0.0.4"}) {
		t.Fatalf("order = %v (total %d)", order, total)
	}
	ptr := func(minute int) *time.Time { t := at.Add(time.Duration(minute) * time.Minute); return &t }
	want := OverviewAttacker{SourceIP: "10.0.0.1", Stage: StageSuccess, Level: "high", Recon: ptr(0), Attempt: ptr(5), Success: ptr(6),
		Last: ptr(6), Detections: 3, Outcomes: OverviewOutcomes{OK: 1, Rejected: 1, Error: 1, Success: 1},
		Rules: []OverviewTerm{{"SQL injection", 2}, {"Scanner", 1}}, Anomalies: []string{AnomalyAttackTool},
		// Scanner 15, SQL injection twice 33, the attack tool 15, a success 30.
		Risk: OverviewRisk{Score: 93, Level: RiskLevelHigh, Detections: 48, Anomalies: 15, Success: 30}}
	if !reflect.DeepEqual(got["10.0.0.1"], want) {
		t.Fatalf("10.0.0.1 = %+v\nwant %+v", got["10.0.0.1"], want)
	}
	if a := got["10.0.0.2"]; a.Stage != StageAttempt || a.Success != nil || a.Outcomes.OK != 1 || a.Outcomes.Success != 0 || a.Level != "medium" {
		t.Fatalf("10.0.0.2 = %+v", a)
	}
	if a := got["10.0.0.3"]; a.Stage != StageRecon || a.Attempt != nil || a.Outcomes.Success != 0 {
		t.Fatalf("10.0.0.3 = %+v", a)
	}
	// ARTEX's own diagnosis adds no risk, though it was answered.
	if a := got["10.0.0.4"]; a.Stage != StageSuccess || !a.ARTEXOnly() || a.Artex != 1 || a.Risk != (OverviewRisk{Level: RiskLevelLow}) {
		t.Fatalf("10.0.0.4 = %+v", a)
	}
	if a := got["10.0.0.5"]; a.Stage != StageRecon || a.Detections != 0 || a.Last != nil || !slices.Equal(a.Anomalies, []string{AnomalyPathScan}) {
		t.Fatalf("10.0.0.5 = %+v", a)
	}
	if a := got["10.0.0.6"]; a.Stage != StageAttempt || a.Attempt != nil || !slices.Equal(a.Anomalies, []string{AnomalyAuthFailures, AnomalyPasswordSpray}) ||
		a.Risk != (OverviewRisk{Score: 30, Level: RiskLevelMedium, Anomalies: 30}) {
		t.Fatalf("10.0.0.6 = %+v", a)
	}
}

// TestOverviewDetectionsOutcomes reads findings whose documents carry a
// status, an action and a response size, compares the suspected successes
// with their paths' usual answers in one search, and counts the outcomes per
// rule and group.
func TestOverviewDetectionsOutcomes(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	start, end := at.Add(-time.Hour), at.Add(time.Hour)
	doc := func(id, ip, path string, status, size int, action string) map[string]any {
		source, _ := json.Marshal(map[string]any{"id": id, "@timestamp": at.Format(time.RFC3339Nano), "path": path, "status": status,
			"source_ip": ip, "response_bytes": size, "action": action, "event": map[string]any{"dataset": "web.audit"}})
		return map[string]any{"index": "logs-web-1", "id": id, "found": true, "document": string(source)}
	}
	sizes := 0
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_plugins/_security_analytics/findings/_search":
			_, _ = w.Write(osFindings(
				overviewFinding("f1", at, "SQL injection", []string{"high", "attack.initial_access"},
					doc("a1", "10.0.0.7", "/search", 200, 48_000, "allowed"), // a dump
					doc("a2", "10.0.0.7", "/search", 200, 900, "allowed"),    // an ordinary page
					doc("a3", "10.0.0.7", "/search", 500, 300, "allowed"),
					doc("a4", "10.0.0.8", "/login", 401, 50, "allowed"),
					doc("a5", "10.0.0.8", "/login", 200, 700, "blocked")),
				overviewFinding("f2", at, "Scanner", []string{"medium", "attack.reconnaissance"},
					doc("a6", "10.0.0.9", "/", 200, 90_000, "allowed")),
			))
		case "/logs-web-*/_search":
			sizes++
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			// Only the suspected successes' paths, their 2xx answers in the
			// range, within the stream's dataset.
			if fmt.Sprint(jsonAt(body, "aggs", "paths", "terms", "include")) != "[/search]" ||
				jsonAt(body, "aggs", "paths", "terms", "field") != "path" ||
				jsonAt(body, "aggs", "paths", "aggs", "size", "percentiles", "field") != "response_bytes" ||
				jsonAt(body, "query", "bool", "filter", "1", "range", "status", "gte") != float64(200) ||
				jsonAt(body, "query", "bool", "filter", "2", "term", "event.dataset") != "web.audit" {
				t.Errorf("size search = %s", raw)
			}
			_, _ = w.Write(overviewSearch(0, map[string]any{"paths": map[string]any{"buckets": []map[string]any{
				{"key": "/search", "doc_count": 80, "size": map[string]any{"values": map[string]any{"50.0": 1200}}}}}}))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c, err := validateOpenSearch(c)
	if err != nil {
		t.Fatal(err)
	}
	plans := appendFindingsPlan(nil, LogStream{Index: "logs-web-*", Sourcetype: "web.audit", Kind: "alert", Findings: "artex_web"}, start, end)
	out := &Overview{Start: start, End: end, Fields: OverviewFields{SourceIP: "source_ip", Path: "path", Status: "status", Action: "action"}}
	tl := overviewTimeline{start: start, end: end, step: 30 * time.Minute}
	d := overviewDetections(t.Context(), c, auth, plans, out, tl, nil, false, nil)
	if sizes != 1 || d.SizeField != "response_bytes" || len(out.Warnings) != 0 {
		t.Fatalf("size searches %d, field %q, warnings %v", sizes, d.SizeField, out.Warnings)
	}
	rules := map[string]OverviewOutcomes{}
	for _, r := range d.Rules {
		rules[r.Name] = r.Outcomes
	}
	if want := (OverviewOutcomes{OK: 2, Blocked: 1, Rejected: 1, Error: 1, Success: 2, Large: 1}); rules["SQL injection"] != want {
		t.Fatalf("SQL injection outcomes = %+v, want %+v", rules["SQL injection"], want)
	}
	if want := (OverviewOutcomes{OK: 1}); rules["Scanner"] != want {
		t.Fatalf("Scanner outcomes = %+v, want %+v", rules["Scanner"], want)
	}
	// The group with a suspected success leads, though another is as severe
	// and as recent.
	var order []string
	for _, g := range d.Groups {
		order = append(order, fmt.Sprintf("%s/%s/%d/%d", g.Rule, g.SourceIP, g.Outcomes.Success, g.Outcomes.Large))
	}
	if !slices.Equal(order, []string{"SQL injection/10.0.0.7/2/1", "SQL injection/10.0.0.8/0/0", "Scanner/10.0.0.9/0/0"}) {
		t.Fatalf("groups = %v", order)
	}
}

// A failed size comparison leaves the outcomes, without large, and says so.
func TestOverviewDetectionsSizeFailure(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	start, end := at.Add(-time.Hour), at.Add(time.Hour)
	source, _ := json.Marshal(map[string]any{"@timestamp": at.Format(time.RFC3339Nano), "path": "/search", "status": 200,
		"source_ip": "10.0.0.7", "response_bytes": 90_000})
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_plugins/_security_analytics/findings/_search" {
			_, _ = w.Write(osFindings(overviewFinding("f1", at, "SQL injection", []string{"high"},
				map[string]any{"index": "logs-web-1", "id": "a1", "found": true, "document": string(source)})))
			return
		}
		http.Error(w, `{"error":{"type":"illegal_argument_exception","reason":"Field [response_bytes] of type [keyword] is not supported"}}`,
			http.StatusBadRequest)
	})
	c, err := validateOpenSearch(c)
	if err != nil {
		t.Fatal(err)
	}
	plans := appendFindingsPlan(nil, LogStream{Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}, start, end)
	out := &Overview{Start: start, End: end, Fields: OverviewFields{SourceIP: "source_ip", Path: "path", Status: "status"}}
	d := overviewDetections(t.Context(), c, auth, plans, out, overviewTimeline{start: start, end: end, step: 30 * time.Minute}, nil, false, nil)
	if d == nil || d.SizeField != "" || len(out.Warnings) != 1 || d.Rules[0].Outcomes != (OverviewOutcomes{OK: 1, Success: 1}) {
		t.Fatalf("detections %+v, warnings %v", d, out.Warnings)
	}
}

func TestRiskRule(t *testing.T) {
	for _, tc := range []struct {
		level       string
		count, want int
	}{
		{"high", 1, 30},
		{"high", 2, 33},
		{"high", 6, 45},
		{"high", 600, 45}, // repeats raise a rule's points by half at most
		{"low", 3, 6},
		{"critical", 1, 50},
		{"medium", 0, 0},
		{"unknown", 3, 0},
	} {
		if got := riskRule(tc.level, tc.count); got != tc.want {
			t.Errorf("riskRule(%s, %d) = %d, want %d", tc.level, tc.count, got, tc.want)
		}
	}
}

func TestRiskTally(t *testing.T) {
	var r riskTally
	if got := r.risk(); got != (OverviewRisk{Level: RiskLevelLow}) {
		t.Fatalf("empty = %+v", got)
	}
	r.rule("SQL injection", "high")
	r.rule("SQL injection", "medium") // one rule at two levels keeps the higher
	r.success, r.large = true, true
	if got := r.risk(); got != (OverviewRisk{Score: 83, Level: RiskLevelHigh, Detections: 33, Success: 50}) {
		t.Fatalf("success = %+v", got)
	}
	for _, name := range []string{"a", "b", "c"} {
		r.rule(name, "critical")
	}
	r.anomalies = 30
	if got := r.risk(); got.Score != RiskMax || got.Detections != 183 || got.Anomalies != 30 || got.Success != 50 {
		t.Fatalf("capped = %+v", got)
	}
	medium := riskTally{anomalies: 15}
	medium.rule("Scanner", "medium")
	if got := medium.risk(); got != (OverviewRisk{Score: 30, Level: RiskLevelMedium, Detections: 15, Anomalies: 15}) {
		t.Fatalf("medium = %+v", got)
	}
}
