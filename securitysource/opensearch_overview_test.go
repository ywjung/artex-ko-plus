package securitysource

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var overviewNow = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func overviewCaps(fields map[string]string) []byte {
	return overviewCapsOn([]string{"x"}, fields)
}

// overviewCapsOn answers _field_caps for an index name that resolved to these
// concrete indexes.
func overviewCapsOn(indices []string, fields map[string]string) []byte {
	out := map[string]any{}
	for name, kind := range fields {
		out[name] = map[string]any{kind: map[string]any{"type": kind, "searchable": true, "aggregatable": kind != "text"}}
	}
	b, _ := json.Marshal(map[string]any{"indices": indices, "fields": out})
	return b
}

func overviewSearch(total int, aggs map[string]any, hits ...map[string]any) []byte {
	var resp map[string]any
	_ = json.Unmarshal(osResponse(total, hits...), &resp)
	resp["aggregations"] = aggs
	b, _ := json.Marshal(resp)
	return b
}

func testBuckets(pairs ...any) map[string]any {
	buckets := []map[string]any{}
	for i := 0; i < len(pairs); i += 2 {
		buckets = append(buckets, map[string]any{"key": pairs[i], "doc_count": pairs[i+1]})
	}
	return map[string]any{"buckets": buckets}
}

func overviewFindingDoc(index, id string, at time.Time, sourceIP, path string) map[string]any {
	source, _ := json.Marshal(map[string]any{"id": id, "@timestamp": at.Format(time.RFC3339Nano), "path": path, "status": 200,
		"source_ip": sourceIP, "artex_verification_id": "run-1"})
	return map[string]any{"index": index, "id": id, "found": true, "document": string(source)}
}

func overviewFinding(id string, at time.Time, rule string, tags []string, docs ...map[string]any) map[string]any {
	return map[string]any{"id": id, "detectorId": "d1", "timestamp": at.UnixMilli(),
		"queries": []map[string]any{{"id": "rule-" + rule, "name": rule, "tags": tags}}, "document_list": docs}
}

// jsonAt follows keys into a decoded body; a number steps into an array.
func jsonAt(body map[string]any, keys ...string) any {
	var v any = body
	for _, k := range keys {
		if list, ok := v.([]any); ok {
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(list) {
				return nil
			}
			v = list[i]
			continue
		}
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

func TestOpenSearchOverview(t *testing.T) {
	start := overviewNow.Add(-24 * time.Hour)
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	var searched []string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/logs-web-*/_field_caps":
			fields := r.URL.Query().Get("fields")
			if !strings.Contains(fields, "source_ip") || !strings.Contains(fields, "path.keyword") || !strings.Contains(fields, "@timestamp") {
				t.Errorf("field_caps fields = %s", fields)
			}
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "text", "path.keyword": "keyword",
				"method": "keyword", "status": "integer", "source_ip": "ip", "action": "keyword", "artex_verification_id": "keyword"}))
		case r.URL.Path == "/logs-web-*/_search":
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			if jsonAt(body, "aggs", "previous") != nil {
				searched = append(searched, "baseline")
				// The window before the range is the query; the previous
				// period, of the range's length, a filter within it.
				if jsonAt(body, "size") != float64(0) ||
					jsonAt(body, "query", "bool", "filter", "0", "range", "@timestamp", "gte") != "2026-12-12T12:00:00.000Z" ||
					jsonAt(body, "query", "bool", "filter", "0", "range", "@timestamp", "lt") != "2026-12-19T12:00:00.000Z" ||
					jsonAt(body, "aggs", "previous", "filter", "range", "@timestamp", "gte") != "2026-12-18T12:00:00.000Z" ||
					jsonAt(body, "aggs", "previous", "aggs", "classes") == nil || jsonAt(body, "aggs", "seen_agents") != nil {
					t.Errorf("baseline body = %s", raw)
				}
				// Top list values and the path scan subject are looked up.
				if fmt.Sprint(jsonAt(body, "aggs", "seen_sources", "filter", "terms", "source_ip")) != "[10.0.0.7 10.0.0.8]" ||
					fmt.Sprint(jsonAt(body, "aggs", "seen_paths", "filter", "terms", "path.keyword")) != "[/ /rest/user/login]" {
					t.Errorf("baseline keys = %s", raw)
				}
				_, _ = w.Write(overviewSearch(500, map[string]any{
					"previous": map[string]any{"doc_count": 21, "source_count": map[string]any{"value": 3},
						"classes": testBuckets("client", 3, "server", 1), "auth": map[string]any{"doc_count": 2}},
					"seen_sources": map[string]any{"doc_count": 300, "keys": testBuckets("10.0.0.7", 300)},
					"seen_paths":   map[string]any{"doc_count": 409, "keys": testBuckets("/", 400, "/rest/user/login", 9)},
				}))
				return
			}
			searched = append(searched, "logs")
			if got := jsonAt(body, "aggs", "timeline", "date_histogram", "time_zone"); got != "+09:00" {
				t.Errorf("time_zone = %v", got)
			}
			if got := jsonAt(body, "aggs", "timeline", "date_histogram", "fixed_interval"); got != "1800s" {
				t.Errorf("fixed_interval = %v", got)
			}
			if got := jsonAt(body, "aggs", "paths", "terms", "field"); got != "path.keyword" {
				t.Errorf("path aggregation field = %v", got)
			}
			if jsonAt(body, "aggs", "user_agents") != nil || jsonAt(body, "aggs", "tools") != nil || jsonAt(body, "aggs", "classes") == nil ||
				jsonAt(body, "aggs", "artex") != nil {
				t.Errorf("aggregations do not follow the field caps: %s", raw)
			}
			if jsonAt(body, "aggs", "probes", "terms", "order", "paths") != "desc" ||
				jsonAt(body, "aggs", "probes", "aggs", "paths", "cardinality", "field") != "path.keyword" ||
				jsonAt(body, "aggs", "probes", "aggs", "client", "filter", "range", "status", "gte") != float64(400) {
				t.Errorf("probe aggregation = %v", jsonAt(body, "aggs", "probes"))
			}
			if src, _ := body["_source"].([]any); !slices.Contains(src, any("path")) || slices.Contains(src, any("path.keyword")) {
				t.Errorf("_source = %v", body["_source"])
			}
			filter, _ := jsonAt(body, "query", "bool", "filter").([]any)
			if len(filter) != 1 || !strings.Contains(string(raw), start.Format("2006-01-02T15:04:05")) {
				t.Errorf("an audit stream without a dataset is bounded only by time: %v", filter)
			}
			hit := osHit("logs-web-2026.12.20", "e1", at.Add(5*time.Minute),
				`{"@timestamp":"2026-12-20T03:05:00Z","path":"/rest/user/login","method":"POST","status":401,"source_ip":"10.0.0.7","action":"allowed","artex_verification_id":"run-1"}`)
			_, _ = w.Write(overviewSearch(42, map[string]any{
				"timeline": map[string]any{"buckets": []map[string]any{
					{"key": at.UnixMilli(), "doc_count": 30, "classes": testBuckets("client", 4, "server", 1)},
					// A key rounded differently still lands in its bucket.
					{"key": at.Add(10 * time.Minute).UnixMilli(), "doc_count": 2},
					{"key": start.Add(-time.Hour).UnixMilli(), "doc_count": 10},
				}},
				"classes":      testBuckets("client", 6, "server", 2),
				"status":       testBuckets(200, 30, 401, 5, 500, 2),
				"auth":         map[string]any{"doc_count": 5, "sources": testBuckets("10.0.0.7", 5)},
				"methods":      testBuckets("GET", 37, "POST", 5),
				"paths":        testBuckets("/", 20, "/rest/user/login", 5),
				"sources":      testBuckets("10.0.0.7", 40, "10.0.0.8", 2),
				"source_count": map[string]any{"value": 2},
				"actions":      testBuckets("allowed", 40, "blocked", 2),
				"run_count":    map[string]any{"value": 2},
				"probes": map[string]any{"buckets": []map[string]any{
					{"key": "10.0.0.8", "doc_count": 40, "paths": map[string]any{"value": 30}, "client": map[string]any{"doc_count": 25}},
					// Many paths, but almost all of them answered: not a scan.
					{"key": "10.0.0.7", "doc_count": 400, "paths": map[string]any{"value": 120}, "client": map[string]any{"doc_count": 30}},
				}},
				"runs": map[string]any{"buckets": []map[string]any{
					{"key": "run-2", "doc_count": 3, "first": map[string]any{"value": float64(at.Add(time.Hour).UnixMilli())},
						"last": map[string]any{"value": float64(at.Add(2 * time.Hour).UnixMilli())}, "actions": testBuckets("blocked", 2, "allowed", 1)},
					{"key": "run-1", "doc_count": 7, "first": map[string]any{"value": float64(at.UnixMilli())},
						"last": map[string]any{"value": float64(at.Add(time.Minute).UnixMilli())}, "actions": testBuckets("allowed", 7)},
				}},
			}, hit))
		case r.URL.Path == "/waf-alerts/_search":
			searched = append(searched, "alerts")
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			if !strings.Contains(string(raw), `"event.dataset":["waf.alert"]`) || body["size"] != float64(0) {
				t.Errorf("alert search = %s", raw)
			}
			_, _ = w.Write(overviewSearch(3, map[string]any{"timeline": testBuckets(at.UnixMilli(), 3)}))
		case r.URL.Path == "/_plugins/_security_analytics/findings/_search":
			searched = append(searched, "findings")
			q := r.URL.Query()
			if q.Get("detectorType") != "artex_web" || q.Get("startTime") != fmt.Sprint(start.UnixMilli()) ||
				q.Get("endTime") != fmt.Sprint(overviewNow.Add(15*time.Minute).UnixMilli()) {
				t.Errorf("findings query = %s", r.URL.RawQuery)
			}
			_, _ = w.Write(osFindings(
				overviewFinding("f1", at.Add(time.Minute), "SQL injection", []string{"high", "attack.initial_access", "attack.t1190"},
					overviewFindingDoc("logs-web-2026.12.20", "a1", at, "10.0.0.7", "/rest/products/search"),
					overviewFindingDoc("logs-web-2026.12.20", "a2", at.Add(time.Minute), "10.0.0.7", "/rest/products/search")),
				overviewFinding("f2", at.Add(time.Minute), "Scanner", []string{"low", "attack.reconnaissance", "attack.t1595.002"},
					overviewFindingDoc("logs-web-2026.12.20", "a3", at, "10.0.0.8", "/")),
				// Another detector's index, and a document from before the window.
				overviewFinding("f3", at, "Other", []string{"high"}, overviewFindingDoc("waf-2026.12.20", "b1", at, "10.0.0.9", "/")),
				overviewFinding("f4", start.Add(time.Minute), "Scanner", []string{"low"},
					overviewFindingDoc("logs-web-2026.12.19", "a0", start.Add(-time.Minute), "10.0.0.8", "/")),
				// A deleted document, reported again on the next detector run:
				// counted once, in the panel rather than as a page warning.
				overviewFinding("f5", at.Add(2*time.Minute), "Scanner", []string{"low"},
					map[string]any{"index": "logs-web-2026.12.20", "id": "gone", "found": false}),
				overviewFinding("f6", at.Add(7*time.Minute), "Scanner", []string{"low"},
					map[string]any{"index": "logs-web-2026.12.20", "id": "gone", "found": false}),
				// One document that two rules matched counts once under each.
				map[string]any{"id": "f7", "detectorId": "d1", "timestamp": at.Add(time.Minute).UnixMilli(),
					"queries": []map[string]any{
						{"id": "rule-Scanner", "name": "Scanner", "tags": []string{"low", "attack.reconnaissance", "attack.t1595.002"}},
						{"id": "rule-SQL injection", "name": "SQL injection", "tags": []string{"high", "attack.initial_access", "attack.t1190"}}},
					"document_list": []map[string]any{overviewFindingDoc("logs-web-2026.12.20", "a4", at, "10.0.0.8", "/rest/products/search")}},
			))
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	})
	c.Streams = []LogStream{
		{Index: "logs-web-*", Kind: "audit"},
		{Index: "waf-alerts", Sourcetype: "waf.alert", Kind: "alert"},
		{Index: "logs-web-*", Kind: "alert", Findings: "artex_web"},
	}
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{OffsetMinutes: 540, Now: overviewNow.Add(400 * time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(searched, []string{"logs", "baseline", "alerts", "findings"}) {
		t.Fatalf("requests = %v", searched)
	}
	if got.Range != "24h" || !got.Start.Equal(start) || !got.End.Equal(overviewNow) || got.Approximate || len(got.Warnings) != 0 {
		t.Fatalf("overview header = %+v", got)
	}
	if !slices.Equal(got.Indexes, []string{"logs-web-*", "waf-alerts"}) {
		t.Fatalf("indexes = %v", got.Indexes)
	}
	want := OverviewFields{Timestamp: "@timestamp", Dataset: "event.dataset", Path: "path.keyword", Method: "method", Status: "status",
		SourceIP: "source_ip", Action: "action", Run: "artex_verification_id"}
	if got.Fields != want {
		t.Fatalf("fields = %+v", got.Fields)
	}
	logs := got.Logs
	if logs.Total != 42 || *logs.ClientErrors != 6 || *logs.ServerErrors != 2 || *logs.AuthFailures != 5 || *logs.Sources != 2 || *logs.Runs != 2 {
		t.Fatalf("log counts = %+v", logs)
	}
	if len(logs.Timeline) != 48 || !logs.Timeline[0].Time.Equal(start) {
		t.Fatalf("timeline has %d buckets from %v", len(logs.Timeline), logs.Timeline[0].Time)
	}
	slot := logs.Timeline[int(at.Sub(start)/(30*time.Minute))]
	if slot.Total != 32 || slot.ClientErrors != 4 || slot.ServerErrors != 1 || logs.Timeline[0].Total != 10 {
		t.Fatalf("timeline slot = %+v, first = %+v", slot, logs.Timeline[0])
	}
	if logs.Status[0] != (OverviewTerm{"200", 30}) || logs.Paths[1].Key != "/rest/user/login" || logs.AuthSources[0] != (OverviewTerm{"10.0.0.7", 5}) {
		t.Fatalf("top lists = %+v %+v %+v", logs.Status, logs.Paths, logs.AuthSources)
	}
	if len(logs.RunList) != 2 || logs.RunList[0].ID != "run-2" || logs.RunList[0].Actions[0] != (OverviewTerm{"blocked", 2}) || !logs.RunList[1].First.Equal(at) {
		t.Fatalf("runs = %+v", logs.RunList)
	}
	if len(logs.Recent) != 1 || logs.Recent[0] != (OverviewEvent{Time: at.Add(5 * time.Minute), Index: "logs-web-2026.12.20", Method: "POST",
		Path: "/rest/user/login", Status: "401", SourceIP: "10.0.0.7", Action: "allowed", Run: "run-1"}) {
		t.Fatalf("recent = %+v", logs.Recent)
	}
	if !slices.Equal(logs.AnomalyChecks, []string{AnomalyRequestSpike, AnomalyErrorSpike, AnomalyAuthFailures, AnomalyPathScan}) {
		t.Fatalf("anomaly checks = %v", logs.AnomalyChecks)
	}
	if len(logs.Anomalies) != 1 || logs.Anomalies[0].Kind != AnomalyPathScan || logs.Anomalies[0].Subject != "10.0.0.8" ||
		logs.Anomalies[0].Paths != 30 || logs.Anomalies[0].Ratio != 0.625 || logs.Anomalies[0].Severity != "medium" {
		t.Fatalf("anomalies = %+v", logs.Anomalies)
	}
	b := logs.Baseline
	if b == nil || b.Requests != 500 || b.Previous.Total != 21 || *b.Previous.Sources != 3 || *b.Previous.ClientErrors != 3 ||
		*b.Previous.ServerErrors != 1 || *b.Previous.AuthFailures != 2 || !b.Previous.Start.Equal(start.Add(-24*time.Hour)) ||
		!b.Previous.End.Equal(start) || !b.Since.Equal(start.Add(-7*24*time.Hour)) {
		t.Fatalf("baseline = %+v", b)
	}
	if !slices.Equal(b.NewSources, []string{"10.0.0.8"}) || len(b.NewPaths) != 0 || len(b.NewUserAgents) != 0 || !logs.Anomalies[0].New {
		t.Fatalf("new = %v %v %v, anomaly %+v", b.NewSources, b.NewPaths, b.NewUserAgents, logs.Anomalies[0])
	}
	if got.Alerts.Total != 3 || !slices.Equal(got.Alerts.Streams, []string{"waf-alerts · waf.alert"}) {
		t.Fatalf("alerts = %+v", got.Alerts)
	}
	d := got.Detections
	if d.Total != 5 || d.Truncated || d.Missing != 1 {
		t.Fatalf("detections = %+v", d)
	}
	// Every request was answered 200: an attack's answer is a suspected
	// success, reconnaissance's is not. No document has a size field.
	sqli := OverviewRule{Name: "SQL injection", Level: "high", Count: 3, Last: at.Add(time.Minute),
		Sources: []OverviewTerm{{"10.0.0.7", 2}, {"10.0.0.8", 1}}, Outcomes: OverviewOutcomes{OK: 3, Success: 3}}
	scanner := OverviewRule{Name: "Scanner", Level: "low", Count: 2, Last: at, Sources: []OverviewTerm{{"10.0.0.8", 2}},
		Outcomes: OverviewOutcomes{OK: 2}}
	if len(d.Rules) != 2 || !reflect.DeepEqual(d.Rules[0], sqli) || !reflect.DeepEqual(d.Rules[1], scanner) || d.SizeField != "" {
		t.Fatalf("rules = %+v, size field %q", d.Rules, d.SizeField)
	}
	// Each source's progression: 10.0.0.8 scanned (a rule and the path scan
	// anomaly) before its attack was answered.
	ptr := func(t time.Time) *time.Time { return &t }
	// 10.0.0.8 also scanned, so it is riskier: low Scanner twice 5, SQL
	// injection 30, the path scan 15 and a success 30; 10.0.0.7's two SQL
	// injections are 30 and a tenth more.
	attackers := []OverviewAttacker{
		{SourceIP: "10.0.0.8", Stage: StageSuccess, Level: "high", Recon: ptr(at), Attempt: ptr(at), Success: ptr(at), Last: ptr(at),
			Detections: 3, Outcomes: OverviewOutcomes{OK: 3, Success: 1}, Rules: []OverviewTerm{{"Scanner", 2}, {"SQL injection", 1}},
			Anomalies: []string{AnomalyPathScan}, Risk: OverviewRisk{Score: 80, Level: RiskLevelHigh, Detections: 35, Anomalies: 15, Success: 30}},
		{SourceIP: "10.0.0.7", Stage: StageSuccess, Level: "high", Attempt: ptr(at), Success: ptr(at), Last: ptr(at.Add(time.Minute)),
			Detections: 2, Outcomes: OverviewOutcomes{OK: 2, Success: 2}, Rules: []OverviewTerm{{"SQL injection", 2}},
			Risk: OverviewRisk{Score: 63, Level: RiskLevelHigh, Detections: 33, Success: 30}},
	}
	if d.AttackerTotal != 2 || !reflect.DeepEqual(d.Attackers, attackers) {
		t.Fatalf("attackers = %+v (total %d)", d.Attackers, d.AttackerTotal)
	}
	if !slices.Equal(d.Tactics, []OverviewTerm{{"initial_access", 3}, {"reconnaissance", 2}}) ||
		!slices.Equal(d.Techniques, []OverviewTerm{{"T1190", 3}, {"T1595.002", 2}}) ||
		!slices.Equal(d.Levels, []OverviewTerm{{"high", 3}, {"low", 2}}) || !slices.Equal(d.Sources, []OverviewTerm{{"10.0.0.8", 3}, {"10.0.0.7", 2}}) {
		t.Fatalf("detection breakdown = %+v %+v %+v %+v", d.Tactics, d.Techniques, d.Levels, d.Sources)
	}
	if fslot := d.Timeline[int(at.Sub(start)/(30*time.Minute))]; fslot.Total != 5 || fslot.Levels["high"] != 3 || fslot.Levels["low"] != 2 {
		t.Fatalf("detection timeline slot = %+v", fslot)
	}
	if !d.Recent[0].Time.Equal(at.Add(time.Minute)) || d.Recent[0].Path != "/rest/products/search" || d.Recent[0].Run != "run-1" {
		t.Fatalf("recent findings = %+v", d.Recent)
	}
	var both []string
	for _, f := range d.Recent {
		if f.SourceIP == "10.0.0.8" && f.Path == "/rest/products/search" {
			both = append(both, f.Rule+"/"+f.Level)
		}
	}
	if slices.Sort(both); !slices.Equal(both, []string{"SQL injection/high", "Scanner/low"}) {
		t.Fatalf("a document two rules matched is listed as %v", both)
	}
	// The triage queue: one group per rule and source, unreviewed, the most
	// severe first.
	var groups []string
	for _, g := range d.Groups {
		groups = append(groups, fmt.Sprintf("%s/%s/%s/%d/%s", g.Rule, g.Level, g.SourceIP, g.Count, g.State))
	}
	if len(groups) != 3 || d.GroupsTruncated || !strings.HasPrefix(groups[0], "SQL injection/high/") || !strings.HasPrefix(groups[1], "SQL injection/high/") {
		t.Fatalf("groups = %v", groups)
	}
	if slices.Sort(groups); !slices.Equal(groups, []string{"SQL injection/high/10.0.0.7/2/new", "SQL injection/high/10.0.0.8/1/new", "Scanner/low/10.0.0.8/2/new"}) {
		t.Fatalf("groups = %v", groups)
	}
}

// With ARTEX's run records, each rule counts the matches its own diagnosis
// sent: run-1 was ARTEX's until 30 seconds past at, so a2 (a minute past)
// carries an ID ARTEX did not issue then.
func TestOverviewDetectionsMarkARTEX(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	start, end := at.Add(-time.Hour), at.Add(time.Hour)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_plugins/_security_analytics/findings/_search" {
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(osFindings(
			overviewFinding("f1", at.Add(time.Minute), "SQL injection", []string{"high"},
				overviewFindingDoc("logs-web-1", "a1", at, "10.0.0.7", "/s"),
				overviewFindingDoc("logs-web-1", "a2", at.Add(time.Minute), "10.0.0.7", "/s")),
			overviewFinding("f2", at.Add(time.Minute), "Scanner", []string{"low"},
				overviewFindingDoc("logs-web-1", "a3", at, "10.0.0.8", "/")),
		))
	})
	c, err := validateOpenSearch(c)
	if err != nil {
		t.Fatal(err)
	}
	plans := appendFindingsPlan(nil, LogStream{Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}, start, end)
	out := &Overview{Start: start, End: end, Fields: OverviewFields{SourceIP: "source_ip", Path: "path", Run: "artex_verification_id"}}
	tl := overviewTimeline{start: start, end: end, step: 30 * time.Minute}
	runs := []VerificationRun{{ID: "run-1", Start: at, End: at.Add(30 * time.Second)}}
	for _, tc := range []struct {
		marking bool
		want    map[string][2]int
	}{
		{true, map[string][2]int{"SQL injection": {1, 1}, "Scanner": {1, 0}}},
		{false, map[string][2]int{"SQL injection": {0, 0}, "Scanner": {0, 0}}},
	} {
		d := overviewDetections(t.Context(), c, auth, plans, out, tl, runs, tc.marking, nil)
		got := map[string][2]int{}
		only := map[string]bool{}
		for _, rule := range d.Rules {
			got[rule.Name] = [2]int{rule.Artex, rule.Unverified}
			only[rule.Name] = rule.ARTEXOnly()
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("marking %v: rule origins = %v, want %v", tc.marking, got, tc.want)
		}
		if only["SQL injection"] || only["Scanner"] != tc.marking {
			t.Fatalf("marking %v: ARTEX-only = %v", tc.marking, only)
		}
		// Coverage counts each rule's matches by its id, and ARTEX's apart.
		if f := d.fired["rule-Scanner"]; f == nil || f.Count != 1 || f.Artex != tc.want["Scanner"][0] || f.Name != "Scanner" ||
			d.fired["rule-SQL injection"].Count != 2 {
			t.Fatalf("marking %v: fired = %+v", tc.marking, d.fired)
		}
		// A group whose every match ARTEX sent waits as test traffic, after
		// the ones to review.
		states := map[string]string{}
		for _, g := range d.Groups {
			states[g.Rule+"/"+g.SourceIP] = g.State
		}
		want := map[string]string{"SQL injection/10.0.0.7": TriageStateNew, "Scanner/10.0.0.8": TriageStateNew}
		if tc.marking {
			want["Scanner/10.0.0.8"] = TriageStateARTEX
		}
		if !reflect.DeepEqual(states, want) || d.Groups[len(d.Groups)-1].State != want["Scanner/10.0.0.8"] {
			t.Fatalf("marking %v: group states = %v, want %v", tc.marking, states, want)
		}
	}
}

// The detection notices go through the rules of the overview, so a rule that
// matched less than ten others still has to be among them.
func TestOverviewDetectionsKeepEveryRule(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	start, end := at.Add(-time.Hour), at.Add(time.Hour)
	const matched = overviewTopN + 2
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		findings := []map[string]any{}
		for n := range matched {
			docs := []map[string]any{}
			for i := range matched - n { // the later rules match less
				docs = append(docs, overviewFindingDoc("logs-web-1", fmt.Sprintf("a%d-%d", n, i), at, "10.0.0.7", "/s"))
			}
			findings = append(findings, overviewFinding(fmt.Sprintf("f%d", n), at.Add(time.Minute), fmt.Sprintf("Rule %02d", n), []string{"low"}, docs...))
		}
		_, _ = w.Write(osFindings(findings...))
	})
	c, err := validateOpenSearch(c)
	if err != nil {
		t.Fatal(err)
	}
	plans := appendFindingsPlan(nil, LogStream{Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}, start, end)
	out := &Overview{Start: start, End: end, Fields: OverviewFields{SourceIP: "source_ip", Path: "path"}}
	d := overviewDetections(t.Context(), c, auth, plans, out, overviewTimeline{start: start, end: end, step: 30 * time.Minute}, nil, false, nil)
	if len(d.Rules) != matched {
		t.Fatalf("overview kept %d of %d matched rules", len(d.Rules), matched)
	}
	if last := d.Rules[matched-1]; last.Name != fmt.Sprintf("Rule %02d", matched-1) || last.Count != 1 {
		t.Fatalf("least matched rule = %+v", last)
	}
}

func TestOpenSearchOverviewPartial(t *testing.T) {
	// Two audit indexes whose fields differ are searched apart and added up
	// (approximately); a missing Security Analytics plugin only empties the
	// detection part.
	var bodies []string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_field_caps"):
			if r.URL.Path == "/old-web/_field_caps" {
				_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "url.path": "keyword", "status": "keyword"}))
				return
			}
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "source.ip": "ip"}))
		case strings.HasSuffix(r.URL.Path, "/_search") && !strings.HasPrefix(r.URL.Path, "/_plugins"):
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			if jsonAt(body, "aggs", "previous") != nil {
				// What each index held before the range adds up.
				if r.URL.Path == "/old-web/_search" {
					_, _ = w.Write(overviewSearch(3, map[string]any{"previous": map[string]any{"doc_count": 1, "auth": map[string]any{"doc_count": 1}},
						"seen_paths": map[string]any{"keys": testBuckets("/b", 3)}}))
					return
				}
				_, _ = w.Write(overviewSearch(10, map[string]any{"previous": map[string]any{"doc_count": 4},
					"seen_paths": map[string]any{"keys": testBuckets("/a", 5)}}))
				return
			}
			bodies = append(bodies, string(raw))
			if r.URL.Path == "/old-web/_search" {
				_, _ = w.Write(overviewSearch(5, map[string]any{"paths": testBuckets("/a", 3, "/b", 2),
					"status": testBuckets("404", 5), "auth": map[string]any{"doc_count": 0}}))
				return
			}
			_, _ = w.Write(overviewSearch(7, map[string]any{"paths": testBuckets("/a", 4, "/c", 3),
				"sources": testBuckets("10.1.1.1", 7), "source_count": map[string]any{"value": 1}}))
		default:
			http.Error(w, `{"error":{"type":"invalid_index_name_exception","reason":"no such index [_plugins]"},"status":400}`, http.StatusBadRequest)
		}
	})
	c.Streams = []LogStream{
		{Index: "web", Sourcetype: "web.audit", Kind: "audit"},
		{Index: "old-web", Kind: "audit"},
		{Index: "web", Kind: "alert", Findings: "artex_web"},
	}
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "1h", Now: overviewNow})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Approximate || got.Detections != nil || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "Security Analytics") {
		t.Fatalf("partial overview = approximate %v, detections %+v, warnings %v", got.Approximate, got.Detections, got.Warnings)
	}
	if !strings.Contains(bodies[0], `"event.dataset":["web.audit"]`) || strings.Contains(bodies[1], "event.dataset") {
		t.Fatalf("dataset filters = %v", bodies)
	}
	if strings.Contains(bodies[0], `"classes"`) || strings.Contains(bodies[1], `"classes"`) || !strings.Contains(bodies[1], `"auth"`) {
		t.Fatalf("status classes need an integer field; auth failures do not: %v", bodies)
	}
	logs := got.Logs
	if logs.Total != 12 || !slices.Equal(logs.Paths, []OverviewTerm{{"/a", 7}, {"/c", 3}, {"/b", 2}}) || *logs.Sources != 1 ||
		logs.ClientErrors != nil || logs.Runs != nil || *logs.AuthFailures != 0 || len(logs.Timeline) != 60 {
		t.Fatalf("merged logs = %+v", logs)
	}
	if got.Fields.Path != "path" || got.Fields.SourceIP != "source.ip" || got.Fields.Status != "status" || got.Fields.Run != "" {
		t.Fatalf("fields = %+v", got.Fields)
	}
	if b := logs.Baseline; b == nil || b.Requests != 13 || b.Previous.Total != 5 || b.Previous.Sources != nil || *b.Previous.AuthFailures != 1 ||
		b.Previous.ClientErrors != nil || !slices.Equal(b.NewPaths, []string{"/c"}) || !slices.Equal(b.NewSources, []string{"10.1.1.1"}) {
		t.Fatalf("merged baseline = %+v", b)
	}

	// Only the streams saved with one index.
	bodies = nil
	got, err = OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "7d", Index: "old-web", Now: overviewNow})
	if err != nil || got.Approximate || got.Detections != nil || got.Logs.Total != 5 || len(bodies) != 1 || len(got.Logs.Timeline) != 56 {
		t.Fatalf("index filter: %v %+v %d", err, got, len(bodies))
	}
}

func TestOpenSearchOverviewInvalid(t *testing.T) {
	c := Config{Type: TypeOpenSearch, BaseURL: "https://search.example.test:9200", Streams: []LogStream{{Index: "web", Kind: "audit"}}}
	day := func(n int) time.Time { return time.Date(2026, 11, 1+n, 0, 0, 0, 0, time.UTC) }
	for name, tc := range map[string]struct {
		c   Config
		req OverviewRequest
	}{
		"splunk":        {Config{BaseURL: "https://splunk.example.test:8089"}, OverviewRequest{}},
		"range":         {c, OverviewRequest{Range: "90d"}},
		"offset":        {c, OverviewRequest{OffsetMinutes: 15 * 60}},
		"unsaved index": {c, OverviewRequest{Index: "other"}},
		"too long":      {c, OverviewRequest{Range: "30d", Now: day(32), Start: day(0)}},
		"ends first":    {c, OverviewRequest{Range: "30d", Now: day(0), Start: day(1)}},
		"custom none":   {c, OverviewRequest{Range: "custom", Now: day(1)}},
		"custom long":   {c, OverviewRequest{Range: "custom", Now: day(32), Start: day(0)}},
		"custom back":   {c, OverviewRequest{Range: "custom", Now: day(0), Start: day(1)}},
		"custom ahead":  {c, OverviewRequest{Range: "custom", Now: time.Now().Add(2 * time.Hour), Start: time.Now().Add(time.Hour)}},
		"bad config":    {Config{Type: TypeOpenSearch, BaseURL: "https://search.example.test:9200", Streams: []LogStream{{Index: "a,b", Kind: "audit"}}}, OverviewRequest{}},
	} {
		if _, err := OpenSearchOverview(t.Context(), tc.c, Credentials{}, tc.req); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if zone := overviewZone(-210 * time.Minute); zone != "-03:30" {
		t.Errorf("zone = %s", zone)
	}
}

// Today is chosen up to midnight. The hours to come hold no logs, so the period counts up
// to now: an attack of a minute ago is still going on, and today so far is compared with
// as long a time before.
func TestOpenSearchOverviewPeriodNotOver(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	seen := now.Add(-time.Minute)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_field_caps"):
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "source_ip": "ip"}))
		case strings.HasSuffix(r.URL.Path, "/findings/_search"):
			_, _ = w.Write(osFindings(overviewFinding("f1", seen, "SQL injection", []string{"high"}, overviewFindingDoc("web", "a1", seen, "10.0.0.7", "/s"))))
		default:
			_, _ = w.Write(overviewSearch(0, map[string]any{"previous": map[string]any{"doc_count": 0}}))
		}
	})
	c.Streams = []LogStream{{Index: "web", Kind: "audit"}, {Index: "web", Kind: "alert", Findings: "artex_web"}}
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "custom", Start: now.Add(-15 * time.Hour), Now: now.Add(9 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if got.Detections == nil || len(got.Detections.Incidents) != 1 || !got.Detections.Incidents[0].Ongoing {
		t.Errorf("incidents: %+v", got.Detections)
	}
	if p := got.Logs.Baseline.Previous; p.End.Sub(p.Start) > 15*time.Hour+10*time.Second {
		t.Errorf("15 hours are compared with the %s before", p.End.Sub(p.Start))
	}
}

// With ARTEX's run records, its own requests are counted and marked, and an
// ID it never issued is called unverified.
func TestOpenSearchOverviewARTEX(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	known := "0b8a6a52-4a4e-4f53-9a26-55c1fbc0a8b1"
	forged := "5c1d3e1e-0f6c-4a51-8d6e-5b0f2c9b7e10"
	marking := true
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/logs-web-*/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer",
				"source_ip": "ip", "artex_verification_id": "keyword"}))
		case "/logs-web-*/_search":
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			if jsonAt(body, "aggs", "previous") != nil {
				_, _ = w.Write(overviewSearch(0, map[string]any{"previous": map[string]any{"doc_count": 0}}))
				return
			}
			for _, at := range [][]string{{"aggs", "artex", "filter"}, {"aggs", "unverified", "filter"},
				{"aggs", "timeline", "aggs", "artex"}, {"aggs", "timeline", "aggs", "classes", "aggs", "unverified"},
				{"aggs", "auth", "aggs", "sources", "aggs", "artex"}, {"aggs", "probes", "aggs", "artex"}} {
				if (jsonAt(body, at...) != nil) != marking {
					t.Errorf("marking %v, %v in %s", marking, at, raw)
				}
			}
			if jsonAt(body, "aggs", "classes", "aggs") != nil || strings.Contains(string(raw), `"term":{"artex_verification_id":"`+known+`"}`) != marking {
				t.Errorf("body = %s", raw)
			}
			hits := []map[string]any{
				osHit("logs-web-1", "e1", at.Add(5*time.Minute), `{"@timestamp":"2026-12-20T03:05:00Z","path":"/a","status":404,"source_ip":"10.0.0.8","artex_verification_id":"`+known+`"}`),
				osHit("logs-web-1", "e2", at.Add(6*time.Minute), `{"@timestamp":"2026-12-20T03:06:00Z","path":"/b","status":404,"source_ip":"10.0.0.9","artex_verification_id":"`+forged+`"}`),
				osHit("logs-web-1", "e3", at.Add(7*time.Minute), `{"@timestamp":"2026-12-20T03:07:00Z","path":"/c","status":200,"source_ip":"10.0.0.9"}`),
			}
			_, _ = w.Write(overviewSearch(90, map[string]any{
				"timeline":   map[string]any{"buckets": []map[string]any{{"key": at.UnixMilli(), "doc_count": 90, "artex": map[string]any{"doc_count": 60}}}},
				"artex":      map[string]any{"doc_count": 60},
				"unverified": map[string]any{"doc_count": 8},
				"runs":       testBuckets(known, 60, forged, 8),
				"probes": map[string]any{"buckets": []map[string]any{
					{"key": "10.0.0.8", "doc_count": 60, "paths": map[string]any{"value": 50}, "client": map[string]any{"doc_count": 55},
						"artex": map[string]any{"doc_count": 60}, "unverified": map[string]any{"doc_count": 0}},
				}},
			}, hits...))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}}
	var asked [2]time.Time
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Now: overviewNow, Runs: func(start, end time.Time) ([]VerificationRun, error) {
		asked = [2]time.Time{start, end}
		return []VerificationRun{{ID: known, Start: at, End: at.Add(time.Hour)}}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if !asked[0].Equal(got.Start) || !asked[1].Equal(got.End) {
		t.Fatalf("runs asked for %v, overview %v-%v", asked, got.Start, got.End)
	}
	logs := got.Logs
	if logs.Artex == nil || *logs.Artex != 60 || *logs.Unverified != 8 || len(got.Warnings) != 0 {
		t.Fatalf("logs = %+v, warnings %v", logs, got.Warnings)
	}
	origins := map[string]string{}
	for _, run := range logs.RunList {
		origins[run.ID] = run.Origin
	}
	if origins[known] != OriginARTEX || origins[forged] != OriginUnverified {
		t.Fatalf("run origins = %v", origins)
	}
	if len(logs.Recent) != 3 || logs.Recent[0].Origin != "" || logs.Recent[1].Origin != OriginUnverified || logs.Recent[2].Origin != OriginARTEX {
		t.Fatalf("recent = %+v", logs.Recent)
	}
	if len(logs.Anomalies) != 1 || logs.Anomalies[0].Kind != AnomalyPathScan || logs.Anomalies[0].Artex != 60 {
		t.Fatalf("anomalies = %+v", logs.Anomalies)
	}

	// Run records that cannot be read leave requests unmarked, with a warning.
	marking = false
	got, err = OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Now: overviewNow,
		Runs: func(time.Time, time.Time) ([]VerificationRun, error) { return nil, errors.New("db down") }})
	if err != nil {
		t.Fatal(err)
	}
	if got.Logs.Artex != nil || got.Logs.RunList[0].Origin != "" || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "진단 실행 기록") {
		t.Fatalf("unreadable runs: logs %+v, warnings %v", got.Logs, got.Warnings)
	}
}

// Audit indexes whose fields match are read in one search, so its top lists
// and distinct counts are exact. Each index keeps to its own datasets by its
// concrete names; an index typed differently is still searched apart.
func TestOpenSearchOverviewSharedSearch(t *testing.T) {
	fields := map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}
	var searched, scopes []string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/web/_field_caps":
			_, _ = w.Write(overviewCapsOn([]string{"web"}, fields))
		case "/shop-*/_field_caps":
			_, _ = w.Write(overviewCapsOn([]string{"shop-2026.12.19", "shop-2026.12.20"}, fields))
		case "/api/_field_caps":
			_, _ = w.Write(overviewCapsOn([]string{"api"}, fields))
		case "/old/_field_caps":
			_, _ = w.Write(overviewCapsOn([]string{"old"}, map[string]string{"@timestamp": "date", "path": "keyword", "status": "keyword", "source_ip": "ip"}))
		case "/web,shop-*,api/_search", "/web,shop-*/_search", "/old/_search":
			body := decodeSearchBody(t, r)
			filter, _ := jsonAt(body, "query", "bool", "filter").([]any)
			raw, _ := json.Marshal(filter[1:])
			if jsonAt(body, "aggs", "previous") == nil {
				searched = append(searched, r.URL.Path)
			}
			scopes = append(scopes, string(raw))
			if r.URL.Path != "/old/_search" {
				_, _ = w.Write(overviewSearch(9, map[string]any{"previous": map[string]any{"doc_count": 0},
					"sources": testBuckets("10.0.0.7", 6, "10.0.0.8", 3), "source_count": map[string]any{"value": 2}}))
				return
			}
			_, _ = w.Write(overviewSearch(4, map[string]any{"previous": map[string]any{"doc_count": 0},
				"sources": testBuckets("10.0.0.7", 4), "source_count": map[string]any{"value": 1}}))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{
		{Index: "web", Sourcetype: "web.audit", Kind: "audit"},
		{Index: "shop-*", Sourcetype: "shop.audit", Kind: "audit"},
		{Index: "api", Kind: "audit"},
	}
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "1h", Now: overviewNow})
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"bool":{"minimum_should_match":1,"should":[` +
		`{"bool":{"filter":[{"terms":{"_index":["web"]}},{"terms":{"event.dataset":["web.audit"]}}]}},` +
		`{"bool":{"filter":[{"terms":{"_index":["shop-2026.12.19","shop-2026.12.20"]}},{"terms":{"event.dataset":["shop.audit"]}}]}},` +
		`{"bool":{"filter":[{"terms":{"_index":["api"]}}]}}]}}]`
	if got.Approximate || !slices.Equal(searched, []string{"/web,shop-*,api/_search"}) || len(scopes) != 2 || scopes[0] != want || scopes[1] != want {
		t.Fatalf("approximate %v, searched %v, scopes %v", got.Approximate, searched, scopes)
	}
	if got.Logs.Total != 9 || *got.Logs.Sources != 2 || !slices.Equal(got.Logs.TopSources, []OverviewTerm{{"10.0.0.7", 6}, {"10.0.0.8", 3}}) {
		t.Fatalf("logs = %+v", got.Logs)
	}

	// Whole indexes need no scope.
	c.Streams = []LogStream{{Index: "web", Kind: "audit"}, {Index: "shop-*", Kind: "audit"}}
	searched, scopes = nil, nil
	if got, err = OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "1h", Now: overviewNow}); err != nil ||
		got.Approximate || !slices.Equal(searched, []string{"/web,shop-*/_search"}) || scopes[0] != "[]" {
		t.Fatalf("whole indexes: %v, approximate %v, searched %v, scopes %v", err, got.Approximate, searched, scopes)
	}

	// An index that keeps status as text cannot share the aggregation: it is
	// searched apart and the sums are approximate again.
	c.Streams = []LogStream{{Index: "web", Kind: "audit"}, {Index: "old", Kind: "audit"}, {Index: "shop-*", Kind: "audit"}}
	searched, scopes = nil, nil
	got, err = OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "1h", Now: overviewNow})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Approximate || !slices.Equal(searched, []string{"/web,shop-*/_search", "/old/_search"}) ||
		got.Logs.Total != 13 || *got.Logs.Sources != 3 || !slices.Equal(got.Logs.TopSources, []OverviewTerm{{"10.0.0.7", 10}, {"10.0.0.8", 3}}) {
		t.Fatalf("approximate %v, searched %v, logs %+v", got.Approximate, searched, got.Logs)
	}
}

func TestOverviewPassMerging(t *testing.T) {
	// Fields picked alike but typed differently cannot share an aggregation.
	numeric := map[string]overviewFieldCap{"status": {aggregatable: true, numeric: true}}
	text := map[string]overviewFieldCap{"status": {aggregatable: true}}
	f := OverviewFields{Status: "status"}
	if overviewFieldKinds(f, numeric) == overviewFieldKinds(f, text) {
		t.Fatal("integer and keyword status fields look alike")
	}
	p := &overviewPass{groups: []*overviewGroup{{index: "web", datasets: []string{"web.audit"}}}, indexes: [][]string{{"web"}}}
	if got := p.scope(Config{SourcetypeField: "event.dataset"}); len(got) != 1 || jsonAt(map[string]any{"s": got}, "s", "0", "terms", "event.dataset") == nil {
		t.Fatalf("a lone group keeps its dataset filter: %v", got)
	}
	if p.target() != "web" || p.label() != "web" {
		t.Fatalf("target %q label %q", p.target(), p.label())
	}
}

func TestOverviewCustomSpan(t *testing.T) {
	min, hour, day := time.Minute, time.Hour, 24*time.Hour
	for _, tc := range []struct {
		length   time.Duration
		rangeKey string
		step     time.Duration
		fixed    string
	}{
		{30 * min, "1h", min, "1m"},
		{1 * hour, "1h", min, "1m"},
		{2 * hour, "24h", 5 * min, "5m"},
		{6 * hour, "24h", 10 * min, "10m"},
		{12 * hour, "24h", 15 * min, "15m"},
		{24 * hour, "24h", 30 * min, "30m"},
		{3 * day, "7d", hour, "1h"},
		{7 * day, "7d", 3 * hour, "3h"},
		{14 * day, "30d", 6 * hour, "6h"},
		{30 * day, "30d", 12 * hour, "12h"},
	} {
		gotRange, gotStep, gotFixed := overviewCustomSpan(tc.length)
		if gotRange != tc.rangeKey || gotStep != tc.step || gotFixed != tc.fixed {
			t.Errorf("%s: got (%s, %s, %s), want (%s, %s, %s)", tc.length,
				gotRange, gotStep, gotFixed, tc.rangeKey, tc.step, tc.fixed)
		}
	}
	// A custom window keeps the viewer's own start and end, and its label
	// granularity follows the span, so the chart ticks read sensibly.
	if r, _, f := overviewCustomSpan(90 * min); r != "24h" || f != "5m" {
		t.Errorf("90m = (%s, %s)", r, f)
	}
}
