package securitysource

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/closedloop"
	"github.com/Autumn-27/artex/investigation"
)

func siemStreams() []LogStream {
	return []LogStream{
		{Index: "web-*", Sourcetype: "web.audit", Kind: "audit"},
		{Index: "web-*", Sourcetype: "web.alert", Kind: "alert"},
		{Index: "web-*", Kind: "alert", Findings: "artex_web"},
	}
}

func osFinding(id string, at time.Time, level, rule string, docs ...map[string]any) map[string]any {
	return map[string]any{
		"id": id, "detectorId": "detector-1", "timestamp": at.UnixMilli(), "index": "web-2026.12.19",
		"queries":       []map[string]any{{"id": "rule-" + rule, "name": rule, "tags": []string{level, "artex_web"}}},
		"document_list": docs,
	}
}

func osFindingDoc(index, id string, at time.Time, correlation, path string) map[string]any {
	source, _ := json.Marshal(map[string]any{
		"id": id, "@timestamp": at.UTC().Format(time.RFC3339Nano), "event_kind": "audit", "event": map[string]any{"dataset": "web.audit"},
		"target": "juice-shop:3000", "path": path, "action": "allowed", "status": 200, "artex_verification_id": correlation,
	})
	return map[string]any{"index": index, "id": id, "found": true, "document": string(source)}
}

func osFindings(findings ...map[string]any) []byte {
	if findings == nil {
		findings = []map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{"total_findings": len(findings), "findings": findings})
	return b
}

func TestOpenSearchFindingAlertsPerRule(t *testing.T) {
	// One document that two rules matched: an alert row names the most severe
	// rule and lists both; a count per rule gets one row for each.
	at := time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)
	finding := osFinding("f1", at.Add(time.Minute), "low", "ftp", osFindingDoc("web-2026.12.19", "a1", at, testCorrelation, "/ftp/a.bak"))
	finding["queries"] = append(finding["queries"].([]map[string]any), map[string]any{"id": "rule-probe", "name": "probe", "tags": []string{"high", "artex_web"}})
	raw, _ := json.Marshal([]map[string]any{finding, finding}) // reported again on the next run
	var findings []openSearchFinding
	if err := json.Unmarshal(raw, &findings); err != nil {
		t.Fatal(err)
	}
	c := Config{TimestampField: "@timestamp", SourcetypeField: "event.dataset"}
	plan := openSearchFindingsPlan{Index: "web-*", LogType: "artex_web"}
	alerts, missing := openSearchFindingAlerts(c, plan, "", "", findings, false)
	if missing != 0 || len(alerts) != 1 || alerts[0].doc["rule_name"] != "probe" || alerts[0].doc["severity"] != "high" ||
		alerts[0].doc["matched_rules"] != "ftp, probe" || alerts[0].id != "f1:a1" {
		t.Fatalf("one row per document = %d %+v", missing, alerts)
	}
	alerts, missing = openSearchFindingAlerts(c, plan, "", "", findings, true)
	if missing != 0 || len(alerts) != 2 {
		t.Fatalf("one row per rule = %d %+v", missing, alerts)
	}
	for i, want := range [][3]string{{"ftp", "low", "f1:a1:rule-ftp"}, {"probe", "high", "f1:a1:rule-probe"}} {
		if alerts[i].doc["rule_name"] != want[0] || alerts[i].doc["severity"] != want[1] || alerts[i].id != want[2] ||
			alerts[i].doc["matched_rules"] != "ftp, probe" || alerts[i].doc["audit_event_id"] != "a1" {
			t.Fatalf("row %d = %s %+v", i, alerts[i].id, alerts[i].doc)
		}
	}
}

func TestOpenSearchSIEMValidation(t *testing.T) {
	base := Config{Type: TypeOpenSearch, BaseURL: "https://search.example.test:9200", Streams: siemStreams()}
	got, err := Validate(base)
	if err != nil {
		t.Fatal(err)
	}
	if got.CorrelationField != "artex_verification_id" || got.ActionField != "action" {
		t.Fatalf("verification field defaults not applied: %+v", got)
	}
	// A connection saved before the defaults existed has both fields empty.
	saved := got
	saved.CorrelationField, saved.ActionField = "", ""
	if !EqualConfig(saved, got) {
		t.Fatal("applying the defaults must not change the effective config")
	}
	changed := got
	changed.CorrelationField = "run_id"
	if EqualConfig(saved, changed) {
		t.Fatal("a different correlation field is a different config")
	}
	for name, mutate := range map[string]func(*Config){
		"findings on audit stream": func(c *Config) { c.Streams[0].Findings = "artex_web" },
		"bad log type":             func(c *Config) { c.Streams[2].Findings = "Artex Web" },
		"bad correlation field":    func(c *Config) { c.CorrelationField = "a b" },
		"duplicate findings":       func(c *Config) { c.Streams = append(c.Streams, c.Streams[2]) },
	} {
		c := base
		c.Streams = append([]LogStream{}, base.Streams...)
		mutate(&c)
		if _, err := Validate(c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	splunk := Config{BaseURL: "https://splunk.example.test:8089", CorrelationField: "id", ActionField: "action", Streams: []LogStream{
		{Index: "main", Sourcetype: "audit", Kind: "audit"}, {Index: "main", Sourcetype: "alert", Kind: "alert", Findings: "artex_web"}}}
	if _, err := Validate(splunk); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Splunk stream with a findings log type accepted: %v", err)
	}
}

func TestOpenSearchIndexMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, index string
		want           bool
	}{
		{"web-*", "web-2026.12.19", true}, {"web-*", "waf-2026.12.19", false}, {"web", "web", true},
		{"logs-web", ".ds-logs-web-000004", true}, {"logs-*", ".ds-logs-web-2026.12.19-000004", true}, {"logs-web", ".ds-logs-waf-000004", false},
	} {
		if got := openSearchIndexMatch(c.pattern, c.index); got != c.want {
			t.Errorf("match(%q, %q) = %v", c.pattern, c.index, got)
		}
	}
}

func TestOpenSearchFetchEvidence(t *testing.T) {
	q := sourceQuery()
	at := q.Start.Add(20 * time.Second)
	other := "cccccccc-aaaa-cccc-dddd-eeeeeeeeeeee"
	searches, findingReads := 0, 0
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_plugins/_security_analytics/findings/_search") {
			findingReads++
			query := r.URL.Query()
			if query.Get("detectorType") != "artex_web" || query.Get("startTime") != fmt.Sprint(q.Start.UnixMilli()) ||
				query.Get("endTime") != fmt.Sprint(q.End.Add(15*time.Minute).UnixMilli()) {
				t.Errorf("findings query = %s", r.URL.RawQuery)
			}
			_, _ = w.Write(osFindings(
				osFinding("f1", at.Add(40*time.Second), "low", "ftp", osFindingDoc("web-2026.12.19", "a1", at, testCorrelation, "/ftp/a.md")),
				osFinding("f2", at.Add(40*time.Second), "high", "probe", osFindingDoc("web-2026.12.19", "x9", at, other, "/ftp/b.bak")),
				osFinding("f3", at.Add(40*time.Second), "low", "ftp", osFindingDoc("waf-2026.12.19", "a1", at, testCorrelation, "/ftp/a.md")),
			))
			return
		}
		searches++
		if r.URL.Path != "/web-*/_search" {
			t.Errorf("search path = %s", r.URL.Path)
		}
		body, _ := json.Marshal(decodeSearchBody(t, r))
		if !strings.Contains(string(body), testCorrelation) || !strings.Contains(string(body), `"artex_verification_id"`) {
			t.Errorf("search is not bound to the run: %s", body)
		}
		doc := func(kind, action string) string {
			return fmt.Sprintf(`{"id":"%s1","artex_verification_id":%q,"action":%q,"event_kind":%q}`, kind[:1], testCorrelation, action, kind)
		}
		if strings.Contains(string(body), "web.audit") {
			_, _ = w.Write(osResponse(1, osHit("web-2026.12.19", "a1", at, doc("audit", "allowed"))))
		} else {
			_, _ = w.Write(osResponse(1, osHit("web-2026.12.19", "b1", at, doc("alert", "allowed"))))
		}
	})
	c.Streams = siemStreams()
	out, err := Fetch(t.Context(), c, auth, q)
	if err != nil {
		t.Fatal(err)
	}
	if searches != 2 || findingReads != 1 {
		t.Fatalf("searches = %d, finding reads = %d", searches, findingReads)
	}
	if !out.Complete || len(out.Warnings) != 0 {
		t.Fatalf("complete evidence reported incomplete: %v", out.Warnings)
	}
	kinds := map[string]int{}
	for _, event := range out.Events {
		kinds[event.Kind]++
		if event.CorrelationID != testCorrelation || !event.OccurredAt.Equal(at) || event.Action != "allowed" {
			t.Fatalf("event not normalized: %+v", event)
		}
	}
	// One stream alert plus one finding: the other run's finding and the
	// finding about an index outside the stream are not this run's evidence.
	if kinds["audit"] != 1 || kinds["alert"] != 2 || len(out.Events) != 3 {
		t.Fatalf("events = %v", kinds)
	}
	var row struct {
		Raw string `json:"_raw"`
	}
	last := out.Events[2]
	if json.Unmarshal(last.Raw, &row) != nil || !strings.HasPrefix(last.ID, "finding:web-2026.12.19:f1:") {
		t.Fatalf("finding alert = %s %s", last.ID, last.Raw)
	}
	var alert map[string]any
	_ = json.Unmarshal([]byte(row.Raw), &alert)
	if alert["event_kind"] != "alert" || alert["audit_event_id"] != "a1" || alert["severity"] != "low" || alert["detection_engine"] != openSearchDetectionEngine || alert["rule_name"] != "ftp" {
		t.Fatalf("finding alert fields = %v", alert)
	}
}

func TestOpenSearchFetchEvidenceWaitsForDetector(t *testing.T) {
	end := time.Now().UTC().Add(-time.Second)
	q := Query{CorrelationID: testCorrelation, Start: end.Add(-time.Minute), End: end}
	at := end.Add(-5 * time.Second)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/findings/") {
			_, _ = w.Write(osFindings())
			return
		}
		body, _ := json.Marshal(decodeSearchBody(t, r))
		if strings.Contains(string(body), "web.audit") {
			_, _ = w.Write(osResponse(1, osHit("web-2026.12.19", "a1", at, fmt.Sprintf(`{"artex_verification_id":%q,"action":"allowed"}`, testCorrelation))))
			return
		}
		_, _ = w.Write(osResponse(0))
	})
	c.Streams = siemStreams()
	out, err := Fetch(t.Context(), c, auth, q)
	if err != nil {
		t.Fatal(err)
	}
	if out.Complete || len(out.Warnings) != 1 || !strings.Contains(out.Warnings[0], "탐지기") {
		t.Fatalf("a miss was reported before the detector could have run: %+v", out.Warnings)
	}
	// Without a findings stream the same result is a completed zero-alert search.
	c.Streams = c.Streams[:2]
	if out, err = Fetch(t.Context(), c, auth, q); err != nil || !out.Complete || len(out.Events) != 1 {
		t.Fatalf("plain streams: %v %+v", err, out)
	}
}

func TestOpenSearchFetchEvidenceHoldsOnMismatch(t *testing.T) {
	q := sourceQuery()
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(osResponse(1, osHit("web-2026.12.19", "a1", q.Start.Add(time.Second), `{"artex_verification_id":"another-run-0000000000","action":"allowed"}`)))
	})
	c.Streams = siemStreams()[:2]
	out, err := Fetch(t.Context(), c, auth, q)
	if err != nil {
		t.Fatal(err)
	}
	if out.Complete || len(out.Events) != 0 {
		t.Fatalf("another run's event accepted: %+v", out)
	}
}

func TestOpenSearchInvestigationReadsFindingsAsAlerts(t *testing.T) {
	scope := historicalScope()
	at := scope.Start.Add(time.Hour)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/findings/") {
			_, _ = w.Write(osFindings(
				osFinding("f1", at.Add(time.Minute), "high", "probe", osFindingDoc("web-2026.12.19", "a1", at, "", "/ftp/coupons.bak")),
				osFinding("f2", at.Add(time.Minute), "low", "login", osFindingDoc("web-2026.12.19", "a2", at, "", "/rest/user/login")),
				// The same rule reporting the same document on a later run.
				osFinding("f3", at.Add(2*time.Minute), "high", "probe", osFindingDoc("web-2026.12.19", "a1", at, "", "/ftp/coupons.bak")),
			))
			return
		}
		_, _ = w.Write(osResponse(1, osHit("web-2026.12.19", "a1", at, `{"id":"a1","event_kind":"audit","target":"juice-shop:3000","path":"/ftp/coupons.bak","action":"allowed","status":403}`)))
	})
	c.Streams = []LogStream{siemStreams()[0], siemStreams()[2]}
	query, err := BuildInvestigationSearch(c, scope, investigation.DefaultMapping(), nil)
	if err != nil || !strings.Contains(query, `"log_type": "artex_web"`) || strings.Count(query, `"index": "web-*"`) != 2 {
		t.Fatalf("plan does not show the findings read: %v\n%s", err, query)
	}
	out, err := FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Query != query || !out.Complete {
		t.Fatalf("complete = %v warnings = %v", out.Complete, out.Warnings)
	}
	kinds := map[string]string{}
	for _, event := range out.Events {
		kinds[event.EventKind] = event.Path
	}
	// The login finding is outside the /ftp path scope.
	if len(out.Events) != 2 || kinds["audit"] != "/ftp/coupons.bak" || kinds["alert"] != "/ftp/coupons.bak" {
		t.Fatalf("events = %+v", out.Events)
	}
}

func TestOpenSearchInvestigationFlagsMissingFindingDocument(t *testing.T) {
	scope := historicalScope()
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(osFindings(osFinding("f1", scope.Start.Add(time.Hour), "low", "ftp", map[string]any{"index": "web-2026.12.19", "id": "gone", "found": false, "document": nil})))
	})
	c.Streams = siemStreams()[2:]
	out, err := FetchInvestigation(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Complete || len(out.Events) != 0 {
		t.Fatalf("a finding without its document must hold completeness: %+v", out.Warnings)
	}
}

func TestOpenSearchClosedLoopRulesEvaluateLocally(t *testing.T) {
	q := sourceQuery()
	scope := investigation.Scope{Target: "juice-shop:3000", PathPrefix: "/ftp", Start: q.Start, End: q.End}
	at := q.Start.Add(10 * time.Second)
	baseline := closedloop.Rule{Name: "baseline", Any: []closedloop.Branch{{All: []closedloop.Condition{{Field: "rule_id", Op: "equals", Value: "942100", CaseSensitive: true}}}}}
	candidate := closedloop.Rule{Name: "candidate", Any: []closedloop.Branch{{All: []closedloop.Condition{{Field: "path", Op: "contains", Value: "/FTP/", CaseSensitive: false}}}}}
	doc := func(id, path string) string {
		return fmt.Sprintf(`{"id":%q,"event_kind":"audit","event":{"dataset":"web.audit"},"target":"juice-shop:3000","path":%q,"rule_id":"920000","action":"allowed","status":200,"artex_verification_id":%q}`, id, path, testCorrelation)
	}
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/web-*/_search" {
			t.Errorf("only the audit stream may be searched: %s", r.URL.Path)
		}
		body, _ := json.Marshal(decodeSearchBody(t, r))
		for _, want := range []string{testCorrelation, "web.audit"} {
			if !strings.Contains(string(body), want) {
				t.Errorf("search lacks %s: %s", want, body)
			}
		}
		_, _ = w.Write(osResponse(2, osHit("web-2026.12.19", "a1", at, doc("a1", "/ftp/legal.md")), osHit("web-2026.12.19", "a2", at, doc("a2", "/rest/products"))))
	})
	c.Streams = siemStreams()
	out, err := FetchClosedLoopRules(t.Context(), c, auth, q, scope, investigation.DefaultMapping(), baseline, candidate)
	if err != nil {
		t.Fatal(err)
	}
	if out.Engine != OpenSearchClosedLoopRuleEngine || out.Scope != "opensearch_local_rule_evaluation" || !out.Complete || out.TotalRows != 2 {
		t.Fatalf("result = %+v", out)
	}
	// The other path of the same run is outside the /ftp scope.
	if len(out.Events) != 1 || out.Events[0].EventID != "a1" || out.Events[0].Baseline != "no_match" || out.Events[0].Candidate != "match" {
		t.Fatalf("events = %+v", out.Events)
	}
	if len(out.Files) != 2 || out.Files[0].Name != "opensearch-shadow-export.jsonl" || out.Files[1].Rows != 2 {
		t.Fatalf("files = %+v", out.Files)
	}
	query, err := BuildClosedLoopRuleSearch(c, q, scope, investigation.DefaultMapping(), baseline, candidate)
	if err != nil || query != out.Query || strings.Contains(query, "log_type") {
		t.Fatalf("preview differs from the executed plan: %v", err)
	}
}

func TestOpenSearchClosedLoopRulesKeepFailedAttempt(t *testing.T) {
	q := sourceQuery()
	scope := investigation.Scope{Target: "juice-shop:3000", PathPrefix: "/ftp", Start: q.Start, End: q.End}
	rule := closedloop.Rule{Name: "r", Any: []closedloop.Branch{{All: []closedloop.Condition{{Field: "path", Op: "contains", Value: "/ftp"}}}}}
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) })
	c.Streams = siemStreams()
	out, err := FetchClosedLoopRules(t.Context(), c, auth, q, scope, investigation.DefaultMapping(), rule, rule)
	if !errors.Is(err, ErrOpenSearchPermission) || out == nil || out.Complete || out.ErrorCode != "search_failed" {
		t.Fatalf("failed attempt = %+v, %v", out, err)
	}
}
