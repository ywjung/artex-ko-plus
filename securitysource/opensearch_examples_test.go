package securitysource

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOpenSearchRuleExamples(t *testing.T) {
	at := overviewNow.Add(-2 * time.Hour)
	hit := func(id string, at time.Time, ip string, fields map[string]any) map[string]any {
		source := map[string]any{"@timestamp": at.Format(time.RFC3339Nano), "source_ip": ip}
		for k, v := range fields {
			source[k] = v
		}
		return map[string]any{"_index": "logs-web-1", "_id": id, "_source": source}
	}
	search := map[string]any{"event_kind": "audit", "method": "GET", "path": "/search", "status": 200,
		"user_agent": "Mozilla/5.0", "query": "q=order by <price> & more", "session": "s-1"}
	login := map[string]any{"event_kind": "audit", "method": "POST", "path": "/login", "status": 401, "body_fields": "email=a'--"}
	var searched string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_plugins/_security_analytics/findings/_search":
			_, _ = w.Write(osFindings(overviewFinding("f1", at, "SQL injection", []string{"high"},
				overviewFindingDoc("logs-web-1", "a1", at, "10.0.0.7", "/search"))))
		case "/logs-web-*/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}))
		case "/logs-web-*/_search":
			raw, _ := json.Marshal(decodeSearchBody(t, r))
			searched = string(raw)
			_, _ = w.Write(overviewSearch(7, map[string]any{},
				hit("a1", at, "10.0.0.7", login),
				hit("a2", at.Add(-time.Minute), "10.0.0.7", search),
				hit("a3", at.Add(-2*time.Minute), "10.0.0.8", search),
				// After the review: nobody has judged it.
				hit("a4", at.Add(time.Second), "10.0.0.7", map[string]any{"event_kind": "audit", "path": "/later"}),
				// Another address, and a log that names its fields otherwise.
				hit("a5", at, "10.0.0.9", search),
				hit("a6", at, "10.0.0.8", map[string]any{"url": "/search"}),
			))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}, {Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}}
	req := RuleExamplesRequest{Range: "24h", Rule: "SQL injection", Now: overviewNow,
		Sources: map[string]time.Time{"10.0.0.7": at, "10.0.0.8": at}}
	got, err := OpenSearchRuleExamples(t.Context(), c, auth, req)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`{"terms":{"source_ip":["10.0.0.7","10.0.0.8"]}}`, `"ids":{"values":["a1"]}`, `"body_fields"`, `"event_kind"`} {
		if !strings.Contains(searched, want) {
			t.Errorf("search %s lacks %s", searched, want)
		}
	}
	if got.Requests != 3 || got.Distinct != 2 || got.Sources != 2 || len(got.Examples) != 2 {
		t.Fatalf("examples = %+v", got)
	}
	if e := got.Examples[0]; e.Count != 2 || !e.Last.Equal(at.Add(-time.Minute)) ||
		e.Event != (RuleEvent{EventKind: "audit", Method: "GET", Path: "/search", Status: 200, UserAgent: "Mozilla/5.0", Query: "q=order by <price> & more"}) {
		t.Errorf("first example = %+v", e)
	}
	if e := got.Examples[1].Event; e.BodyFields != "email=a'--" || e.Status != 401 || e.UserAgent != "" {
		t.Errorf("second example = %+v", e)
	}
	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "1건은 예시로 바꾸지 못했습니다") {
		t.Errorf("warnings = %v", got.Warnings)
	}

	// Requests without an address have no value to search for.
	req.Sources = map[string]time.Time{"": at, "10.0.0.7": at}
	if _, err := OpenSearchRuleExamples(t.Context(), c, auth, req); err != nil || strings.Contains(searched, `"terms":{"source_ip"`) {
		t.Errorf("no address: %v, search %s", err, searched)
	}
	req.Sources = nil
	if _, err := OpenSearchRuleExamples(t.Context(), c, auth, req); !errors.Is(err, ErrInvalid) {
		t.Errorf("no sources: %v", err)
	}
}

// The examples come from the window the viewer looks at, not from the last
// day: a false positive closed in an older one is found there.
func TestOpenSearchRuleExamplesCustomWindow(t *testing.T) {
	at := overviewNow.Add(-40 * 24 * time.Hour)
	var searched string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_plugins/_security_analytics/findings/_search":
			_, _ = w.Write(osFindings(overviewFinding("f1", at, "SQL injection", []string{"high"},
				overviewFindingDoc("logs-web-1", "a1", at, "10.0.0.7", "/search"))))
		case "/logs-web-*/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}))
		case "/logs-web-*/_search":
			raw, _ := json.Marshal(decodeSearchBody(t, r))
			searched = string(raw)
			_, _ = w.Write(overviewSearch(1, map[string]any{}, map[string]any{"_index": "logs-web-1", "_id": "a1", "_source": map[string]any{
				"@timestamp": at.Format(time.RFC3339Nano), "source_ip": "10.0.0.7", "event_kind": "audit", "path": "/search"}}))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}, {Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}}
	got, err := OpenSearchRuleExamples(t.Context(), c, auth, RuleExamplesRequest{Range: "custom", Start: at.Add(-time.Hour), Now: at.Add(time.Hour),
		Rule: "SQL injection", Sources: map[string]time.Time{"10.0.0.7": at}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Requests != 1 || !strings.Contains(searched, `"gte":"`+at.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z")+`"`) {
		t.Fatalf("examples = %+v, search %s", got, searched)
	}
}

// ARTEX's own requests are attacks on purpose, not mistakes of the rule.
func TestOpenSearchRuleExamplesLimits(t *testing.T) {
	at := overviewNow.Add(-2 * time.Hour)
	const run = "7b0a1f52-6f0e-4c1a-9a53-0d6a2f3f9f11"
	var searched string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_plugins/_security_analytics/findings/_search":
			_, _ = w.Write(osFindings(overviewFinding("f1", at, "SQL injection", []string{"high"},
				overviewFindingDoc("logs-web-1", "a1", at, "10.0.0.7", "/search"))))
		case "/logs-web-*/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip",
				"artex_verification_id": "keyword"}))
		case "/logs-web-*/_search":
			raw, _ := json.Marshal(decodeSearchBody(t, r))
			searched = string(raw)
			var hits []map[string]any
			for i := range ruleExamples + 5 {
				hits = append(hits, map[string]any{"_index": "logs-web-1", "_id": fmt.Sprint(i), "_source": map[string]any{
					"@timestamp": at.Format(time.RFC3339Nano), "source_ip": "10.0.0.7", "event_kind": "audit", "path": fmt.Sprintf("/p/%02d", i)}})
			}
			_, _ = w.Write(overviewSearch(len(hits), map[string]any{}, hits...))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}, {Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}}
	got, err := OpenSearchRuleExamples(t.Context(), c, auth, RuleExamplesRequest{Range: "24h", Rule: "SQL injection", Now: overviewNow,
		Sources: map[string]time.Time{"10.0.0.7": at},
		Runs: func(_, _ time.Time) ([]VerificationRun, error) {
			return []VerificationRun{{ID: run, Start: at.Add(-time.Minute), End: at.Add(time.Minute)}}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(searched, `"must_not"`) || !strings.Contains(searched, run) {
		t.Errorf("search %s does not leave out ARTEX's requests", searched)
	}
	if got.Distinct != ruleExamples+5 || len(got.Examples) != ruleExamples || got.Examples[0].Event.Path != "/p/00" {
		t.Errorf("examples = %d of %d, first %+v", len(got.Examples), got.Distinct, got.Examples[0])
	}
}
