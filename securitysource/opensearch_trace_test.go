package securitysource

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTraceStep(t *testing.T) {
	for window, want := range map[time.Duration]string{
		30 * time.Minute: "1m", time.Hour: "1m", 2 * time.Hour: "5m", 24 * time.Hour: "30m",
		7 * 24 * time.Hour: "3h", 30 * 24 * time.Hour: "12h", 90 * 24 * time.Hour: "12h",
	} {
		if _, got := traceStep(window); got != want {
			t.Errorf("traceStep(%v) = %s, want %s", window, got, want)
		}
	}
}

func TestOpenSearchTrace(t *testing.T) {
	bar := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/logs-web-*/_field_caps":
			if fields := r.URL.Query().Get("fields"); !strings.Contains(fields, "url.query") {
				t.Errorf("field_caps fields = %s", fields)
			}
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "text", "path.keyword": "keyword",
				"query": "keyword", "method": "keyword", "status": "integer", "source_ip": "ip", "user_agent": "keyword", "user": "keyword", "target": "keyword"}))
		case "/logs-web-*/_search":
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			if jsonAt(body, "aggs", "targets", "terms", "field") != "target" {
				t.Errorf("targets agg = %s", raw)
			}
			// Exact values only, inside the bar's window.
			filter, _ := jsonAt(body, "query", "bool", "filter").([]any)
			if len(filter) != 4 || jsonAt(filter[1].(map[string]any), "term", "source_ip") != "10.0.0.7" ||
				jsonAt(filter[2].(map[string]any), "term", "user") != "jim@lab.test" ||
				fmt.Sprint(jsonAt(body, "aggs", "users", "terms", "exclude")) != "[ -]" ||
				!strings.Contains(string(raw), `"terms":{"status":["401","403"]}`) ||
				!strings.Contains(string(raw), `"gte":"2026-12-20T03:00:00.000Z"`) || !strings.Contains(string(raw), `"lt":"2026-12-20T03:30:00.000Z"`) {
				t.Errorf("filter = %s", raw)
			}
			if body["size"] != float64(traceEvents+1) || body["track_total_hits"] != true ||
				jsonAt(body, "aggs", "timeline", "date_histogram", "fixed_interval") != "60s" ||
				jsonAt(body, "aggs", "timeline", "aggs", "classes") == nil || jsonAt(body, "aggs", "user_agents") == nil {
				t.Errorf("body = %s", raw)
			}
			if src, _ := body["_source"].([]any); !slices.Contains(src, any("query")) || !slices.Contains(src, any("path")) {
				t.Errorf("_source = %v", body["_source"])
			}
			hits := []map[string]any{
				osHit("logs-web-1", "e1", bar.Add(4*time.Minute),
					`{"@timestamp":"2026-12-20T03:04:00Z","path":"/rest/user/login","query":"email=a","method":"POST","status":401,"source_ip":"10.0.0.7","user_agent":"curl/8","user":"jim@lab.test"}`),
				osHit("logs-web-1", "e2", bar.Add(9*time.Minute),
					`{"@timestamp":"2026-12-20T03:09:00Z","path":"/api/Users","method":"GET","status":403,"source_ip":"10.0.0.7"}`),
			}
			_, _ = w.Write(overviewSearch(57, map[string]any{
				"timeline": map[string]any{"buckets": []map[string]any{
					{"key": bar.Add(4 * time.Minute).UnixMilli(), "doc_count": 40, "classes": testBuckets("client", 40)},
					{"key": bar.Add(9 * time.Minute).UnixMilli(), "doc_count": 17, "classes": testBuckets("client", 17)},
				}},
				"first":       map[string]any{"value": float64(bar.Add(4 * time.Minute).UnixMilli())},
				"last":        map[string]any{"value": float64(bar.Add(9 * time.Minute).UnixMilli())},
				"status":      testBuckets(401, 50, 403, 7),
				"methods":     testBuckets("POST", 50, "GET", 7),
				"paths":       testBuckets("/rest/user/login", 50, "/api/Users", 7),
				"sources":     testBuckets("10.0.0.7", 57),
				"user_agents": testBuckets("curl/8", 57),
				"users":       testBuckets("jim@lab.test", 57),
				"targets":     testBuckets("portal.lab:8080", 57),
			}, hits...))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	got, err := OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "24h", Now: overviewNow,
		From: bar, To: bar.Add(30 * time.Minute), TraceFilter: TraceFilter{SourceIP: "10.0.0.7", User: "jim@lab.test", Status: TraceStatusAuth}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 57 || got.Approximate || got.Interval != "1m" || !got.StatusClasses || len(got.Timeline) != 30 || got.Timeline[4].Total != 40 ||
		got.Timeline[9].ClientErrors != 17 || !got.First.Equal(bar.Add(4*time.Minute)) || !got.Last.Equal(bar.Add(9*time.Minute)) {
		t.Fatalf("trace = %+v", got)
	}
	if !slices.Equal(got.Status, []OverviewTerm{{"401", 50}, {"403", 7}}) || !slices.Equal(got.UserAgents, []OverviewTerm{{"curl/8", 57}}) ||
		len(got.Actions) != 0 || got.Fields.Query != "query" || got.Fields.UserAgent != "user_agent" ||
		got.Fields.Target != "target" || !slices.Equal(got.Targets, []OverviewTerm{{"portal.lab:8080", 57}}) {
		t.Fatalf("breakdown = %+v", got)
	}
	if len(got.Events) != 2 || got.Events[0].Path != "/api/Users" || got.Events[1].Query != "email=a" || got.Events[1].UserAgent != "curl/8" ||
		got.Events[1].User != "jim@lab.test" || got.Events[0].User != "" || !slices.Equal(got.Users, []OverviewTerm{{"jim@lab.test", 57}}) {
		t.Fatalf("events = %+v", got.Events)
	}
}

// A rule trace keeps the requests the rule's findings name in the window:
// each index with its own IDs; findings outside the window, of other rules
// or on documents outside the audit indexes are left out (the last with a
// warning).
func TestOpenSearchTraceRule(t *testing.T) {
	bar := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	var searched []string
	findingsAsked := 0
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_plugins/_security_analytics/findings/_search":
			findingsAsked++
			if r.URL.Query().Get("detectorType") != "artex_web" {
				t.Errorf("findings query = %s", r.URL.RawQuery)
			}
			_, _ = w.Write(osFindings(
				overviewFinding("f1", bar.Add(2*time.Minute), "SQL injection", []string{"high"},
					overviewFindingDoc("logs-web-1", "a1", bar.Add(time.Minute), "10.0.0.7", "/s"),
					overviewFindingDoc("logs-web-2", "a2", bar.Add(2*time.Minute), "10.0.0.7", "/s"),
					// Before the window: the overview's bar does not count it.
					overviewFindingDoc("logs-web-1", "a0", bar.Add(-time.Minute), "10.0.0.7", "/s"),
					// Not an audit index: it cannot be listed.
					overviewFindingDoc("waf-1", "w1", bar.Add(time.Minute), "10.0.0.7", "/s")),
				overviewFinding("f2", bar.Add(3*time.Minute), "Scanner", []string{"low"},
					overviewFindingDoc("logs-web-1", "a3", bar.Add(3*time.Minute), "10.0.0.8", "/")),
				// The same document reported again: listed once.
				overviewFinding("f3", bar.Add(4*time.Minute), "SQL injection", []string{"high"},
					overviewFindingDoc("logs-web-1", "a1", bar.Add(time.Minute), "10.0.0.7", "/s")),
			))
		case "/logs-web-*/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}))
		case "/logs-web-*/_search":
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			searched = append(searched, string(raw))
			_, _ = w.Write(overviewSearch(2, map[string]any{}))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}, {Index: "logs-web-*", Kind: "alert", Findings: "artex_web"},
		{Index: "waf-*", Kind: "alert", Findings: "artex_web"}}
	req := TraceRequest{Range: "24h", Now: overviewNow, From: bar, To: bar.Add(30 * time.Minute),
		TraceFilter: TraceFilter{Rule: "SQL injection"}}
	got, err := OpenSearchTrace(t.Context(), c, auth, req)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"bool":{"minimum_should_match":1,"should":[` +
		`{"bool":{"filter":[{"term":{"_index":"logs-web-1"}},{"ids":{"values":["a1"]}}]}},` +
		`{"bool":{"filter":[{"term":{"_index":"logs-web-2"}},{"ids":{"values":["a2"]}}]}}]}}`
	if len(searched) != 1 || !strings.Contains(searched[0], want) {
		t.Fatalf("search = %v, want the clause %s", searched, want)
	}
	if findingsAsked != 1 || got.Filter.Rule != "SQL injection" {
		t.Fatalf("findings read %d times, filter %+v", findingsAsked, got.Filter)
	}
	if len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "1건은 감사 로그 인덱스 밖") {
		t.Fatalf("warnings = %v", got.Warnings)
	}

	// A rule with no findings in the window lists nothing.
	searched = nil
	req.Rule = "Path traversal"
	if _, err := OpenSearchTrace(t.Context(), c, auth, req); err != nil {
		t.Fatal(err)
	}
	if len(searched) != 1 || !strings.Contains(searched[0], `{"ids":{"values":[]}}`) {
		t.Fatalf("search = %v, want no documents", searched)
	}

	// Without a detection stream a rule cannot be traced.
	c.Streams = c.Streams[:1]
	req.Rule = "SQL injection"
	if _, err := OpenSearchTrace(t.Context(), c, auth, req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
	// A rule name is an exact value like the others.
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}, {Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}}
	req.Rule = "bad\nname"
	if _, err := OpenSearchTrace(t.Context(), c, auth, req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid for a control character", err)
	}
}

func TestOpenSearchTraceMissingField(t *testing.T) {
	// One index cannot apply the filter: it is left out, said so, and the
	// rest is still searched.
	var searched []string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/old-web/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "keyword"}))
		case strings.HasSuffix(r.URL.Path, "/_field_caps"):
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source.ip": "ip"}))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			searched = append(searched, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/_search"))
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			if !strings.Contains(string(raw), `"term":{"source.ip":"10.1.1.1"}`) || !strings.Contains(string(raw), `"status":{"gte":500,"lt":600}`) {
				t.Errorf("filter = %s", raw)
			}
			_, _ = w.Write(overviewSearch(3, map[string]any{}))
		default:
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{{Index: "web", Kind: "audit"}, {Index: "old-web", Kind: "audit"}, {Index: "web", Sourcetype: "web.alert", Kind: "alert"}}
	got, err := OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "7d", Now: overviewNow,
		TraceFilter: TraceFilter{SourceIP: "10.1.1.1", Status: TraceStatusServer}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(searched, []string{"web"}) || got.Total != 3 || !got.StatusClasses || got.Approximate || len(got.Warnings) != 1 ||
		!strings.Contains(got.Warnings[0], "old-web") || got.Interval != "3h" || len(got.Timeline) != 56 {
		t.Fatalf("searched %v, trace %+v", searched, got)
	}
}

// A shared link or an export is opened a little after it was made: its
// window may then start before the range, and is still read as given.
func TestOpenSearchTracePinnedWindow(t *testing.T) {
	from := overviewNow.Add(-24*time.Hour - 10*time.Minute)
	to := from.Add(time.Hour)
	var raw []byte
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_field_caps"):
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			raw, _ = json.Marshal(decodeSearchBody(t, r))
			_, _ = w.Write(overviewSearch(0, map[string]any{}))
		default:
			http.NotFound(w, r)
		}
	})
	got, err := OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "24h", Now: overviewNow, From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	if !got.Start.Equal(from) || !got.End.Equal(to) ||
		!strings.Contains(string(raw), `"gte":"2026-12-19T11:50:00.000Z"`) || !strings.Contains(string(raw), `"lt":"2026-12-19T12:50:00.000Z"`) {
		t.Fatalf("window %s – %s, body %s", got.Start, got.End, raw)
	}
	// More than one bar (30 minutes for 24h) early is outside the range.
	if _, err := OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "24h", Now: overviewNow,
		From: overviewNow.Add(-24*time.Hour - 30*time.Minute - time.Second)}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bar and a second early: %v", err)
	}
}

// A view of a directly-chosen window is traced in that window, however long
// ago it was: the preset ranges only reach back from now.
func TestOpenSearchTraceCustomWindow(t *testing.T) {
	start := overviewNow.Add(-40 * 24 * time.Hour)
	end := start.Add(3 * time.Hour)
	var raw []byte
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/_field_caps"):
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			raw, _ = json.Marshal(decodeSearchBody(t, r))
			_, _ = w.Write(overviewSearch(0, map[string]any{}))
		default:
			http.NotFound(w, r)
		}
	})
	read := func(req TraceRequest, wantStart, wantEnd time.Time) {
		t.Helper()
		got, err := OpenSearchTrace(t.Context(), c, auth, req)
		if err != nil {
			t.Fatal(err)
		}
		// Its bars are labelled as the overview labels a window this long.
		if !got.Start.Equal(wantStart) || !got.End.Equal(wantEnd) || got.Range != "24h" ||
			!strings.Contains(string(raw), `"gte":"`+wantStart.Format("2006-01-02T15:04:05.000Z")+`"`) ||
			!strings.Contains(string(raw), `"lt":"`+wantEnd.Format("2006-01-02T15:04:05.000Z")+`"`) {
			t.Fatalf("window %s – %s of %s, body %s", got.Start, got.End, got.Range, raw)
		}
	}
	whole := TraceRequest{Range: "custom", Start: start, Now: end}
	read(whole, start, end)
	bar := whole
	bar.From, bar.To = start.Add(time.Hour), start.Add(65*time.Minute)
	read(bar, bar.From, bar.To)
	// The pages after the first and an export pin the window they read.
	page := whole
	page.From, page.To, page.Before = start, end, start.Add(2*time.Hour)
	if _, err := OpenSearchTraceEvents(t.Context(), c, auth, page); err != nil {
		t.Fatal(err)
	}

	for name, req := range map[string]TraceRequest{
		"no start":     {Range: "custom", Now: end},
		"backwards":    {Range: "custom", Start: end, Now: start},
		"over 31 days": {Range: "custom", Start: start, Now: start.Add(overviewMaxSpan + time.Second)},
		"from before":  {Range: "custom", Start: start, Now: end, From: start.Add(-time.Second)},
		"from after":   {Range: "custom", Start: start, Now: end, From: end},
	} {
		if _, err := OpenSearchTrace(t.Context(), c, auth, req); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOpenSearchTraceInvalid(t *testing.T) {
	c := Config{Type: TypeOpenSearch, BaseURL: "https://search.example.test:9200", Streams: []LogStream{{Index: "web", Kind: "audit"}}}
	for name, req := range map[string]TraceRequest{
		"range":          {Range: "90d"},
		"status":         {TraceFilter: TraceFilter{Status: "200"}},
		"origin":         {TraceFilter: TraceFilter{Origin: "scanner"}},
		"control":        {TraceFilter: TraceFilter{Path: "/a\n/b"}},
		"long":           {TraceFilter: TraceFilter{UserAgent: strings.Repeat("a", traceMaxValue+1)}},
		"before range":   {Now: overviewNow, From: overviewNow.Add(-26 * time.Hour)},
		"after range":    {Now: overviewNow, From: overviewNow.Add(time.Minute)},
		"empty window":   {Now: overviewNow, From: overviewNow.Add(-time.Hour), To: overviewNow.Add(-2 * time.Hour)},
		"unsaved index":  {Index: "other"},
		"offset":         {OffsetMinutes: -15 * 60},
		"splunk (below)": {},
	} {
		cfg := c
		if name == "splunk (below)" {
			cfg = Config{BaseURL: "https://splunk.example.test:8089"}
		}
		if _, err := OpenSearchTrace(t.Context(), cfg, Credentials{}, req); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOpenSearchTraceOrigin(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	known := "0b8a6a52-4a4e-4f53-9a26-55c1fbc0a8b1"
	run := VerificationRun{ID: known, Start: at, End: at.Add(time.Hour)}
	var filters []string
	marking := true
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/old-web/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword"}))
		case strings.HasSuffix(r.URL.Path, "/_field_caps"):
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "artex_verification_id": "keyword"}))
		case strings.HasSuffix(r.URL.Path, "/_search"):
			body := decodeSearchBody(t, r)
			filter, _ := json.Marshal(jsonAt(body, "query", "bool", "filter"))
			filters = append(filters, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/_search")+" "+string(filter))
			if strings.HasPrefix(r.URL.Path, "/web/") && (jsonAt(body, "aggs", "artex") != nil) != marking {
				t.Errorf("marking %v, aggs %v", marking, body["aggs"])
			}
			_, _ = w.Write(overviewSearch(9, map[string]any{"artex": map[string]any{"doc_count": 0}, "unverified": map[string]any{"doc_count": 9}},
				osHit("web-1", "e1", at.Add(time.Minute), `{"@timestamp":"2026-12-20T03:01:00Z","path":"/a","artex_verification_id":"5c1d3e1e-0f6c-4a51-8d6e-5b0f2c9b7e10"}`)))
		default:
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{{Index: "web", Kind: "audit"}, {Index: "old-web", Kind: "audit"}}
	runs := func(time.Time, time.Time) ([]VerificationRun, error) { return []VerificationRun{run}, nil }

	// Only unverified IDs: an index that records no ID has none and is left out.
	got, err := OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "24h", Now: overviewNow, Runs: runs,
		TraceFilter: TraceFilter{Origin: OriginUnverified}})
	if err != nil {
		t.Fatal(err)
	}
	if len(filters) != 1 || !strings.Contains(filters[0], `{"exists":{"field":"artex_verification_id"}}],"must_not":[{"bool":{"minimum_should_match":1,"should":[{"bool":{"filter":[{"term":{"artex_verification_id":"`+known+`"}}`) {
		t.Fatalf("filters = %v", filters)
	}
	if got.Artex == nil || *got.Artex != 0 || *got.Unverified != 9 || len(got.Warnings) != 1 || !strings.Contains(got.Warnings[0], "old-web에는 검증 ID") ||
		len(got.Events) != 1 || got.Events[0].Origin != OriginUnverified {
		t.Fatalf("trace = %+v", got)
	}

	// All but ARTEX's own: an index without the field is searched whole.
	filters = nil
	if _, err = OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "24h", Now: overviewNow, Runs: runs,
		TraceFilter: TraceFilter{Origin: OriginOther}}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(filters)
	if len(filters) != 2 || strings.Contains(filters[0], "must_not") || !strings.HasPrefix(filters[0], "old-web ") ||
		!strings.Contains(filters[1], `{"bool":{"must_not":[{"bool":{"minimum_should_match":1`) {
		t.Fatalf("filters = %v", filters)
	}

	// ARTEX's own, with no run records to go by: nothing matches.
	filters, marking = nil, false
	if _, err = OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "24h", Now: overviewNow,
		TraceFilter: TraceFilter{Origin: OriginARTEX}}); err != nil {
		t.Fatal(err)
	}
	if len(filters) != 1 || !strings.Contains(filters[0], `{"match_none":{}}`) {
		t.Fatalf("filters = %v", filters)
	}
}

// Indexes whose fields match are traced in one search, each kept to its
// datasets, and each still gets its own Discover link.
func TestOpenSearchTraceSharedSearch(t *testing.T) {
	fields := map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}
	var searched []string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/web/_field_caps":
			_, _ = w.Write(overviewCapsOn([]string{"web"}, fields))
		case "/shop-*/_field_caps":
			_, _ = w.Write(overviewCapsOn([]string{"shop-2026.12.20"}, fields))
		case "/web,shop-*/_search":
			searched = append(searched, r.URL.Path)
			raw, _ := json.Marshal(decodeSearchBody(t, r))
			if !strings.Contains(string(raw), `{"terms":{"_index":["shop-2026.12.20"]}},{"terms":{"event.dataset":["shop.audit"]}}`) ||
				!strings.Contains(string(raw), `"term":{"source_ip":"10.0.0.7"}`) {
				t.Errorf("body = %s", raw)
			}
			_, _ = w.Write(overviewSearch(5, map[string]any{"sources": testBuckets("10.0.0.7", 5)}))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.DashboardsURL = "https://dashboards.example.test"
	c.Streams = []LogStream{{Index: "web", Sourcetype: "web.audit", Kind: "audit"}, {Index: "shop-*", Sourcetype: "shop.audit", Kind: "audit"}}
	got, err := OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "24h", Now: overviewNow, TraceFilter: TraceFilter{SourceIP: "10.0.0.7"}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Approximate || len(searched) != 1 || got.Total != 5 || !slices.Equal(got.Sources, []OverviewTerm{{"10.0.0.7", 5}}) || len(got.Discover) != 2 ||
		got.Discover[0].Index != "web" || got.Discover[1].Index != "shop-*" || !strings.Contains(got.Discover[1].URL, "shop.audit") {
		t.Fatalf("searched %v, trace %+v", searched, got)
	}
}

// TestOpenSearchTracePaging reads a trace a page at a time from two indexes
// searched apart: every request is listed once, newest first, and the
// requests logged at one time are never split between pages.
func TestOpenSearchTracePaging(t *testing.T) {
	base := overviewNow.Add(-time.Hour)
	at := func(s int) time.Time { return base.Add(time.Duration(s) * time.Second) }
	// seconds after base, per index: 8 and 6 are each logged three times
	// across both indexes, so a page of three cannot end inside them alone.
	docs := map[string][]int{"web": {9, 8, 8, 6, 5, 3}, "old": {8, 7, 6, 6, 4}}
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		index := strings.Trim(strings.TrimSuffix(r.URL.Path, "/_search"), "/")
		if strings.HasSuffix(r.URL.Path, "/_field_caps") {
			status := "integer"
			if strings.HasPrefix(r.URL.Path, "/old/") {
				status = "keyword" // a field of another type: searched apart
			}
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": status}))
			return
		}
		body := decodeSearchBody(t, r)
		window, _ := jsonAt(body, "query", "bool", "filter").([]any)
		bounds := jsonAt(window[0].(map[string]any), "range", "@timestamp").(map[string]any)
		from, _ := time.Parse(time.RFC3339, bounds["gte"].(string))
		to, _ := time.Parse(time.RFC3339, bounds["lt"].(string))
		var hits []map[string]any
		for i, s := range docs[index] {
			if at(s).Before(from) || !at(s).Before(to) {
				continue
			}
			hits = append(hits, osHit(index, fmt.Sprintf("%s-%d", index, i), at(s),
				fmt.Sprintf(`{"@timestamp":%q,"path":"/%s/%d"}`, at(s).Format(time.RFC3339), index, i)))
		}
		total := len(hits)
		hits = hits[:min(len(hits), int(body["size"].(float64)))]
		_, _ = w.Write(overviewSearch(total, map[string]any{}, hits...))
	})
	c.Streams = []LogStream{{Index: "web", Kind: "audit"}, {Index: "old", Kind: "audit"}}
	req := TraceRequest{Range: "24h", Now: overviewNow, Events: 3}
	first, err := OpenSearchTrace(t.Context(), c, auth, req)
	if err != nil {
		t.Fatal(err)
	}
	if first.Total != 11 || first.Next == nil || !first.Next.Equal(at(8)) {
		t.Fatalf("first page: total %d, next %v, events %d", first.Total, first.Next, len(first.Events))
	}
	pages := [][]OverviewEvent{first.Events}
	req.From, req.To = first.Start, first.End
	for next := first.Next; next != nil; {
		req.Before = *next
		page, err := OpenSearchTraceEvents(t.Context(), c, auth, req)
		if err != nil {
			t.Fatal(err)
		}
		if len(pages) > 5 {
			t.Fatalf("paging does not end: %+v", page)
		}
		pages = append(pages, page.Events)
		next = page.Next
	}
	var got []string
	seen := map[string]bool{}
	for i, page := range pages {
		var line []string
		for _, e := range page {
			if seen[e.Path] {
				t.Errorf("%s listed twice", e.Path)
			}
			seen[e.Path] = true
			line = append(line, strconv.Itoa(int(e.Time.Sub(base)/time.Second)))
		}
		got = append(got, strings.Join(line, " "))
		if i > 0 && len(page) > 0 && len(pages[i-1]) > 0 && !page[0].Time.Before(pages[i-1][len(pages[i-1])-1].Time) {
			t.Errorf("page %d starts at %v, not before the page above", i, page[0].Time)
		}
	}
	// 9 | 8 8 8 (all three) ; 7 | 6 6 6 ; 5 4 3
	if want := []string{"9 8 8 8", "7 6 6 6", "5 4 3"}; !slices.Equal(got, want) || len(seen) != 11 {
		t.Fatalf("pages = %q, want %q (%d listed)", got, want, len(seen))
	}

	// Where nothing was logged, the page still reads a list.
	empty := TraceRequest{Range: "24h", Now: overviewNow, From: at(20), To: at(30)}
	none, err := OpenSearchTrace(t.Context(), c, auth, empty)
	if err != nil {
		t.Fatal(err)
	}
	empty.Before = at(30)
	noMore, err := OpenSearchTraceEvents(t.Context(), c, auth, empty)
	if err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]any{"a trace": none, "its next page": noMore} {
		if raw, _ := json.Marshal(answer); !strings.Contains(string(raw), `"events":[]`) {
			t.Errorf("%s of an empty window: %s", name, raw)
		}
	}

	// A page must start inside the window it pages.
	req.Before = first.End.Add(time.Second)
	if _, err := OpenSearchTraceEvents(t.Context(), c, auth, req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("before past the window: %v", err)
	}
	req.Before = time.Time{}
	if _, err := OpenSearchTraceEvents(t.Context(), c, auth, req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no before: %v", err)
	}
}
