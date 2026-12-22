package securitysource

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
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
				"query": "keyword", "method": "keyword", "status": "integer", "source_ip": "ip", "user_agent": "keyword", "target": "keyword"}))
		case "/logs-web-*/_search":
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
			if jsonAt(body, "aggs", "targets", "terms", "field") != "target" {
				t.Errorf("targets agg = %s", raw)
			}
			// Exact values only, inside the bar's window.
			filter, _ := jsonAt(body, "query", "bool", "filter").([]any)
			if len(filter) != 3 || jsonAt(filter[1].(map[string]any), "term", "source_ip") != "10.0.0.7" ||
				!strings.Contains(string(raw), `"terms":{"status":["401","403"]}`) ||
				!strings.Contains(string(raw), `"gte":"2026-12-20T03:00:00.000Z"`) || !strings.Contains(string(raw), `"lt":"2026-12-20T03:30:00.000Z"`) {
				t.Errorf("filter = %s", raw)
			}
			if body["size"] != float64(traceEvents) || body["track_total_hits"] != true ||
				jsonAt(body, "aggs", "timeline", "date_histogram", "fixed_interval") != "60s" ||
				jsonAt(body, "aggs", "timeline", "aggs", "classes") == nil || jsonAt(body, "aggs", "user_agents") == nil {
				t.Errorf("body = %s", raw)
			}
			if src, _ := body["_source"].([]any); !slices.Contains(src, any("query")) || !slices.Contains(src, any("path")) {
				t.Errorf("_source = %v", body["_source"])
			}
			hits := []map[string]any{
				osHit("logs-web-1", "e1", bar.Add(4*time.Minute),
					`{"@timestamp":"2026-12-20T03:04:00Z","path":"/rest/user/login","query":"email=a","method":"POST","status":401,"source_ip":"10.0.0.7","user_agent":"curl/8"}`),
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
				"targets":     testBuckets("portal.lab:8080", 57),
			}, hits...))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	got, err := OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "24h", Now: overviewNow,
		From: bar, To: bar.Add(30 * time.Minute), TraceFilter: TraceFilter{SourceIP: "10.0.0.7", Status: TraceStatusAuth}})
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
	if len(got.Events) != 2 || got.Events[0].Path != "/api/Users" || got.Events[1].Query != "email=a" || got.Events[1].UserAgent != "curl/8" {
		t.Fatalf("events = %+v", got.Events)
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
