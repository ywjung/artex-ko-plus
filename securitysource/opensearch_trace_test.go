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
				"query": "keyword", "method": "keyword", "status": "integer", "source_ip": "ip", "user_agent": "keyword"}))
		case "/logs-web-*/_search":
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(body)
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
		len(got.Actions) != 0 || got.Fields.Query != "query" || got.Fields.UserAgent != "user_agent" {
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

func TestOpenSearchTraceInvalid(t *testing.T) {
	c := Config{Type: TypeOpenSearch, BaseURL: "https://search.example.test:9200", Streams: []LogStream{{Index: "web", Kind: "audit"}}}
	for name, req := range map[string]TraceRequest{
		"range":          {Range: "90d"},
		"status":         {TraceFilter: TraceFilter{Status: "200"}},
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
