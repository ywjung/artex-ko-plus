package securitysource

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDashboardsPattern(t *testing.T) {
	for index, want := range map[string]string{
		"practice-juice-shop-*": "practice-juice-shop", "practice-sample-web": "practice-sample-web",
		"logs_*": "logs", "logs.*": "logs", "*": "", "web": "web",
	} {
		if got := DashboardsPattern(index); got != want {
			t.Errorf("DashboardsPattern(%q) = %q, want %q", index, got, want)
		}
	}
}

func TestDiscoverQuery(t *testing.T) {
	c := Config{SourcetypeField: "event.dataset"}
	f := OverviewFields{SourceIP: "source_ip", UserAgent: "user_agent", User: "user", Path: "path.keyword", Status: "status"}
	// Logged values are attacker-controlled: quotes and backslashes stay inside the string.
	got := discoverQuery(c, f, true, []string{"juice_shop.audit"}, TraceFilter{SourceIP: "10.0.0.7",
		UserAgent: `sqlmap" or *:*`, User: "a@b.c", Path: `/a\b`, Status: TraceStatusClient, Origin: OriginARTEX})
	want := `event.dataset:"juice_shop.audit" and source_ip:"10.0.0.7" and user_agent:"sqlmap\" or *:*" and user:"a@b.c" and path.keyword:"/a\\b" and status >= 400 and status < 500`
	if got != want {
		t.Fatalf("query =\n%s\nwant\n%s", got, want)
	}
	if got := discoverQuery(c, f, false, []string{"a", "b"}, TraceFilter{Status: TraceStatusAuth}); got != `(event.dataset:"a" or event.dataset:"b") and (status:"401" or status:"403")` {
		t.Fatalf("auth query = %s", got)
	}
	// A keyword status has no 4xx range; the trace refuses that, and the link adds nothing.
	if got := discoverQuery(c, f, false, nil, TraceFilter{Status: TraceStatusServer}); got != "" {
		t.Fatalf("keyword status query = %s", got)
	}
	if got := dqlField("odd field:(x)"); got != `odd\ field\:\(x\)` {
		t.Fatalf("field = %s", got)
	}
}

// discoverState decodes a Discover link's rison state by name.
func discoverState(t *testing.T, link string) (string, map[string]string) {
	t.Helper()
	base, fragment, ok := strings.Cut(link, "#?")
	if !ok {
		t.Fatalf("link without state: %s", link)
	}
	state := map[string]string{}
	for _, part := range strings.Split(fragment, "&") {
		name, value, _ := strings.Cut(part, "=")
		decoded, err := url.PathUnescape(value)
		if err != nil || strings.ContainsAny(value, " &=#+\"") {
			t.Fatalf("%s not encoded for a fragment: %q", name, value)
		}
		state[name] = decoded
	}
	return base, state
}

func TestDiscoverURL(t *testing.T) {
	c := Config{TimestampField: "@timestamp", DashboardsURL: "http://127.0.0.1:5602"}
	f := OverviewFields{Method: "method", Path: "path.keyword", Status: "status", SourceIP: "source_ip", UserAgent: "user_agent", User: "user"}
	start := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	link := discoverURL(c, "practice-juice-shop", f, start, start.Add(30*time.Minute), `user_agent:"it's #1 & 100%!"`)
	base, state := discoverState(t, link)
	if base != "http://127.0.0.1:5602/app/data-explorer/discover" {
		t.Fatalf("base = %s", base)
	}
	if want := "(discover:(columns:!('method','path','status','source_ip','user_agent','user'),sort:!(!('@timestamp',desc)))," +
		"metadata:(indexPattern:'practice-juice-shop',view:discover))"; state["_a"] != want {
		t.Fatalf("_a = %s", state["_a"])
	}
	if want := "(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:'2026-12-20T03:00:00.000Z',to:'2026-12-20T03:30:00.000Z'))"; state["_g"] != want {
		t.Fatalf("_g = %s", state["_g"])
	}
	// Rison escapes ' and ! with !; the rest is percent-encoded.
	if want := `(filters:!(),query:(language:kuery,query:'user_agent:"it!'s #1 & 100%!!"'))`; state["_q"] != want {
		t.Fatalf("_q = %s", state["_q"])
	}
}

func TestOpenSearchTraceDiscoverAndExport(t *testing.T) {
	at := overviewNow.Add(-30 * time.Minute)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/logs-web-*/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}))
		case "/logs-web-*/_search":
			body := decodeSearchBody(t, r)
			if body["size"] != float64(TraceEventsPage+1) {
				raw, _ := json.Marshal(body)
				t.Errorf("export size: %s", raw)
			}
			_, _ = w.Write(overviewSearch(12000, map[string]any{}, osHit("logs-web-1", "e1", at,
				`{"@timestamp":"`+at.Format(time.RFC3339)+`","path":"/a","status":404,"source_ip":"10.0.0.7"}`)))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.DashboardsURL = "http://127.0.0.1:5602"
	c.Streams = []LogStream{{Index: "logs-web-*", Sourcetype: "web.audit", Kind: "audit"}}
	got, err := OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "1h", Now: overviewNow, Events: 50000,
		TraceFilter: TraceFilter{SourceIP: "10.0.0.7", Status: TraceStatusClient}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Total != 12000 || len(got.Events) != 1 || len(got.Discover) != 1 || got.Discover[0].Index != "logs-web-*" {
		t.Fatalf("trace = total %d, events %d, discover %+v", got.Total, len(got.Events), got.Discover)
	}
	_, state := discoverState(t, got.Discover[0].URL)
	if !strings.Contains(state["_a"], "indexPattern:'logs-web'") ||
		!strings.Contains(state["_q"], `query:'event.dataset:"web.audit" and source_ip:"10.0.0.7" and status >= 400 and status < 500'`) ||
		!strings.Contains(state["_g"], "from:'2026-12-20T11:00:00.000Z',to:'2026-12-20T12:00:00.000Z'") {
		t.Fatalf("discover state = %v", state)
	}

	// Without the Dashboards address there is no link.
	c.DashboardsURL = ""
	got, err = OpenSearchTrace(t.Context(), c, auth, TraceRequest{Range: "1h", Now: overviewNow, Events: TraceExportEvents})
	if err != nil || len(got.Discover) != 0 || got.Discover == nil {
		t.Fatalf("no dashboards: %v %+v", err, got.Discover)
	}
}
