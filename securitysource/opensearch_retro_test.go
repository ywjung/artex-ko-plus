package securitysource

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// retroFixture is a connection whose detector checked only one of the stored
// attacks: a1 (SQL injection) has a finding, a2 (SQL injection) and a3
// (SQL injection and Scanner) do not. pages collects the searches of the
// stored logs; hits answers them when set.
func retroFixture(t *testing.T, at time.Time, pages *[]map[string]any, hits func(from int) []map[string]any) (Config, Credentials) {
	t.Helper()
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_plugins/_security_analytics/findings/_search":
			_, _ = w.Write(osFindings(overviewFinding("f1", at.Add(time.Minute), "SQL injection", []string{"high", "artex_web", "attack.t1190"},
				overviewFindingDoc("logs-web-1", "a1", at, "10.0.0.7", "/s"))))
		case "/_plugins/_security_analytics/detectors/_search":
			_, _ = fmt.Fprintf(w, `{"hits":{"hits":[{"_source":{"detector_type":"artex_web","enabled":true,"enabled_time":%d,"inputs":[{"detector_input":{
				"custom_rules":[{"id":"r1"},{"id":"r2"},{"id":"r3"}],"pre_packaged_rules":[]}}]}}]}}`, at.Add(-9*time.Minute).UnixMilli())
		case "/_plugins/_security_analytics/rules/_search":
			_, _ = fmt.Fprint(w, `{"hits":{"hits":[
				{"_id":"r1","_source":{"rule":{"title":"SQL injection","level":"high","tags":[{"value":"attack.t1190"}],"queries":[{"value":"query: *UNION_ws_SELECT*"}],"aggregationQueries":[]}}},
				{"_id":"r2","_source":{"rule":{"title":"Scanner","level":"Medium","tags":[{"value":"attack.reconnaissance"}],"queries":[{"value":"user_agent: *sqlmap*"}],"aggregationQueries":[]}}},
				{"_id":"r3","_source":{"rule":{"title":"Many logins","level":"high","tags":[],"queries":[{"value":"status: 401"}],"aggregationQueries":[{"value":"{}"}]}}}]}}`)
		case "/logs-web-*/_field_caps":
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date", "path": "keyword", "status": "integer", "source_ip": "ip"}))
		case "/logs-web-*/_search":
			body := decodeSearchBody(t, r)
			if jsonAt(body, "query", "bool", "should") == nil {
				_, _ = w.Write(overviewSearch(0, map[string]any{}))
				return
			}
			*pages = append(*pages, body)
			if hits != nil {
				from, _ := body["from"].(float64)
				_, _ = w.Write(osResponse(0, hits(int(from))...))
				return
			}
			_, _ = w.Write(osResponse(3,
				retroHit("a3", at.Add(2*time.Minute), "10.0.0.8", "r2", "r1"),
				retroHit("a2", at.Add(time.Minute), "10.0.0.7", "r1"),
				retroHit("a1", at, "10.0.0.7", "r1")))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}, {Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}}
	return c, auth
}

func retroHit(id string, at time.Time, ip string, rules ...string) map[string]any {
	hit := osHit("logs-web-1", id, at, fmt.Sprintf(`{"path":"/s","status":200,"source_ip":%q}`, ip))
	hit["matched_queries"] = rules
	return hit
}

// TestOverviewMissed: asked only for what the detectors missed, the overview
// counts it and leaves the detections as they were reported.
func TestOverviewMissed(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	var pages []map[string]any
	c, auth := retroFixture(t, at, &pages, nil)
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "24h", Now: at.Add(3 * time.Hour), Missed: true})
	if err != nil {
		t.Fatal(err)
	}
	d := got.Detections
	if d == nil || d.Total != 1 || d.Retro != nil || len(d.Rules) != 1 || d.Rules[0].Retro != 0 || len(d.Incidents) != 1 || len(pages) != 1 {
		t.Fatalf("detections = %+v", d)
	}
	if d.Watch == nil || d.Watch.Missed != 2 || d.Watch.MissedLevel != "high" {
		t.Fatalf("watch = %+v", d.Watch)
	}
}

// TestRuleBookSince: a detector checks with every rule from when it was last
// changed, not from when it was first enabled.
func TestRuleBookSince(t *testing.T) {
	changed := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"hits":{"hits":[{"_source":{"detector_type":"a","enabled":true,"enabled_time":%d,"last_update_time":%d}},
			{"_source":{"detector_type":"a","enabled":true,"enabled_time":%d,"last_update_time":%d}},
			{"_source":{"detector_type":"a","enabled":false,"last_update_time":%d}}]}}`,
			changed.Add(-time.Hour).UnixMilli(), changed.UnixMilli(), changed.Add(-2*time.Hour).UnixMilli(), changed.Add(-3*time.Hour).UnixMilli(), changed.Add(time.Hour).UnixMilli())
	})
	list, _, err := searchDetectors(t.Context(), c, auth, []string{"a"})
	if err != nil || len(list) != 2 || !list[0].since.Equal(changed) || !list[1].since.Equal(changed.Add(-2*time.Hour)) {
		t.Fatalf("detectors = %+v, %v", list, err)
	}
}

// TestRuleBookStopped: a detector turned off in the range is told of beside
// the enabled ones, but not one turned off before, nor one the practice lab's
// setup replaced.
func TestRuleBookStopped(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	detector := func(id, name string, enabled bool, changed time.Time, rules int) map[string]any {
		ids := make([]map[string]any, rules)
		for i := range ids {
			ids[i] = map[string]any{"id": fmt.Sprintf("%s-r%d", id, i)}
		}
		source := map[string]any{"name": name, "detector_type": "a", "enabled": enabled, "enabled_time": nil, "last_update_time": changed.UnixMilli(),
			"inputs": []any{map[string]any{"detector_input": map[string]any{"custom_rules": ids, "pre_packaged_rules": []any{}}}}}
		if enabled {
			source["enabled_time"] = changed.UnixMilli()
		}
		return map[string]any{"_id": id, "_source": source}
	}
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/detectors/_search") {
			_, _ = fmt.Fprint(w, `{"hits":{"hits":[]}}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"hits": map[string]any{"hits": []any{
			detector("on", "web", true, at.Add(-5*time.Hour), 10),
			detector("first", "web-2", false, at.Add(-2*time.Hour), 1),
			detector("last", "web-3", false, at.Add(-time.Hour), 3),
			detector("before", "kept off", false, at.Add(-30*24*time.Hour), 2),
			detector("old", retiredDetectorPrefix+"20261220-010000", false, at.Add(-2*time.Hour), 8),
		}}})
	})
	watch := readRuleBook(t.Context(), c, auth, []string{"a"}, nil).watch(at.Add(-24*time.Hour), at)
	want := []StoppedDetector{{ID: "last", Name: "web-3", At: at.Add(-time.Hour), Rules: 3}, {ID: "first", Name: "web-2", At: at.Add(-2 * time.Hour), Rules: 1}}
	if watch == nil || watch.Detectors != 1 || !reflect.DeepEqual(watch.Stopped, want) {
		t.Fatalf("watch = %+v, want stopped %+v", watch, want)
	}
	// All of them are passed on as listed, for whoever remembers them.
	l := watch.Listing
	if l == nil || !l.Complete || len(l.Detectors) != 5 || !slices.Equal(l.Types, []string{"a"}) || time.Since(l.At) > time.Minute {
		t.Fatalf("listing = %+v", l)
	}
	if first, retired := l.Detectors[0], l.Detectors[4]; first != (ListedDetector{ID: "on", Name: "web", LogType: "a", Rules: 10, Enabled: true}) ||
		retired.ID != "old" || retired.Enabled || retired.StoppedAt != nil {
		t.Fatalf("listed %+v and %+v", first, retired)
	}
}

// TestDetectorListingComplete: a detector missing from a listing that timed
// out, lost a shard or was full is not one that was deleted.
func TestDetectorListingComplete(t *testing.T) {
	hit := `{"_id":"d","_source":{"name":"web","detector_type":"a","enabled":true}}`
	for name, c := range map[string]struct {
		body string
		want bool
	}{
		"whole":     {`{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[` + hit + `]}}`, true},
		"none":      {`{"timed_out":false,"_shards":{"failed":0},"hits":{"hits":[]}}`, true},
		"timed out": {`{"timed_out":true,"_shards":{"failed":0},"hits":{"hits":[` + hit + `]}}`, false},
		"shard":     {`{"timed_out":false,"_shards":{"failed":1},"hits":{"hits":[` + hit + `]}}`, false},
		"full":      {`{"hits":{"hits":[` + strings.TrimSuffix(strings.Repeat(hit+",", coverageDetectors), ",") + `]}}`, false},
	} {
		c1, auth := openSearchFixture(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, c.body) })
		_, listing, err := searchDetectors(t.Context(), c1, auth, []string{"a"})
		if err != nil || listing.Complete != c.want {
			t.Errorf("%s: complete = %+v, %v, want %v", name, listing, err, c.want)
		}
	}
}

// The setup script names the detectors it retires; the two must agree, or each
// change of a practice rule would be told of as a detector turned off.
func TestRetiredDetectorPrefix(t *testing.T) {
	raw, err := os.ReadFile("../scripts/opensearch-setup.py")
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`(?m)^DETECTOR = "([^"]+)"$`).FindSubmatch(raw)
	suffix := regexp.MustCompile(`(?m)^RETIRED_PREFIX = f"\{DETECTOR\}([^"]+)"$`).FindSubmatch(raw)
	if name == nil || suffix == nil || string(name[1])+string(suffix[1]) != retiredDetectorPrefix {
		t.Fatalf("the setup script retires as %q%q, the app looks for %q", name, suffix, retiredDetectorPrefix)
	}
}

func TestOverviewRetro(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	var pages []map[string]any
	c, auth := retroFixture(t, at, &pages, nil)
	req := OverviewRequest{Range: "24h", Now: at.Add(3 * time.Hour), Retro: true, Coverage: true}
	got, err := OpenSearchOverview(t.Context(), c, auth, req)
	if err != nil {
		t.Fatal(err)
	}
	d := got.Detections
	if d == nil || d.Total != 4 || d.Retro == nil || d.Retro.Count != 3 || d.Retro.Rules != 2 || d.Retro.Truncated ||
		!strings.Contains(d.Retro.Note, "규칙 1개") || !d.Retro.Until.Equal(req.Now) {
		t.Fatalf("detections = %+v, retro %+v", d, d.Retro)
	}
	// Enabled nine minutes before the first attack, and given ten to start:
	// the two that came after were missed while it ran.
	if w := d.Watch; w == nil || w.Detectors != 1 || w.Since == nil || !w.Since.Equal(at.Add(-9*time.Minute)) || w.Missed != 2 ||
		!w.MissedFrom.Equal(at.Add(2*time.Minute)) || !w.MissedTo.Equal(at.Add(2*time.Minute)) || w.MissedLevel != "high" ||
		!reflect.DeepEqual(w.MissedRules, []OverviewTerm{{Key: "SQL injection", Count: 1}, {Key: "Scanner", Count: 1}}) {
		t.Fatalf("watch = %+v", d.Watch)
	}
	counts := map[string][2]int{}
	for _, r := range d.Rules {
		counts[r.Name+"/"+r.Level] = [2]int{r.Count, r.Retro}
	}
	if want := map[string][2]int{"SQL injection/high": {3, 2}, "Scanner/medium": {1, 1}}; !reflect.DeepEqual(counts, want) {
		t.Fatalf("rules = %v, want %v", counts, want)
	}
	groups := map[string][2]int{}
	for _, g := range d.Groups {
		groups[g.Rule+"/"+g.SourceIP] = [2]int{g.Count, g.Retro}
	}
	if want := map[string][2]int{"SQL injection/10.0.0.7": {2, 1}, "SQL injection/10.0.0.8": {1, 1}, "Scanner/10.0.0.8": {1, 1}}; !reflect.DeepEqual(groups, want) {
		t.Fatalf("groups = %v, want %v", groups, want)
	}
	// The incident a detector reported first is not late; the other is.
	incidents := map[string][2]any{}
	for _, i := range d.Incidents {
		incidents[i.SourceIP] = [2]any{i.Retro, i.Late}
	}
	if want := map[string][2]any{"10.0.0.7": {1, false}, "10.0.0.8": {2, true}}; !reflect.DeepEqual(incidents, want) {
		t.Fatalf("incidents = %v, want %v", incidents, want)
	}
	retro := 0
	for _, b := range d.Timeline {
		retro += b.Retro
	}
	if marked := len(slices.DeleteFunc(slices.Clone(d.Recent), func(f OverviewFinding) bool { return !f.Retro })); marked != 3 || retro != 3 {
		t.Fatalf("recent marks %d, timeline marks %d, want 3", marked, retro)
	}
	// A rule's tags come with it: the scanner's match is reconnaissance. The
	// coverage only counts what the detector reported.
	if !reflect.DeepEqual(d.Tactics, []OverviewTerm{{Key: "reconnaissance", Count: 1}}) {
		t.Fatalf("tactics = %+v", d.Tactics)
	}
	if n := d.Coverage.Techniques[0].Rules[0]; n.Name != "SQL injection" || n.Count != 1 {
		t.Fatalf("coverage rule = %+v", n)
	}

	if len(pages) != 1 {
		t.Fatalf("%d searches of the stored logs, want 1", len(pages))
	}
	should, _ := json.Marshal(jsonAt(pages[0], "query", "bool", "should"))
	if want := `[{"query_string":{"_name":"r1","lenient":true,"query":"query: *UNION\\ SELECT*"}},` +
		`{"query_string":{"_name":"r2","lenient":true,"query":"user_agent: *sqlmap*"}}]`; string(should) != want {
		t.Fatalf("rules asked = %s, want %s", should, want)
	}

	// Not asked for, the stored logs are left alone.
	pages = nil
	req.Retro = false
	if got, err = OpenSearchOverview(t.Context(), c, auth, req); err != nil || got.Detections.Total != 1 || got.Detections.Retro != nil || len(pages) != 0 {
		t.Fatalf("without retro: %+v, %v, %d searches", got.Detections, err, len(pages))
	}
}

// The latest logs are the detector's: it may not have run over them yet.
func TestOverviewRetroGrace(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var pages []map[string]any
	c, auth := retroFixture(t, now.Add(-time.Hour), &pages, nil)
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "24h", Now: now, Retro: true})
	if err != nil || len(pages) != 1 {
		t.Fatalf("%v, %d searches", err, len(pages))
	}
	if late := now.Sub(got.Detections.Retro.Until); late < retroGrace-2*time.Second || late > retroGrace+2*time.Second {
		t.Fatalf("checked until %s before now, want %s", late, retroGrace)
	}
}

func TestRuleBookWatch(t *testing.T) {
	early, late := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC), time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		book ruleBook
		want *OverviewWatch
	}{
		"not listed":         {ruleBook{}, nil},
		"none enabled":       {ruleBook{listed: true}, &OverviewWatch{}},
		"the last of them":   {ruleBook{listed: true, detectors: []ruleDetector{{since: late}, {since: early}}}, &OverviewWatch{Detectors: 2, Since: &late}},
		"one without a time": {ruleBook{listed: true, detectors: []ruleDetector{{since: late}, {}}}, &OverviewWatch{Detectors: 2}},
	} {
		if got := c.book.watch(time.Time{}, time.Time{}); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
}

func TestOverviewRetroLimits(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	var pages []map[string]any
	c, auth := retroFixture(t, at, &pages, func(from int) []map[string]any {
		var hits []map[string]any
		for i := range retroPage {
			hits = append(hits, retroHit(fmt.Sprintf("d%d", from+i), at, "10.0.0.7", "r1"))
		}
		return hits
	})
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "24h", Now: at.Add(time.Hour), Retro: true})
	if err != nil {
		t.Fatal(err)
	}
	if r := got.Detections.Retro; !r.Truncated || r.Count != retroHits || len(pages) != retroHits/retroPage {
		t.Fatalf("retro = %+v after %d searches", r, len(pages))
	}
}

// A search the cluster refuses costs the stored logs' matches, no more.
func TestOverviewRetroFails(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_plugins/_security_analytics/findings/_search":
			_, _ = w.Write(osFindings(overviewFinding("f1", at.Add(time.Minute), "SQL injection", []string{"high"},
				overviewFindingDoc("logs-web-1", "a1", at, "10.0.0.7", "/s"))))
		case "/_plugins/_security_analytics/detectors/_search":
			_, _ = fmt.Fprint(w, `{"hits":{"hits":[{"_source":{"detector_type":"artex_web","enabled":true,"inputs":[{"detector_input":{"custom_rules":[{"id":"r1"}]}}]}}]}}`)
		case "/_plugins/_security_analytics/rules/_search":
			_, _ = fmt.Fprint(w, `{"hits":{"hits":[{"_id":"r1","_source":{"rule":{"title":"SQL injection","level":"high","queries":[{"value":"a: b"}]}}}]}}`)
		default:
			http.Error(w, `{"error":{"type":"search_phase_execution_exception","reason":"too many clauses"}}`, http.StatusBadRequest)
		}
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "alert", Findings: "artex_web"}}
	got, err := OpenSearchOverview(t.Context(), c, auth, OverviewRequest{Range: "24h", Now: at.Add(time.Hour), Retro: true})
	if err != nil {
		t.Fatal(err)
	}
	if d := got.Detections; d.Total != 1 || d.Retro.Count != 0 || !strings.HasPrefix(d.Retro.Note, "지난 로그를 다시 검사하지 못했습니다") ||
		!slices.Equal(got.Warnings, []string{d.Retro.Note}) {
		t.Fatalf("detections = %+v, retro %+v, warnings %v", d, d.Retro, got.Warnings)
	}
}

// A rule's trace lists what the overview counts for it.
func TestTraceRuleRetro(t *testing.T) {
	at := time.Date(2026, 12, 20, 3, 0, 0, 0, time.UTC)
	var pages []map[string]any
	c, auth := retroFixture(t, at, &pages, nil)
	c, err := validateOpenSearch(c)
	if err != nil {
		t.Fatal(err)
	}
	audit := []*overviewGroup{{index: "logs-web-*"}}
	for retro, want := range map[bool][]string{true: {"a1", "a2", "a3"}, false: {"a1"}} {
		pages = nil
		var warnings []string
		docs, err := traceRuleDocs(t.Context(), c, auth, TraceRequest{Retro: retro, TraceFilter: TraceFilter{Rule: "SQL injection"}},
			at.Add(-time.Hour), at.Add(time.Hour), audit, &warnings)
		if err != nil || len(warnings) > 0 {
			t.Fatalf("%v, %v", err, warnings)
		}
		slices.Sort(docs["logs-web-1"])
		if !reflect.DeepEqual(docs["logs-web-1"], want) {
			t.Errorf("retro %v: documents = %v, want %v", retro, docs, want)
		}
		if retro {
			if n := len(jsonAt(pages[0], "query", "bool", "should").([]any)); n != 1 {
				t.Errorf("the trace ran %d rules, want its own", n)
			}
		}
	}
}
