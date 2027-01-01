package securitysource

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/investigation"
)

func osFieldCaps(index string, fields map[string]string) []byte {
	caps := map[string]any{}
	for name, kind := range fields {
		caps[name] = map[string]any{kind: map[string]any{"type": kind, "aggregatable": kind != "text"}}
	}
	b, _ := json.Marshal(map[string]any{"indices": []string{index}, "fields": caps})
	return b
}

// osNames is one half of the count: how many records it holds, and how many of
// them carry each name. rest is what the list of names leaves out.
type osNames struct {
	total, rest int
	names       map[string]int
}

func osTargets(returned, left osNames, unnamed int) []byte {
	half := func(n osNames) map[string]any {
		buckets := []any{}
		for name, count := range n.names {
			buckets = append(buckets, map[string]any{"key": name, "doc_count": count})
		}
		return map[string]any{"doc_count": n.total, "targets": map[string]any{"sum_other_doc_count": n.rest, "buckets": buckets}}
	}
	b, _ := json.Marshal(map[string]any{
		"timed_out": false, "_shards": map[string]int{"total": 1, "successful": 1, "failed": 0},
		"hits":         map[string]any{"hits": []any{}},
		"aggregations": map[string]any{"scoped": map[string]any{"buckets": map[string]any{"returned": half(returned), "left": half(left)}}, "unnamed": map[string]any{"doc_count": unnamed}},
	})
	return b
}

func TestOtherTargetNamesCountsWhatATargetScopeLeavesOut(t *testing.T) {
	scope := historicalScope() // juice-shop:3000
	var bodies []map[string]any
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "/_field_caps"):
			_, _ = w.Write(osFieldCaps("web-1", map[string]string{"target": "text", "target.keyword": "keyword"}))
		case r.URL.Path == "/logs-web-*/_search":
			bodies = append(bodies, decodeSearchBody(t, r))
			// The search finds the host on every port, and its own addresses in
			// more spellings than a list of names holds.
			_, _ = w.Write(osTargets(osNames{112, 60, map[string]int{"juice-shop:3000": 40, "http://juice-shop:3000/": 6, "juice-shop:8080": 6}},
				osNames{79, 7, map[string]int{"host.docker.internal:3000": 40, "http://Host.Docker.Internal:3000/a?b=1": 10, "10.0.0.7": 10, "": 7, " ": 5}}, 3))
		case r.URL.Path == "/waf-alerts/_search":
			bodies = append(bodies, decodeSearchBody(t, r))
			_, _ = w.Write(osTargets(osNames{}, osNames{4, 0, map[string]int{"host.docker.internal:3000": 4}}, 0))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	// Detector findings repeat records that are already counted.
	c.Streams = append(c.Streams, LogStream{Index: "logs-web-*", Kind: "alert", Findings: "artex_web"})
	out, err := OtherTargetNames(t.Context(), c, auth, scope, investigation.DefaultMapping(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []investigation.TargetCount{{Name: "host.docker.internal:3000", Events: 54}, {Name: "10.0.0.7", Events: 10}, {Name: "juice-shop:8080", Events: 6}}
	if out == nil || out.Events != 77 || out.Unnamed != 15 || !out.More || !slices.Equal(out.Names, want) || len(out.Unchecked) != 0 {
		t.Fatalf("%+v", out)
	}
	raw, _ := json.Marshal(bodies)
	if len(bodies) != 2 || !strings.Contains(string(raw), "target.keyword") || !strings.Contains(string(raw), "waf.alert") || !strings.Contains(string(raw), scope.Start.UTC().Format("2006-01-02")) {
		t.Fatalf("the count does not cover the same logs and period: %s", raw)
	}
	// Whatever the search itself does not return is left out, however it is spelled.
	returned := openSearchInvestigationBody(c, scope, investigation.DefaultMapping(), nil, nil, "")["query"].(map[string]any)["bool"].(map[string]any)["filter"].([]any)[1]
	clause, _ := json.Marshal(returned)
	if strings.Count(string(raw), string(clause)) != 4 {
		t.Fatalf("the count splits the records another way than the search does: %s", raw)
	}
}

// An index mapped anew half-way keeps the name in another field. Its records
// are neither unnamed nor out of the count; only their names stay unlisted.
func TestOtherTargetNamesCountsRecordsOfBothMappings(t *testing.T) {
	var aggs string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_field_caps") {
			_, _ = w.Write([]byte(`{"indices":["web-1","web-2"],"fields":{"target":{"text":{"aggregatable":false,"indices":["web-1"]},"keyword":{"aggregatable":true,"indices":["web-2"]}},"target.keyword":{"keyword":{"aggregatable":true}}}}`))
			return
		}
		raw, _ := json.Marshal(decodeSearchBody(t, r)["aggs"])
		aggs = string(raw)
		_, _ = w.Write(osTargets(osNames{5, 0, map[string]int{"juice-shop:3000": 2}}, osNames{4, 0, map[string]int{"old-name:3000": 1}}, 0))
	})
	c.Streams = c.Streams[:1]
	out, err := OtherTargetNames(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil)
	if err != nil || out.Events != 4 || out.Unnamed != 0 || !out.More || len(out.Names) != 1 {
		t.Fatalf("%+v %v", out, err)
	}
	if !strings.Contains(aggs, `"unnamed":{"filter":{"bool":{"must_not":[{"exists":{"field":"target"}}]}}}`) {
		t.Errorf("records without the keyword field count as unnamed: %s", aggs)
	}
}

func TestOtherTargetNamesListsOnlyTheBusiest(t *testing.T) {
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_field_caps") {
			_, _ = w.Write(osFieldCaps("web-1", map[string]string{"target": "keyword"}))
			return
		}
		_, _ = w.Write(osTargets(osNames{}, osNames{21, 0, map[string]int{"a.lab": 6, "b.lab": 5, "c.lab": 4, "d.lab": 3, "e.lab": 2, "f.lab": 1}}, 0))
	})
	c.Streams = c.Streams[:1]
	out, err := OtherTargetNames(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil)
	if err != nil || len(out.Names) != 5 || out.Names[4].Name != "e.lab" || !out.More || out.Events != 21 {
		t.Fatalf("%+v %v", out, err)
	}
}

// Overlapping patterns hold the same records. Another dataset of the same
// index does not.
func TestOtherTargetNamesCountsAnIndexOnce(t *testing.T) {
	var bodies []string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_field_caps") {
			_, _ = w.Write(osFieldCaps("logs-web-1", map[string]string{"target": "keyword"}))
			return
		}
		raw, _ := json.Marshal(decodeSearchBody(t, r)["query"])
		bodies = append(bodies, string(raw))
		_, _ = w.Write(osTargets(osNames{}, osNames{}, 0))
	})
	c.Streams = []LogStream{{Index: "logs-web-*", Kind: "audit"}, {Index: "logs-*", Sourcetype: "app", Kind: "audit"}}
	if _, err := OtherTargetNames(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || strings.Contains(bodies[0], "_index") || !strings.Contains(bodies[1], `"must_not":[{"terms":{"_index":["logs-web-1"]}}]`) {
		t.Errorf("the second pattern counts the first one's records again: %s", bodies)
	}
	bodies = nil
	c.Streams[0].Sourcetype = "web"
	if _, err := OtherTargetNames(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 || !strings.Contains(bodies[1], `"terms":{"event.dataset":["web"]}`) {
		t.Errorf("another dataset of an index was skipped with it: %s", bodies)
	}
}

// One log without the target field must not hide what the others show.
func TestOtherTargetNamesNamesTheLogsItCouldNotCheck(t *testing.T) {
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/waf-alerts/_field_caps"):
			_, _ = w.Write(osFieldCaps("waf-1", map[string]string{"site": "keyword"}))
		case strings.Contains(r.URL.Path, "/_field_caps"):
			_, _ = w.Write(osFieldCaps("web-1", map[string]string{"target": "keyword"}))
		case r.URL.Path == "/logs-web-*/_search":
			_, _ = w.Write(osTargets(osNames{}, osNames{4, 0, map[string]int{"old-name:3000": 4}}, 0))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	out, err := OtherTargetNames(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil)
	if err != nil || out.Events != 4 || len(out.Names) != 1 || !slices.Equal(out.Unchecked, []string{"waf-alerts"}) {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestOtherTargetNamesSaysWhenItCannotTell(t *testing.T) {
	// A text-only field cannot be counted by name.
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(osFieldCaps("web-1", map[string]string{"target": "text"}))
	})
	if out, err := OtherTargetNames(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil); err == nil || out != nil {
		t.Fatalf("%+v %v", out, err)
	}
	// A partial count would look like a complete one.
	c, auth = openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_field_caps") {
			_, _ = w.Write(osFieldCaps("web-1", map[string]string{"target": "keyword"}))
			return
		}
		_, _ = w.Write([]byte(`{"timed_out":true,"_shards":{"total":1,"successful":1},"hits":{"hits":[]},"aggregations":{"scoped":{"buckets":{"returned":{"doc_count":0,"targets":{"buckets":[]}},"left":{"doc_count":0,"targets":{"buckets":[]}}}},"unnamed":{"doc_count":0}}}`))
	})
	if out, err := OtherTargetNames(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil); err == nil || out != nil {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestResolveMappingFindsTheFieldsTheLogsReallyHave(t *testing.T) {
	fields := map[string]string{"target": "keyword", "response_bytes": "long"}
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(osFieldCaps("web-1", fields))
	})
	splunkDefaults := investigation.DefaultMapping()
	splunkDefaults.EventID = "_cd"
	got, changed, err := ResolveMapping(t.Context(), c, auth, splunkDefaults, nil)
	want := splunkDefaults
	want.EventID, want.Bytes = "_id", "response_bytes"
	if err != nil || got != want || len(changed) != 2 {
		t.Fatalf("%+v %v %v", got, changed, err)
	}
	// A field the logs do have is the user's choice.
	fields = map[string]string{"_cd": "keyword", "bytes": "long", "response_bytes": "long"}
	if got, changed, err = ResolveMapping(t.Context(), c, auth, splunkDefaults, nil); err != nil || got != splunkDefaults || len(changed) != 0 {
		t.Fatalf("%+v %v %v", got, changed, err)
	}
	// Text such as "-" is no size: the parser would drop the whole record.
	fields = map[string]string{"_cd": "keyword", "response_bytes": "keyword", "http.response.bytes": "long"}
	if got, changed, err = ResolveMapping(t.Context(), c, auth, splunkDefaults, nil); err != nil || got.Bytes != "http.response.bytes" || len(changed) != 1 {
		t.Fatalf("%+v %v %v", got, changed, err)
	}
	fields = map[string]string{"_cd": "keyword", "response_bytes": "keyword"}
	if got, changed, err = ResolveMapping(t.Context(), c, auth, splunkDefaults, nil); err != nil || got != splunkDefaults || len(changed) != 0 {
		t.Fatalf("%+v %v %v", got, changed, err)
	}
	// Nothing known to switch to, and one name never stands for two meanings.
	fields = map[string]string{"response_bytes": "long"}
	taken := splunkDefaults
	taken.User, taken.EventID = "response_bytes", ""
	if got, changed, err = ResolveMapping(t.Context(), c, auth, taken, nil); err != nil || got != taken || len(changed) != 0 {
		t.Fatalf("%+v %v %v", got, changed, err)
	}
}

func TestHuntHelpersLeaveSplunkAlone(t *testing.T) {
	c := Config{BaseURL: "https://splunk.example.com:8089", Index: "main", AuditSourcetype: "web", AlertSourcetype: "alerts", CorrelationField: "artex_verification_id", ActionField: "action"}
	out, err := OtherTargetNames(t.Context(), c, Credentials{Token: "test-only"}, historicalScope(), investigation.DefaultMapping(), nil)
	if err != nil || out != nil {
		t.Fatalf("%+v %v", out, err)
	}
	got, changed, err := ResolveMapping(t.Context(), c, Credentials{Token: "test-only"}, investigation.DefaultMapping(), nil)
	if err != nil || got != investigation.DefaultMapping() || changed != nil {
		t.Fatalf("%+v %v %v", got, changed, err)
	}
}
