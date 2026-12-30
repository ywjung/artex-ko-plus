package securitysource

import (
	"encoding/json"
	"maps"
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

func osTargets(total, rest, unnamed int, names map[string]int) []byte {
	buckets := []any{}
	for name, count := range names {
		buckets = append(buckets, map[string]any{"key": name, "doc_count": count})
	}
	b, _ := json.Marshal(map[string]any{
		"timed_out": false, "_shards": map[string]int{"total": 1, "successful": 1, "failed": 0},
		"hits":         map[string]any{"total": map[string]any{"value": total, "relation": "eq"}, "hits": []any{}},
		"aggregations": map[string]any{"targets": map[string]any{"sum_other_doc_count": rest, "buckets": buckets}, "unnamed": map[string]any{"doc_count": unnamed}},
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
			_, _ = w.Write(osTargets(116, 7, 3, map[string]int{"juice-shop:3000": 40, "http://juice-shop:3000/": 6, "host.docker.internal:3000": 50, "10.0.0.7": 10}))
		case r.URL.Path == "/waf-alerts/_search":
			bodies = append(bodies, decodeSearchBody(t, r))
			_, _ = w.Write(osTargets(4, 0, 0, map[string]int{"host.docker.internal:3000": 4}))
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
	want := []investigation.TargetCount{{Name: "host.docker.internal:3000", Events: 54}, {Name: "10.0.0.7", Events: 10}}
	if out == nil || out.Events != 71 || out.Unnamed != 3 || !out.More || !slices.Equal(out.Names, want) {
		t.Fatalf("%+v", out)
	}
	raw, _ := json.Marshal(bodies)
	if len(bodies) != 2 || strings.Contains(string(raw), "simple_query_string") || !strings.Contains(string(raw), "target.keyword") || !strings.Contains(string(raw), "waf.alert") || !strings.Contains(string(raw), scope.Start.UTC().Format("2006-01-02")) {
		t.Fatalf("the count does not cover the same logs and period: %s", raw)
	}
}

func TestOtherTargetNamesListsOnlyTheBusiest(t *testing.T) {
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_field_caps") {
			_, _ = w.Write(osFieldCaps("web-1", map[string]string{"target": "keyword"}))
			return
		}
		_, _ = w.Write(osTargets(21, 0, 0, map[string]int{"a.lab": 6, "b.lab": 5, "c.lab": 4, "d.lab": 3, "e.lab": 2, "f.lab": 1}))
	})
	c.Streams = c.Streams[:1]
	out, err := OtherTargetNames(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil)
	if err != nil || len(out.Names) != 5 || out.Names[4].Name != "e.lab" || !out.More || out.Events != 21 {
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
		_, _ = w.Write([]byte(`{"timed_out":true,"_shards":{"total":1,"successful":1},"hits":{"hits":[]},"aggregations":{"targets":{"buckets":[]},"unnamed":{"doc_count":0}}}`))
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
	// Nothing known to switch to, and one name never stands for two meanings.
	fields = map[string]string{"response_bytes": "long"}
	taken := splunkDefaults
	taken.User, taken.EventID = "response_bytes", ""
	if got, changed, err = ResolveMapping(t.Context(), c, auth, taken, nil); err != nil || got != taken || len(changed) != 0 {
		t.Fatalf("%+v %v %v", got, changed, err)
	}
}

// A field the index defines may never have been filled in.
func TestLoggedFieldsListsOnlyFieldsWithValues(t *testing.T) {
	scope := historicalScope()
	mapping := investigation.DefaultMapping()
	mapping.EventID, mapping.Bytes = "_id", "response_bytes"
	var bodies []map[string]any
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_field_caps") {
			_, _ = w.Write(osFieldCaps("web-1", map[string]string{"@timestamp": "date", "target": "keyword", "path": "text", "path.keyword": "keyword", "response_bytes": "long", "session": "keyword", "body_fields": "text", "geo": "object", "_seq_no": "_seq_no"}))
			return
		}
		body := decodeSearchBody(t, r)
		bodies = append(bodies, body)
		counts := map[string]int{"target": 15, "path": 15, "response_bytes": 14, "body_fields": 6}
		aggs := map[string]any{}
		for id, agg := range body["aggs"].(map[string]any) {
			name := agg.(map[string]any)["filter"].(map[string]any)["exists"].(map[string]any)["field"].(string)
			aggs[id] = map[string]any{"doc_count": counts[name]}
		}
		b, _ := json.Marshal(map[string]any{"timed_out": false, "_shards": map[string]int{"total": 1, "successful": 1, "failed": 0},
			"hits": map[string]any{"total": map[string]any{"value": 15, "relation": "eq"}, "hits": []any{}}, "aggregations": aggs})
		_, _ = w.Write(b)
	})
	c.Streams = c.Streams[:1]
	out, err := LoggedFields(t.Context(), c, auth, scope, mapping, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"timestamp": 15, "event_id": 15, "target": 15, "path": 15, "bytes": 14, "body_fields": 6}
	if out == nil || out.Records != 15 || !maps.Equal(out.Fields, want) {
		t.Fatalf("%+v", out)
	}
	if raw, _ := json.Marshal(bodies); len(bodies) != 1 || !strings.Contains(string(raw), "simple_query_string") || !strings.Contains(string(raw), "juice\\\\-shop") {
		t.Fatalf("the count does not cover the records the hunt reads: %s", raw)
	}
}

func TestLoggedFieldsSaysWhenItCannotTell(t *testing.T) {
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_field_caps") {
			_, _ = w.Write(osFieldCaps("web-1", map[string]string{"target": "keyword"}))
			return
		}
		_, _ = w.Write([]byte(`{"timed_out":true,"_shards":{"total":1,"successful":1},"hits":{"hits":[]},"aggregations":{}}`))
	})
	if out, err := LoggedFields(t.Context(), c, auth, historicalScope(), investigation.DefaultMapping(), nil); err == nil || out != nil {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestHuntHelpersLeaveSplunkAlone(t *testing.T) {
	c := Config{BaseURL: "https://splunk.example.com:8089", Index: "main", AuditSourcetype: "web", AlertSourcetype: "alerts", CorrelationField: "artex_verification_id", ActionField: "action"}
	out, err := OtherTargetNames(t.Context(), c, Credentials{Token: "test-only"}, historicalScope(), investigation.DefaultMapping(), nil)
	if err != nil || out != nil {
		t.Fatalf("%+v %v", out, err)
	}
	if fields, err := LoggedFields(t.Context(), c, Credentials{Token: "test-only"}, historicalScope(), investigation.DefaultMapping(), nil); err != nil || fields != nil {
		t.Fatalf("%+v %v", fields, err)
	}
	got, changed, err := ResolveMapping(t.Context(), c, Credentials{Token: "test-only"}, investigation.DefaultMapping(), nil)
	if err != nil || got != investigation.DefaultMapping() || changed != nil {
		t.Fatalf("%+v %v %v", got, changed, err)
	}
}
