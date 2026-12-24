package securitysource

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPathPattern(t *testing.T) {
	for in, want := range map[string]string{
		"/rest/basket/{id}/items": "/rest/basket/*/items",
		`/a*b?c\d`:                `/a\*b\?c\\d`,
	} {
		if got := pathPattern(in); got != want {
			t.Errorf("%s = %s", in, got)
		}
	}
}

func TestOpenSearchFindingLogs(t *testing.T) {
	at := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	refuseRules := false
	var searched []string
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		write := func(v any) { _ = json.NewEncoder(w).Encode(v) }
		switch {
		case r.URL.Path == "/_plugins/_security_analytics/detectors/_search":
			write(map[string]any{"hits": map[string]any{"hits": []any{map[string]any{"_id": "d", "_source": map[string]any{"name": "web", "detector_type": "artex_web", "enabled": true,
				"inputs": []any{map[string]any{"detector_input": map[string]any{"custom_rules": []any{map[string]any{"id": "r1"}, map[string]any{"id": "r2"}}}}}}}}}})
		case r.URL.Path == "/_plugins/_security_analytics/rules/_search":
			if refuseRules {
				w.WriteHeader(http.StatusForbidden)
				write(map[string]any{"error": map[string]any{"type": "security_exception", "reason": "no permissions"}, "status": 403})
				return
			}
			rule := func(id, title, query string, counts bool) map[string]any {
				aggregation := []any{}
				if counts {
					aggregation = append(aggregation, map[string]any{"value": "{}"})
				}
				return map[string]any{"_id": id, "_source": map[string]any{"rule": map[string]any{"title": title, "level": "high", "tags": []any{},
					"queries": []any{map[string]any{"value": query}}, "aggregationQueries": aggregation}}}
			}
			write(map[string]any{"hits": map[string]any{"hits": []any{rule("r1", "SQL injection attempt", "query: *union_ws_select*", false), rule("r2", "Many logins", "path: x", true)}}})
		case strings.HasSuffix(r.URL.Path, "/_field_caps"):
			index := strings.Trim(strings.TrimSuffix(r.URL.Path, "/_field_caps"), "/")
			keyword := map[string]any{"keyword": map[string]any{"type": "keyword", "searchable": true, "aggregatable": true}}
			long := map[string]any{"long": map[string]any{"type": "long", "searchable": true, "aggregatable": true}}
			date := map[string]any{"date": map[string]any{"type": "date", "searchable": true, "aggregatable": true}}
			write(map[string]any{"indices": []string{index}, "fields": map[string]any{"@timestamp": date, "path": keyword, "query": keyword, "status": long, "event.dataset": keyword}})
		case strings.HasSuffix(r.URL.Path, "/_search"):
			index := strings.Trim(strings.TrimSuffix(r.URL.Path, "/_search"), "/")
			searched = append(searched, index)
			body := decodeSearchBody(t, r)
			raw, _ := json.Marshal(jsonAt(body, "aggs", "findings", "filters", "filters"))
			for _, want := range []string{`"value":"/rest/products/search"`, `"value":"/rest/products/search/*"`, `"case_insensitive":true`,
				`"value":"/rest/basket/*"`, `"gte":"2026-12-24T07:59:00Z"`} {
				if !strings.Contains(string(raw), want) && !strings.Contains(string(raw), strings.ReplaceAll(want, "Z\"", ".000Z\"")) {
					t.Errorf("%s: filters lack %s: %s", index, want, raw)
				}
			}
			buckets := map[string]any{"1": map[string]any{"doc_count": 0}, "2": map[string]any{"doc_count": 0}, "3": map[string]any{"doc_count": 0}}
			if index == "logs-web-*" {
				if got := fmt.Sprint(jsonAt(body, "aggs", "findings", "aggs", "rules", "filters", "filters")); !strings.Contains(got, `*union\ select*`) || strings.Contains(got, "r2") {
					t.Errorf("rules run: %s", got)
				}
				if got := fmt.Sprint(jsonAt(body, "aggs", "findings", "aggs", "input", "filter", "bool", "should")); got != "[map[exists:map[field:body_fields]] map[exists:map[field:query]]]" {
					t.Errorf("logged input: %s", got)
				}
				bucket := func(count, hits int, path string) map[string]any {
					return map[string]any{"doc_count": count, "succeeded": map[string]any{"doc_count": count - 1}, "last": map[string]any{"value": float64(at.UnixMilli())}, "input": map[string]any{"doc_count": 1},
						"paths": map[string]any{"buckets": []any{map[string]any{"key": path, "doc_count": count}}},
						"rules": map[string]any{"buckets": map[string]any{"r1": map[string]any{"doc_count": hits}}}}
				}
				buckets["1"], buckets["2"] = bucket(5, 2, "/rest/products/search"), bucket(4, 0, "/rest/basket/7")
				buckets["3"] = bucket(2, 0, "/ftp/legal.md")
			} else {
				buckets["3"] = map[string]any{"doc_count": 1}
			}
			write(map[string]any{"timed_out": false, "_shards": map[string]any{"total": 1, "successful": 1, "skipped": 0, "failed": 0},
				"hits": map[string]any{"hits": []any{}}, "aggregations": map[string]any{"findings": map[string]any{"buckets": buckets}}})
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	})
	c.Streams = append(c.Streams, LogStream{Index: "logs-web-*", Kind: "alert", Findings: "artex_web"})
	window := []TimeWindow{{Start: at.Add(-time.Minute), End: at.Add(time.Hour)}}
	ask := []FindingRequests{
		{ID: 1, Paths: []string{"/rest/products/search"}, Windows: window},
		{ID: 2, Paths: []string{"/rest/basket/{id}"}, Windows: window},
		{ID: 3, Paths: []string{"/ftp"}, Windows: window},
		{ID: 4, Windows: window}, // names no endpoint
	}
	out, err := OpenSearchFindingLogs(t.Context(), c, auth, ask, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Rules != 1 || len(out.Findings) != 3 || len(out.Warnings) != 1 || !slices.Equal(searched, []string{"logs-web-*", "waf-alerts"}) {
		t.Fatalf("%+v searched %v", out, searched)
	}
	sql, basket, ftp := out.Findings[0], out.Findings[1], out.Findings[2]
	if sql.Alerted || !slices.Equal(sql.Rules, []string{"SQL injection attempt"}) || sql.Requests != 5 || sql.Succeeded != 4 || sql.Input != 1 {
		t.Errorf("a finding a rule matches: %+v", sql)
	}
	if basket.Alerted || len(basket.Rules) != 0 || basket.Requests != 4 || !slices.Equal(basket.Paths, []string{"/rest/basket/7"}) || basket.Last == nil || !basket.Last.Equal(at) {
		t.Errorf("a finding no rule matches: %+v", basket)
	}
	if !ftp.Alerted || len(ftp.Rules) != 0 {
		t.Errorf("a finding another device alerted on: %+v", ftp)
	}

	// Without the rules nothing may be called a gap.
	refuseRules = true
	if out, err := OpenSearchFindingLogs(t.Context(), c, auth, ask, nil); err == nil || !strings.Contains(err.Error(), "규칙 정의를 읽을 권한") {
		t.Errorf("without the rules: %+v %v", out, err)
	}
}
