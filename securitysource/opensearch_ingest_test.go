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

func ingestHoursOf(active, pause int) []int {
	hours := make([]int, ingestHours)
	for i := range hours {
		hours[i] = 5
	}
	// A pause of that many hours in the middle, then the rest empty from the
	// start, so that only active hours have data.
	for i := 10; i < 10+pause; i++ {
		hours[i] = 0
	}
	for i, quiet := 0, ingestHours-active-pause; i < quiet; i++ {
		hours[i] = 0
	}
	return hours
}

func TestJudgeIngest(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name            string
		hours           []int
		quiet           time.Duration
		status, sev     string
		watched         bool
		active, allowed int
	}{
		{"continuous, data a while ago", ingestHoursOf(24, 0), 30 * time.Minute, IngestReceiving, "", true, 24, 60},
		{"continuous, quiet past an hour", ingestHoursOf(24, 0), 90 * time.Minute, IngestStopped, "medium", true, 24, 60},
		{"continuous, quiet for hours", ingestHoursOf(24, 0), 7 * time.Hour, IngestStopped, "high", true, 24, 60},
		// It usually pauses up to three hours: four may pass before a stop.
		{"pauses, within them", ingestHoursOf(21, 3), 3*time.Hour + 30*time.Minute, IngestReceiving, "", true, 21, 240},
		{"pauses, past them", ingestHoursOf(21, 3), 5 * time.Hour, IngestStopped, "medium", true, 21, 240},
		// Empty hours before data began count as a pause too.
		{"just regular", ingestHoursOf(18, 0), 2 * time.Hour, IngestReceiving, "", true, 18, 420},
		{"just regular, past its pause", ingestHoursOf(18, 0), 7 * time.Hour, IngestStopped, "high", true, 18, 420},
		{"almost regular", ingestHoursOf(17, 0), 30 * time.Hour, IngestSporadic, "", false, 17, 0},
		{"bursty, quiet", ingestHoursOf(7, 0), 20 * time.Hour, IngestSporadic, "", false, 7, 0},
		{"bursty, just now", ingestHoursOf(7, 0), 20 * time.Minute, IngestReceiving, "", false, 7, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			last := now.Add(-tc.quiet)
			item := OverviewIngest{Last: &last}
			judgeIngest(&item, tc.hours, now)
			if item.Status != tc.status || item.Severity != tc.sev || item.Watched != tc.watched ||
				item.ActiveHours != tc.active || item.QuietMinutes != tc.allowed || item.Count != tc.active*5 {
				t.Fatalf("got %+v; want %s/%s watched %v, %d active, %d minutes allowed", item, tc.status, tc.sev, tc.watched,
					tc.active, tc.allowed)
			}
		})
	}
}

// Whether a stream still receives data is asked of now: a view of a past
// window must not call a stream that has stopped since "receiving", nor one
// that ends later today call a healthy stream stopped. A report leaves the
// time out and judges each stream as of its period's end.
func TestOverviewIngestAt(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	var until []any
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/_field_caps") {
			_, _ = w.Write(overviewCaps(map[string]string{"@timestamp": "date"}))
			return
		}
		if body := decodeSearchBody(t, r); jsonAt(body, "size") == float64(1) && jsonAt(body, "aggs") == nil {
			until = append(until, jsonAt(body, "query", "bool", "filter", "0", "range", "@timestamp", "lt"))
		}
		_, _ = w.Write(overviewSearch(0, map[string]any{}))
	})
	for name, tc := range map[string]struct {
		req  OverviewRequest
		want time.Time
	}{
		"a past window":       {OverviewRequest{Range: "custom", Start: now.Add(-80 * time.Hour), Now: now.Add(-60 * time.Hour), IngestAt: now}, now},
		"a window not over":   {OverviewRequest{Range: "custom", Start: now.Add(-12 * time.Hour), Now: now.Add(12 * time.Hour), IngestAt: now}, now},
		"a report's period":   {OverviewRequest{Range: "7d", Now: now.Add(-60 * time.Hour)}, now.Add(-60 * time.Hour)},
		"a preset, up to now": {OverviewRequest{Range: "24h", Now: now}, now},
	} {
		until = nil
		tc.req.Ingest = true
		got, err := OpenSearchOverview(t.Context(), c, auth, tc.req)
		if err != nil {
			t.Fatal(name, err)
		}
		want := tc.want.Format("2006-01-02T15:04:05.000Z")
		if len(until) == 0 || slices.ContainsFunc(until, func(at any) bool { return at != want }) || !got.IngestAt.Equal(tc.want) {
			t.Errorf("%s: latest document looked for up to %v, judged at %s; want %s", name, until, got.IngestAt, tc.want)
		}
	}
}

// TestOverviewIngest checks each stream that searches an index with two
// searches, the latest document then the 24 hours up to it, and leaves the
// findings streams out. One stream's failure marks only that stream.
func TestOverviewIngest(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	last := now.Add(-8 * time.Hour) // a regular stream gone quiet
	searched := map[string]int{}
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		index := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/_search")
		searched[index]++
		body := decodeSearchBody(t, r)
		raw, _ := json.Marshal(body)
		switch index {
		case "logs-web-*":
			filter, _ := jsonAt(body, "query", "bool", "filter").([]any)
			if len(filter) != 2 || jsonAt(body, "query", "bool", "filter", "1", "term", "event.dataset") != "web.audit" {
				t.Errorf("stream filter = %s", raw)
			}
			if jsonAt(body, "size") == float64(1) {
				// The latest document over the lookback, sorted by time.
				if jsonAt(body, "query", "bool", "filter", "0", "range", "@timestamp", "gte") != "2026-11-22T12:00:00.000Z" ||
					jsonAt(body, "query", "bool", "filter", "0", "range", "@timestamp", "lt") != "2026-12-22T12:00:00.000Z" ||
					jsonAt(body, "sort", "0", "@timestamp", "order") != "desc" ||
					jsonAt(body, "sort", "0", "@timestamp", "unmapped_type") != "date" || jsonAt(body, "_source") != false {
					t.Errorf("latest document body = %s", raw)
				}
				_, _ = w.Write(osResponse(0, map[string]any{"_index": "logs-web-1", "_id": "a", "sort": []any{last.UnixMilli()}}))
				return
			}
			// Then each of the 24 hours up to it, the last one holding it.
			end := last.Add(time.Millisecond)
			ranges, _ := jsonAt(body, "aggs", "hours", "date_range", "ranges").([]any)
			if len(ranges) != 24 || jsonAt(body, "aggs", "hours", "date_range", "field") != "@timestamp" ||
				jsonAt(body, "query", "bool", "filter", "0", "range", "@timestamp", "gte") != end.Add(-24*time.Hour).Format("2006-01-02T15:04:05.000Z") ||
				jsonAt(body, "aggs", "hours", "date_range", "ranges", "23", "to") != float64(end.UnixMilli()) {
				t.Errorf("hourly body = %s", raw)
			}
			buckets := []map[string]any{}
			for i := range 24 {
				from := end.Add(time.Duration(i-24) * time.Hour)
				n := 3
				if i == 5 || i == 6 {
					n = 0 // a two-hour pause
				}
				buckets = append(buckets, map[string]any{"key": fmt.Sprint(from.UnixMilli()), "from": from.UnixMilli(),
					"to": from.Add(time.Hour).UnixMilli(), "doc_count": n})
			}
			_, _ = w.Write(overviewSearch(0, map[string]any{"hours": map[string]any{"buckets": buckets}}))
		case "waf-alerts":
			_, _ = w.Write(osResponse(0)) // nothing for a month
		default:
			http.Error(w, `{"error":"no such index"}`, http.StatusNotFound)
		}
	})
	c.TimestampField, c.SourcetypeField = "@timestamp", "event.dataset"
	streams := []LogStream{
		{Index: "logs-web-*", Sourcetype: "web.audit", Kind: "audit", Label: "웹 감사"},
		{Index: "waf-alerts", Kind: "alert"},
		{Index: "findings-src", Kind: "alert", Findings: "web"},
		{Index: "gone-*", Kind: "audit"},
	}
	got := overviewIngest(t.Context(), c, auth, streams, now)
	if len(got) != 3 || searched["findings-src"] != 0 {
		t.Fatalf("checked %d streams, the findings stream %d times: %+v", len(got), searched["findings-src"], got)
	}
	web := got[0]
	if web.Stream != "logs-web-* · web.audit" || web.Name() != "웹 감사" || web.Status != IngestStopped || web.Severity != "high" ||
		!web.Watched || web.ActiveHours != 22 || web.Count != 66 || web.QuietMinutes != 180 || !web.Last.Equal(last) {
		t.Fatalf("regular stream = %+v", web)
	}
	if searched["logs-web-*"] != 2 || searched["waf-alerts"] != 1 {
		t.Fatalf("searches = %v; want the hours only after a latest document", searched)
	}
	if waf := got[1]; waf.Status != IngestEmpty || waf.Last != nil || waf.Name() != "waf-alerts" {
		t.Fatalf("empty stream = %+v", waf)
	}
	if gone := got[2]; gone.Status != IngestError || gone.Error == "" || gone.Last != nil {
		t.Fatalf("failed stream = %+v", gone)
	}
}
