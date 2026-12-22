package securitysource

import (
	"fmt"
	"testing"
	"time"
)

func TestOverviewBaselineBody(t *testing.T) {
	c := Config{TimestampField: "@timestamp", SourcetypeField: "event.dataset"}
	out := &Overview{Start: overviewNow.Add(-time.Hour), End: overviewNow}
	keys := overviewBaselineKeys{sources: []string{"10.0.0.7", "gateway.lab", "2001:db8::1"}, agents: []string{"sqlmap/1.8"}}
	group := &overviewGroup{index: "web", datasets: []string{"web.audit"}}
	since := out.Start.Add(-overviewLookback)

	// An ip field would reject the whole search for "gateway.lab".
	body := overviewBaselineBody(c, &overviewPass{groups: []*overviewGroup{group}, ipSource: true,
		fields: OverviewFields{SourceIP: "source.ip", UserAgent: "user_agent"}}, out, since, keys)
	if got := fmt.Sprint(jsonAt(body, "aggs", "seen_sources", "filter", "terms", "source.ip")); got != "[10.0.0.7 2001:db8::1]" {
		t.Fatalf("ip field keys = %s", got)
	}
	if got := fmt.Sprint(jsonAt(body, "aggs", "seen_agents", "aggs", "keys", "terms", "size")); got != "1" {
		t.Fatalf("user agent lookup size = %s", got)
	}
	// A one-hour range compares with the hour before it, and looks back a week.
	if jsonAt(body, "aggs", "previous", "filter", "range", "@timestamp", "gte") != "2026-12-20T10:00:00.000Z" ||
		jsonAt(body, "aggs", "previous", "filter", "range", "@timestamp", "lt") != "2026-12-20T11:00:00.000Z" ||
		jsonAt(body, "query", "bool", "filter", "0", "range", "@timestamp", "gte") != "2026-12-13T11:00:00.000Z" {
		t.Fatalf("windows = %v", body)
	}
	if fmt.Sprint(jsonAt(body, "query", "bool", "filter", "1", "terms", "event.dataset")) != "[web.audit]" {
		t.Fatalf("dataset filter = %v", jsonAt(body, "query"))
	}
	// Without a status field there is nothing to split; without a path field
	// no path lookup.
	if jsonAt(body, "aggs", "previous", "aggs", "auth") != nil || jsonAt(body, "aggs", "previous", "aggs", "classes") != nil ||
		jsonAt(body, "aggs", "previous", "aggs", "source_count") == nil || jsonAt(body, "aggs", "seen_paths") != nil {
		t.Fatalf("aggregations = %v", jsonAt(body, "aggs"))
	}

	// A keyword field takes every value; the keys are not changed for the next index.
	body = overviewBaselineBody(c, &overviewPass{groups: []*overviewGroup{group}, fields: OverviewFields{SourceIP: "source_ip.keyword"}}, out, since, keys)
	if got := fmt.Sprint(jsonAt(body, "aggs", "seen_sources", "filter", "terms", "source_ip.keyword")); got != "[10.0.0.7 gateway.lab 2001:db8::1]" {
		t.Fatalf("keyword field keys = %s", got)
	}

	// A thirty-day range looks back thirty days.
	month := &Overview{Start: overviewNow.Add(-30 * 24 * time.Hour), End: overviewNow}
	logs := &OverviewLogs{}
	base, err := overviewBaseline(t.Context(), c, Credentials{}, nil, month, logs)
	if err != nil {
		t.Fatal(err)
	}
	if !base.Since.Equal(month.Start.Add(-30*24*time.Hour)) || base.Requests != 0 || len(base.NewSources) != 0 {
		t.Fatalf("30d baseline = %+v", base)
	}
}
