package securitysource

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func anomalyTimeline(totals, server []int) []OverviewBucket {
	start := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	out := make([]OverviewBucket, len(totals))
	for i, total := range totals {
		out[i] = OverviewBucket{Time: start.Add(time.Duration(i) * 30 * time.Minute), Total: total}
		if i < len(server) {
			out[i].ServerErrors = server[i]
		}
	}
	return out
}

func noMarks(OverviewBucket) requestMarks { return requestMarks{} }

func TestAnomalySpikes(t *testing.T) {
	total := func(b OverviewBucket) int { return b.Total }
	// Quiet buckets do not lower the baseline: it is the median of busy ones.
	timeline := anomalyTimeline([]int{0, 0, 0, 0, 150, 140, 160, 155, 1080, 145, 400, 150, 0}, nil)
	got := anomalySpikes(AnomalyRequestSpike, timeline, total, noMarks, anomalySpikeMin)
	if len(got) != 1 || got[0].Count != 1080 || got[0].Baseline != 152.5 || got[0].Severity != "high" || !got[0].Time.Equal(timeline[8].Time) {
		t.Fatalf("spikes = %+v", got)
	}
	// 290 is far above the spread but under three times the median.
	if got := anomalySpikes(AnomalyRequestSpike, anomalyTimeline([]int{100, 100, 100, 100, 100, 290}, nil), total, noMarks, anomalySpikeMin); len(got) != 0 {
		t.Fatalf("a bucket under 3x the median is not a spike: %+v", got)
	}
	// Too few busy buckets for a baseline.
	if got := anomalySpikes(AnomalyRequestSpike, anomalyTimeline([]int{0, 5, 5, 5, 5, 900}, nil), total, noMarks, anomalySpikeMin); got != nil {
		t.Fatalf("five busy buckets are not enough: %+v", got)
	}
	// Small numbers stay under the minimum even when they triple.
	if got := anomalySpikes(AnomalyRequestSpike, anomalyTimeline([]int{2, 2, 2, 2, 2, 19}, nil), total, noMarks, anomalySpikeMin); len(got) != 0 {
		t.Fatalf("19 requests are under the minimum: %+v", got)
	}
	// 5xx: usually none, then a burst. The √median floor keeps a zero spread
	// from flagging every single error.
	server := func(b OverviewBucket) int { return b.ServerErrors }
	errs := anomalyTimeline([]int{50, 50, 50, 50, 50, 50, 50}, []int{0, 1, 0, 0, 12, 0, 9})
	got = anomalySpikes(AnomalyErrorSpike, errs, server, noMarks, anomalyErrorMin)
	if len(got) != 1 || got[0].Count != 12 || got[0].Baseline != 0 || got[0].Severity != "medium" {
		t.Fatalf("error spikes = %+v", got)
	}
	// High takes both a large z-score and a count well above the minimum.
	errs[6].ServerErrors = 50
	if got = anomalySpikes(AnomalyErrorSpike, errs, server, noMarks, anomalyErrorMin); got[0].Count != 50 || got[0].Severity != "high" {
		t.Fatalf("a burst of 50 is high: %+v", got)
	}
	// Only the largest few are kept, largest first.
	many := anomalyTimeline([]int{10, 10, 10, 10, 10, 10, 100, 300, 200, 400}, nil)
	got = anomalySpikes(AnomalyRequestSpike, many, total, noMarks, anomalySpikeMin)
	if len(got) != anomalySpikesKept || got[0].Count != 400 || got[2].Count != 200 {
		t.Fatalf("kept spikes = %+v", got)
	}
}

func TestOverviewAnomalies(t *testing.T) {
	in := newAnomalyInput()
	for _, kind := range anomalyKinds {
		in.checks[kind] = true
	}
	in.probes["10.0.0.5"] = &anomalyProbe{requests: 300, paths: 180, client: 250}
	in.probes["10.0.0.6"] = &anomalyProbe{requests: 50, paths: 24, client: 40} // too few paths
	in.tools["sqlmap/1.8#stable (https://sqlmap.org)"] = &anomalyTool{count: 7, sources: overviewTally{"10.0.0.5": 7}}
	in.tools["Nuclei - Open-source project"] = &anomalyTool{count: 120, sources: overviewTally{"10.0.0.9": 100, "10.0.0.5": 20}}
	logs := &OverviewLogs{
		Timeline:    anomalyTimeline([]int{100, 100, 100, 100, 100, 100, 900}, []int{0, 0, 0, 0, 0, 0, 40}),
		AuthSources: []OverviewTerm{{"10.0.0.5", 151}, {"10.0.0.7", 20}, {"10.0.0.8", 19}},
	}
	got := overviewAnomalies(logs, in)
	var summary []string
	for _, a := range got {
		summary = append(summary, a.Severity+" "+a.Kind+" "+a.Subject)
	}
	want := []string{
		"high request_spike ", "high auth_failures 10.0.0.5", "high path_scan 10.0.0.5",
		"high attack_tool Nuclei - Open-source project", "medium error_spike ", "medium auth_failures 10.0.0.7",
		"medium attack_tool sqlmap/1.8#stable (https://sqlmap.org)",
	}
	if !slices.Equal(summary, want) {
		t.Fatalf("anomalies =\n%q\nwant\n%q", summary, want)
	}
	if got[2].Paths != 180 || got[2].Ratio != 0.833 || got[3].Sources[0] != (OverviewTerm{"10.0.0.9", 100}) {
		t.Fatalf("details = %+v %+v", got[2], got[3])
	}
	// A check the fields did not allow is not run.
	only := in.checks
	defer func() { in.checks = only }()
	in.checks = map[string]bool{AnomalyRequestSpike: true}
	if got := overviewAnomalies(logs, in); len(got) != 1 || got[0].Kind != AnomalyRequestSpike {
		t.Fatalf("only the allowed checks run: %+v", got)
	}
}

func TestAnomalyToolPattern(t *testing.T) {
	// Lucene and Go agree on this subset of regular expression syntax; terms
	// include patterns must match the whole term.
	pattern := regexp.MustCompile("^(?:" + anomalyToolPattern() + ")$")
	for _, agent := range []string{"sqlmap/1.8#stable (https://sqlmap.org)", "Nuclei - Open-source project (github.com/projectdiscovery/nuclei)",
		"Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)", "Fuzz Faster U Fool v2.1.0 ffuf", "Nikto/2.5.0"} {
		if !pattern.MatchString(agent) {
			t.Errorf("%q is a tool", agent)
		}
	}
	for _, agent := range []string{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/159.0.0.0 Safari/537.36", "curl/8.14.1",
		"python-requests/2.34.2", "artex-sectest/1.0 (practice)"} {
		if pattern.MatchString(agent) {
			t.Errorf("%q is not a tool", agent)
		}
	}
}

// ARTEX's own requests are counted per anomaly, and an anomaly they fully
// explain goes after the others of its severity.
func TestOverviewAnomaliesARTEX(t *testing.T) {
	in := newAnomalyInput()
	for _, kind := range []string{AnomalyRequestSpike, AnomalyErrorSpike, AnomalyAuthFailures, AnomalyAttackTool} {
		in.checks[kind] = true
	}
	// sqlmap from ARTEX's own run, and one disguised with an ID ARTEX never issued.
	in.tools["sqlmap/1.8#stable (https://sqlmap.org)"] = &anomalyTool{count: 150, sources: overviewTally{"10.0.0.5": 150},
		marks: requestMarks{artex: 150}}
	in.tools["Nikto/2.5.0"] = &anomalyTool{count: 120, sources: overviewTally{"10.0.0.9": 120}, marks: requestMarks{unverified: 30}}
	in.auth["10.0.0.5"] = &requestMarks{artex: 40}
	logs := &OverviewLogs{
		Timeline:    anomalyTimeline([]int{100, 100, 100, 100, 100, 100, 900}, []int{0, 0, 0, 0, 0, 0, 40}),
		AuthSources: []OverviewTerm{{"10.0.0.5", 151}},
	}
	logs.Timeline[6].marks = requestMarks{artex: 700, unverified: 5}
	logs.Timeline[6].serverMarks = requestMarks{artex: 40}
	got := overviewAnomalies(logs, in)
	var summary []string
	for _, a := range got {
		summary = append(summary, fmt.Sprintf("%s %s %s %d/%d/%d", a.Severity, a.Kind, a.Subject, a.Count, a.Artex, a.Unverified))
	}
	want := []string{
		"high request_spike  900/700/5", "high auth_failures 10.0.0.5 151/40/0", "high attack_tool Nikto/2.5.0 120/0/30",
		"high attack_tool sqlmap/1.8#stable (https://sqlmap.org) 150/150/0", "medium error_spike  40/40/0",
	}
	if !slices.Equal(summary, want) {
		t.Fatalf("anomalies =\n%q\nwant\n%q", summary, want)
	}
}

func TestRequestOrigin(t *testing.T) {
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	runs := []VerificationRun{{ID: "0b8a6a52-4a4e-4f53-9a26-55c1fbc0a8b1", Start: at.Add(-time.Minute), End: at.Add(time.Minute)}}
	for _, c := range []struct {
		id   string
		at   time.Time
		want string
	}{
		{"", at, ""},
		{runs[0].ID, at, OriginARTEX},
		{runs[0].ID, at.Add(time.Minute), OriginUnverified},            // the window's end is not in it
		{runs[0].ID, at.Add(-2 * time.Minute), OriginUnverified},       // replayed before the run
		{"5c1d3e1e-0f6c-4a51-8d6e-5b0f2c9b7e10", at, OriginUnverified}, // never issued
		{strings.ToUpper(runs[0].ID), at, OriginUnverified},            // IDs are compared as logged
	} {
		if got := requestOrigin(runs, c.id, c.at); got != c.want {
			t.Errorf("requestOrigin(%q, %s) = %q, want %q", c.id, c.at, got, c.want)
		}
	}
}

func TestArtexMarks(t *testing.T) {
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	m := artexMarks{run: "artex_verification_id", timestamp: "@timestamp",
		runs: []VerificationRun{{ID: "0b8a6a52-4a4e-4f53-9a26-55c1fbc0a8b1", Start: at, End: at.Add(time.Minute)}}}
	aggs := map[string]any{}
	m.addAggs(aggs)
	raw, _ := json.Marshal(aggs)
	for _, part := range []string{`"artex":{"filter":{"bool":{"minimum_should_match":1,"should":[{"bool":{"filter":[{"term":{"artex_verification_id":"0b8a6a52-4a4e-4f53-9a26-55c1fbc0a8b1"}},{"range":{"@timestamp":{"format":`,
		`"gte":"2026-12-21T12:00:00.000Z","lt":"2026-12-21T12:01:00.000Z"`,
		`"unverified":{"filter":{"bool":{"filter":[{"exists":{"field":"artex_verification_id"}}],"must_not":[{"bool":{"minimum_should_match":1`} {
		if !strings.Contains(string(raw), part) {
			t.Fatalf("aggs = %s\nmissing %s", raw, part)
		}
	}
	// With no known run nothing is ARTEX's, and every ID is unverified.
	m.runs = nil
	if raw, _ := json.Marshal(m.known()); string(raw) != `{"match_none":{}}` {
		t.Fatalf("known without runs = %s", raw)
	}
	// An index without the field, or marking off, adds nothing.
	empty := map[string]any{"terms": map[string]any{}}
	if (artexMarks{}).withAggs(empty); empty["aggs"] != nil {
		t.Fatalf("no field: %v", empty)
	}
}
