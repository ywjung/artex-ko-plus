package securitysource

import (
	"regexp"
	"slices"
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

func TestAnomalySpikes(t *testing.T) {
	total := func(b OverviewBucket) int { return b.Total }
	// Quiet buckets do not lower the baseline: it is the median of busy ones.
	timeline := anomalyTimeline([]int{0, 0, 0, 0, 150, 140, 160, 155, 1080, 145, 400, 150, 0}, nil)
	got := anomalySpikes(AnomalyRequestSpike, timeline, total, anomalySpikeMin)
	if len(got) != 1 || got[0].Count != 1080 || got[0].Baseline != 152.5 || got[0].Severity != "high" || !got[0].Time.Equal(timeline[8].Time) {
		t.Fatalf("spikes = %+v", got)
	}
	// 290 is far above the spread but under three times the median.
	if got := anomalySpikes(AnomalyRequestSpike, anomalyTimeline([]int{100, 100, 100, 100, 100, 290}, nil), total, anomalySpikeMin); len(got) != 0 {
		t.Fatalf("a bucket under 3x the median is not a spike: %+v", got)
	}
	// Too few busy buckets for a baseline.
	if got := anomalySpikes(AnomalyRequestSpike, anomalyTimeline([]int{0, 5, 5, 5, 5, 900}, nil), total, anomalySpikeMin); got != nil {
		t.Fatalf("five busy buckets are not enough: %+v", got)
	}
	// Small numbers stay under the minimum even when they triple.
	if got := anomalySpikes(AnomalyRequestSpike, anomalyTimeline([]int{2, 2, 2, 2, 2, 19}, nil), total, anomalySpikeMin); len(got) != 0 {
		t.Fatalf("19 requests are under the minimum: %+v", got)
	}
	// 5xx: usually none, then a burst. The √median floor keeps a zero spread
	// from flagging every single error.
	server := func(b OverviewBucket) int { return b.ServerErrors }
	errs := anomalyTimeline([]int{50, 50, 50, 50, 50, 50, 50}, []int{0, 1, 0, 0, 12, 0, 9})
	got = anomalySpikes(AnomalyErrorSpike, errs, server, anomalyErrorMin)
	if len(got) != 1 || got[0].Count != 12 || got[0].Baseline != 0 || got[0].Severity != "medium" {
		t.Fatalf("error spikes = %+v", got)
	}
	// High takes both a large z-score and a count well above the minimum.
	errs[6].ServerErrors = 50
	if got = anomalySpikes(AnomalyErrorSpike, errs, server, anomalyErrorMin); got[0].Count != 50 || got[0].Severity != "high" {
		t.Fatalf("a burst of 50 is high: %+v", got)
	}
	// Only the largest few are kept, largest first.
	many := anomalyTimeline([]int{10, 10, 10, 10, 10, 10, 100, 300, 200, 400}, nil)
	got = anomalySpikes(AnomalyRequestSpike, many, total, anomalySpikeMin)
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
