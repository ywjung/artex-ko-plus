package securitysource

import (
	"cmp"
	"math"
	"slices"
	"strings"
	"time"
)

// Anomaly signals for the SIEM overview. Each one is a plain rule over the
// overview's own aggregations, so it needs no detector, model or extra search,
// and the screen can say exactly why something was flagged.
const (
	anomalyMinActive   = 6   // buckets with traffic needed before a baseline means anything
	anomalySpikeMin    = 20  // requests in one bucket before it can count as a spike
	anomalyErrorMin    = 10  // 5xx responses in one bucket before they can count as a spike
	anomalySpikeZ      = 4   // robust z-score (median, MAD) a spike must reach
	anomalySpikeRatio  = 3   // and how many times the median it must be
	anomalyHighZ       = 10  // z-score from which a spike is high,
	anomalyHighTimes   = 5   // once it is also this many times the minimum count
	anomalySpikesKept  = 3   // largest spikes reported per kind
	anomalyAuthMin     = 20  // 401/403 responses to one source
	anomalyAuthHigh    = 100 // from which they are high
	anomalyScanPaths   = 25  // distinct paths requested by one source
	anomalyScanHigh    = 100 // from which a scan is high
	anomalyScanClient  = 20  // 4xx responses that source received
	anomalyScanRatio   = 0.3 // share of its requests that got a 4xx
	anomalyToolHigh    = 100 // requests from one attack tool user agent
	anomalyProbeN      = 20  // sources examined for scanning, most distinct paths first
	anomalyToolN       = 10  // attack tool user agents listed
	anomalyMaxReported = 20
)

// Anomaly kinds, in the order the screen lists checks.
const (
	AnomalyRequestSpike = "request_spike"
	AnomalyErrorSpike   = "error_spike"
	AnomalyAuthFailures = "auth_failures"
	// Sign-in attacks a count per address does not show (opensearch_logins.go).
	AnomalyAccountAttack = "account_attack" // many addresses failing on one account
	AnomalyPasswordSpray = "password_spray" // one address failing on many accounts
	AnomalyPathScan      = "path_scan"
	AnomalyAttackTool    = "attack_tool"
)

var anomalyKinds = []string{AnomalyRequestSpike, AnomalyErrorSpike, AnomalyAuthFailures, AnomalyAccountAttack, AnomalyPasswordSpray,
	AnomalyPathScan, AnomalyAttackTool}

// anomalyTools are scanners and attack tools that announce themselves in the
// User-Agent header. Ordinary clients (curl, python-requests) are left out:
// they are too common to mean anything alone.
var anomalyTools = []string{"sqlmap", "nikto", "nuclei", "nmap", "masscan", "zgrab", "gobuster", "dirbuster", "feroxbuster",
	"ffuf", "wfuzz", "hydra", "wpscan", "acunetix", "netsparker", "nessus", "openvas", "w3af", "arachni", "havij", "commix",
	"xsstrike", "dalfox", "jaeles"}

// OverviewAnomaly is one thing in the period that differs from the usual.
type OverviewAnomaly struct {
	Kind     string         `json:"kind"`
	Severity string         `json:"severity"` // high or medium
	Time     *time.Time     `json:"time,omitempty"`
	Subject  string         `json:"subject,omitempty"` // a source IP, user agent or account
	Count    int            `json:"count"`
	Baseline float64        `json:"baseline,omitempty"` // median of buckets with traffic
	Paths    int            `json:"paths,omitempty"`
	Ratio    float64        `json:"ratio,omitempty"`
	Sources  []OverviewTerm `json:"sources,omitempty"`
	// Sign-in attacks: the addresses that failed on the account, or the
	// accounts the address failed on; and how many of them were also answered
	// with 2xx, which may be a guess that worked, and which those are.
	SourceCount int            `json:"source_count,omitempty"`
	Accounts    int            `json:"accounts,omitempty"`
	Succeeded   int            `json:"succeeded,omitempty"`
	SucceededBy []OverviewTerm `json:"succeeded_by,omitempty"`
	// Of Count, the requests ARTEX's own verification runs sent, and those
	// carrying a verification ID ARTEX did not issue. Only set when the
	// connection's requests are told apart (see opensearch_artex.go).
	Artex      int `json:"artex,omitempty"`
	Unverified int `json:"unverified,omitempty"`
	// New marks a subject the time before the range does not hold (see
	// OverviewBaseline).
	New bool `json:"new,omitempty"`
}

func (a *OverviewAnomaly) mark(m requestMarks) {
	a.Artex, a.Unverified = m.artex, m.unverified
}

// ARTEXOnly reports an anomaly that ARTEX's own diagnosis fully explains.
func (a OverviewAnomaly) ARTEXOnly() bool {
	return a.Artex > 0 && a.Artex >= a.Count
}

// anomalyToolPattern is a Lucene regular expression for the terms
// aggregation's include, matching any user agent that names a tool. Lucene
// expressions have no case flag, so each letter becomes a class.
func anomalyToolPattern() string {
	names := make([]string, len(anomalyTools))
	for i, name := range anomalyTools {
		var b strings.Builder
		for _, r := range name {
			upper, lower := strings.ToUpper(string(r)), strings.ToLower(string(r))
			if upper == lower {
				b.WriteRune(r)
			} else {
				b.WriteString("[" + lower + upper + "]")
			}
		}
		names[i] = b.String()
	}
	return ".*(" + strings.Join(names, "|") + ").*"
}

// overviewAnomalyAggs adds the aggregations the per-source signals need.
func overviewAnomalyAggs(aggs map[string]any, f OverviewFields, numericStatus bool, m artexMarks) {
	if f.SourceIP != "" && f.Path != "" && numericStatus {
		probes := map[string]any{
			"terms": map[string]any{"field": f.SourceIP, "size": anomalyProbeN, "order": map[string]any{"paths": "desc"}},
			"aggs": map[string]any{
				"paths":  map[string]any{"cardinality": map[string]any{"field": f.Path}},
				"client": map[string]any{"filter": map[string]any{"range": map[string]any{f.Status: map[string]any{"gte": 400, "lt": 500}}}},
			},
		}
		aggs["probes"] = m.withAggs(probes)
	}
	if f.UserAgent != "" {
		tools := map[string]any{"terms": map[string]any{"field": f.UserAgent, "size": anomalyToolN, "include": anomalyToolPattern()}}
		if f.SourceIP != "" {
			tools["aggs"] = map[string]any{"sources": overviewTerms(f.SourceIP, 3)}
		}
		aggs["tools"] = m.withAggs(tools)
	}
}

// overviewAnomalyChecks lists the checks a log index's fields allow.
func overviewAnomalyChecks(f OverviewFields, numericStatus bool) []string {
	checks := []string{AnomalyRequestSpike}
	if numericStatus {
		checks = append(checks, AnomalyErrorSpike)
	}
	if f.Status != "" && f.SourceIP != "" {
		checks = append(checks, AnomalyAuthFailures)
		if f.User != "" {
			checks = append(checks, AnomalyAccountAttack, AnomalyPasswordSpray)
		}
	}
	if f.SourceIP != "" && f.Path != "" && numericStatus {
		checks = append(checks, AnomalyPathScan)
	}
	if f.UserAgent != "" {
		checks = append(checks, AnomalyAttackTool)
	}
	return checks
}

type anomalyProbe struct {
	requests, paths, client int
	marks                   requestMarks
}

type anomalyTool struct {
	count   int
	sources overviewTally
	marks   requestMarks
}

// anomalyInput gathers, across log indexes, what the signals read.
type anomalyInput struct {
	checks map[string]bool
	probes map[string]*anomalyProbe
	tools  map[string]*anomalyTool
	auth   map[string]*requestMarks // by source, among its 401 and 403
	logins loginInput
}

func newAnomalyInput() *anomalyInput {
	return &anomalyInput{checks: map[string]bool{}, probes: map[string]*anomalyProbe{}, tools: map[string]*anomalyTool{},
		auth: map[string]*requestMarks{}, logins: loginInput{accounts: map[string]*loginTarget{}, sprays: map[string]*loginTarget{}}}
}

func (in *anomalyInput) add(a overviewAggs) {
	if a.Auth != nil && a.Auth.Sources != nil {
		for _, bucket := range a.Auth.Sources.Buckets {
			key := overviewKey(bucket.Key)
			if in.auth[key] == nil {
				in.auth[key] = &requestMarks{}
			}
			in.auth[key].add(bucket.Artex, bucket.Unverified)
		}
	}
	if a.Auth != nil && a.Auth.Logins != nil {
		in.logins.add(a.Auth.Logins.Accounts, a.Auth.Logins.Sprays)
	}
	if a.Probes != nil {
		for _, bucket := range a.Probes.Buckets {
			key := overviewKey(bucket.Key)
			p := in.probes[key]
			if p == nil {
				p = &anomalyProbe{}
				in.probes[key] = p
			}
			p.requests += bucket.DocCount
			if bucket.Paths != nil && bucket.Paths.Value != nil {
				p.paths += int(*bucket.Paths.Value)
			}
			if bucket.Client != nil {
				p.client += bucket.Client.DocCount
			}
			p.marks.add(bucket.Artex, bucket.Unverified)
		}
	}
	if a.Tools != nil {
		for _, bucket := range a.Tools.Buckets {
			key := overviewKey(bucket.Key)
			tool := in.tools[key]
			if tool == nil {
				tool = &anomalyTool{sources: overviewTally{}}
				in.tools[key] = tool
			}
			tool.count += bucket.DocCount
			tool.sources.add(bucket.Sources)
			tool.marks.add(bucket.Artex, bucket.Unverified)
		}
	}
}

// median of values; values is sorted in place.
func anomalyMedian(values []float64) float64 {
	slices.Sort(values)
	n := len(values)
	if n == 0 {
		return 0
	}
	if n%2 == 1 {
		return values[n/2]
	}
	return (values[n/2-1] + values[n/2]) / 2
}

// anomalySpikes flags buckets far above the period's usual level. The baseline
// is the median over buckets that had any traffic, so quiet nights do not make
// every busy hour a spike, and the spread is the median absolute deviation, so
// the spike itself does not raise the bar. A floor of √median stands in for
// the spread when the counts barely vary.
func anomalySpikes(kind string, buckets []OverviewBucket, value func(OverviewBucket) int, marks func(OverviewBucket) requestMarks, minCount int) []OverviewAnomaly {
	var active []OverviewBucket
	for _, b := range buckets {
		if b.Total > 0 {
			active = append(active, b)
		}
	}
	if len(active) < anomalyMinActive {
		return nil
	}
	values := make([]float64, len(active))
	for i, b := range active {
		values[i] = float64(value(b))
	}
	median := anomalyMedian(slices.Clone(values))
	deviations := make([]float64, len(values))
	for i, v := range values {
		deviations[i] = math.Abs(v - median)
	}
	scale := max(1.4826*anomalyMedian(deviations), math.Sqrt(median), 1)
	var out []OverviewAnomaly
	for _, b := range active {
		v := float64(value(b))
		z := (v - median) / scale
		if value(b) < minCount || z < anomalySpikeZ || v < anomalySpikeRatio*median {
			continue
		}
		severity := "medium"
		if z >= anomalyHighZ && value(b) >= anomalyHighTimes*minCount {
			severity = "high"
		}
		at := b.Time
		spike := OverviewAnomaly{Kind: kind, Severity: severity, Time: &at, Count: value(b), Baseline: math.Round(median*10) / 10}
		spike.mark(marks(b))
		out = append(out, spike)
	}
	slices.SortFunc(out, func(a, b OverviewAnomaly) int { return cmp.Or(cmp.Compare(b.Count, a.Count), a.Time.Compare(*b.Time)) })
	return out[:min(len(out), anomalySpikesKept)]
}

// overviewAnomalies runs every check the fields allowed.
func overviewAnomalies(logs *OverviewLogs, in *anomalyInput) []OverviewAnomaly {
	out := []OverviewAnomaly{}
	if in.checks[AnomalyRequestSpike] {
		out = append(out, anomalySpikes(AnomalyRequestSpike, logs.Timeline, func(b OverviewBucket) int { return b.Total },
			func(b OverviewBucket) requestMarks { return b.marks }, anomalySpikeMin)...)
	}
	if in.checks[AnomalyErrorSpike] {
		out = append(out, anomalySpikes(AnomalyErrorSpike, logs.Timeline, func(b OverviewBucket) int { return b.ServerErrors },
			func(b OverviewBucket) requestMarks { return b.serverMarks }, anomalyErrorMin)...)
	}
	if in.checks[AnomalyAuthFailures] {
		for _, source := range logs.AuthSources {
			if source.Count < anomalyAuthMin {
				continue
			}
			severity := "medium"
			if source.Count >= anomalyAuthHigh {
				severity = "high"
			}
			found := OverviewAnomaly{Kind: AnomalyAuthFailures, Severity: severity, Subject: source.Key, Count: source.Count}
			if m := in.auth[source.Key]; m != nil {
				found.mark(*m)
			}
			out = append(out, found)
		}
	}
	if in.checks[AnomalyAccountAttack] {
		out = append(out, in.logins.anomalies()...)
	}
	if in.checks[AnomalyPathScan] {
		for source, p := range in.probes {
			if p.requests == 0 || p.paths < anomalyScanPaths || p.client < anomalyScanClient {
				continue
			}
			ratio := float64(p.client) / float64(p.requests)
			if ratio < anomalyScanRatio {
				continue
			}
			severity := "medium"
			if p.paths >= anomalyScanHigh {
				severity = "high"
			}
			found := OverviewAnomaly{Kind: AnomalyPathScan, Severity: severity, Subject: source, Count: p.requests,
				Paths: p.paths, Ratio: math.Round(ratio*1000) / 1000}
			found.mark(p.marks)
			out = append(out, found)
		}
	}
	if in.checks[AnomalyAttackTool] {
		for agent, tool := range in.tools {
			severity := "medium"
			if tool.count >= anomalyToolHigh {
				severity = "high"
			}
			found := OverviewAnomaly{Kind: AnomalyAttackTool, Severity: severity, Subject: agent, Count: tool.count,
				Sources: tool.sources.top(3)}
			found.mark(tool.marks)
			out = append(out, found)
		}
	}
	sortAnomalies(out)
	return out[:min(len(out), anomalyMaxReported)]
}

// sortAnomalies puts the strongest first. What ARTEX's own diagnosis fully
// explains goes after the rest of its severity: it is still listed, but what
// nobody announced comes first.
func sortAnomalies(out []OverviewAnomaly) {
	slices.SortStableFunc(out, func(a, b OverviewAnomaly) int {
		return cmp.Or(cmp.Compare(anomalyRank(a.Severity), anomalyRank(b.Severity)),
			cmp.Compare(boolRank(a.ARTEXOnly()), boolRank(b.ARTEXOnly())),
			cmp.Compare(slices.Index(anomalyKinds, a.Kind), slices.Index(anomalyKinds, b.Kind)),
			cmp.Compare(b.Count, a.Count), cmp.Compare(a.Subject, b.Subject))
	})
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

func anomalyRank(severity string) int {
	if severity == "high" {
		return 0
	}
	return 1
}
