package securitysource

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"
)

// overviewLookback is the shortest window before the range that "new" is
// measured against; a longer range looks back its own length.
const overviewLookback = 7 * 24 * time.Hour

// OverviewBaseline compares the range with the time before it.
type OverviewBaseline struct {
	// Previous is the same length of time just before the range.
	Previous OverviewPeriod `json:"previous"`
	// Since starts the lookback window, which runs to the range start.
	// Requests counts what it holds: with none there is nothing to compare
	// with, and nothing is marked new.
	Since    time.Time `json:"since"`
	Requests int       `json:"requests"`
	// The values in the top lists and anomaly subjects that the lookback
	// window does not hold.
	NewSources    []string `json:"new_sources"`
	NewPaths      []string `json:"new_paths"`
	NewUserAgents []string `json:"new_user_agents"`
}

// OverviewPeriod is the summary tiles' counts over another period. A nil
// count means its field is missing, as in OverviewLogs.
type OverviewPeriod struct {
	Start        time.Time `json:"start"`
	End          time.Time `json:"end"`
	Total        int       `json:"total"`
	Sources      *int      `json:"sources"`
	ClientErrors *int      `json:"client_errors"`
	ServerErrors *int      `json:"server_errors"`
	AuthFailures *int      `json:"auth_failures"`
}

// overviewPass is what one audit index group's search found out, kept for
// the baseline search.
type overviewPass struct {
	group         *overviewGroup
	fields        OverviewFields
	numericStatus bool
	ipSource      bool // the source IP field is ip-typed
}

// overviewBaselineKeys are the values looked up in the lookback window.
type overviewBaselineKeys struct{ sources, paths, agents []string }

func newOverviewBaselineKeys(logs *OverviewLogs) overviewBaselineKeys {
	var k overviewBaselineKeys
	add := func(dst *[]string, values ...string) {
		for _, v := range values {
			if v != "" && !slices.Contains(*dst, v) {
				*dst = append(*dst, v)
			}
		}
	}
	for _, list := range [][]OverviewTerm{logs.TopSources, logs.AuthSources} {
		for _, term := range list {
			add(&k.sources, term.Key)
		}
	}
	for _, term := range logs.Paths {
		add(&k.paths, term.Key)
	}
	for _, term := range logs.UserAgents {
		add(&k.agents, term.Key)
	}
	for _, a := range logs.Anomalies {
		switch a.Kind {
		case AnomalyAuthFailures, AnomalyPathScan:
			add(&k.sources, a.Subject)
		case AnomalyAttackTool:
			add(&k.agents, a.Subject)
		}
	}
	return k
}

// overviewBaselineBody counts the previous period and looks up keys in the
// lookback window, in one search: the window is the query, the previous
// period a filter aggregation within it.
func overviewBaselineBody(c Config, p overviewPass, out *Overview, since time.Time, keys overviewBaselineKeys) map[string]any {
	start := out.Start
	filter := []any{openSearchRange(c.TimestampField, since, start)}
	if datasets := p.group.filterDatasets(); len(datasets) > 0 {
		filter = append(filter, map[string]any{"terms": map[string]any{c.SourcetypeField: datasets}})
	}
	f := p.fields
	counts := map[string]any{}
	if f.SourceIP != "" {
		counts["source_count"] = map[string]any{"cardinality": map[string]any{"field": f.SourceIP}}
	}
	if f.Status != "" {
		counts["auth"] = map[string]any{"filter": map[string]any{"terms": map[string]any{f.Status: []string{"401", "403"}}}}
	}
	if p.numericStatus {
		counts["classes"] = overviewClasses(f.Status)
	}
	previous := map[string]any{"filter": openSearchRange(c.TimestampField, start.Add(-out.End.Sub(start)), start)}
	if len(counts) > 0 {
		previous["aggs"] = counts
	}
	aggs := map[string]any{"previous": previous}
	seen := func(name, field string, values []string) {
		if field == "" || len(values) == 0 {
			return
		}
		aggs[name] = map[string]any{
			"filter": map[string]any{"terms": map[string]any{field: values}},
			"aggs":   map[string]any{"keys": overviewTerms(field, len(values))},
		}
	}
	sources := keys.sources
	if p.ipSource {
		// An ip field rejects the whole search for one value that is not an
		// address, which another index's keyword field may have given.
		sources = slices.DeleteFunc(slices.Clone(sources), func(v string) bool {
			_, err := netip.ParseAddr(v)
			return err != nil
		})
	}
	seen("seen_sources", f.SourceIP, sources)
	seen("seen_paths", f.Path, keys.paths)
	seen("seen_agents", f.UserAgent, keys.agents)
	return map[string]any{
		"size":             0,
		"track_total_hits": true,
		"timeout":          openSearchSearchTimeout,
		"query":            map[string]any{"bool": map[string]any{"filter": filter}},
		"aggs":             aggs,
	}
}

type overviewSeen struct {
	Keys *overviewBuckets `json:"keys"`
}

func (s *overviewSeen) addTo(set map[string]bool) {
	if s == nil || s.Keys == nil {
		return
	}
	for _, b := range s.Keys.Buckets {
		if b.DocCount > 0 {
			set[overviewKey(b.Key)] = true
		}
	}
}

// overviewBaseline runs the baseline search on every audit group and marks
// the anomalies whose subject is new.
func overviewBaseline(ctx context.Context, c Config, auth Credentials, passes []overviewPass, out *Overview, logs *OverviewLogs) (*OverviewBaseline, error) {
	span := out.End.Sub(out.Start)
	since := out.Start.Add(-max(overviewLookback, span))
	base := &OverviewBaseline{Previous: OverviewPeriod{Start: out.Start.Add(-span), End: out.Start}, Since: since,
		NewSources: []string{}, NewPaths: []string{}, NewUserAgents: []string{}}
	keys := newOverviewBaselineKeys(logs)
	seen := struct{ sources, paths, agents map[string]bool }{map[string]bool{}, map[string]bool{}, map[string]bool{}}
	for _, p := range passes {
		body, err := json.Marshal(overviewBaselineBody(c, p, out, since, keys))
		if err != nil {
			return nil, err
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, p.group.index, body)
		if err != nil {
			return nil, fmt.Errorf("%w (감사 로그 인덱스 %s)", err, p.group.index)
		}
		if !resp.shardsComplete() {
			out.Warnings = append(out.Warnings, "일부 샤드가 제때 응답하지 않아 "+p.group.index+"의 이전 기간 비교가 실제보다 적을 수 있습니다")
		}
		var payload struct {
			Aggregations struct {
				Previous *struct {
					DocCount    int              `json:"doc_count"`
					SourceCount *overviewValue   `json:"source_count"`
					Classes     *overviewBuckets `json:"classes"`
					Auth        *overviewCount   `json:"auth"`
				} `json:"previous"`
				SeenSources *overviewSeen `json:"seen_sources"`
				SeenPaths   *overviewSeen `json:"seen_paths"`
				SeenAgents  *overviewSeen `json:"seen_agents"`
			} `json:"aggregations"`
		}
		if json.Unmarshal(raw, &payload) != nil || payload.Aggregations.Previous == nil {
			return nil, fmt.Errorf("%w: 이전 기간 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		if resp.Hits.Total != nil {
			base.Requests += resp.Hits.Total.Value
		}
		prev, f := payload.Aggregations.Previous, p.fields
		base.Previous.Total += prev.DocCount
		if f.SourceIP != "" && prev.SourceCount != nil && prev.SourceCount.Value != nil {
			addCount(&base.Previous.Sources, int(*prev.SourceCount.Value))
		}
		if f.Status != "" {
			addCount(&base.Previous.AuthFailures, prev.Auth.count())
		}
		if p.numericStatus {
			client, server := 0, 0
			if prev.Classes != nil {
				for _, class := range prev.Classes.Buckets {
					switch overviewKey(class.Key) {
					case "client":
						client += class.DocCount
					case "server":
						server += class.DocCount
					}
				}
			}
			addCount(&base.Previous.ClientErrors, client)
			addCount(&base.Previous.ServerErrors, server)
		}
		payload.Aggregations.SeenSources.addTo(seen.sources)
		payload.Aggregations.SeenPaths.addTo(seen.paths)
		payload.Aggregations.SeenAgents.addTo(seen.agents)
	}
	if base.Requests == 0 {
		return base, nil // nothing before the range to call anything new against
	}
	unseen := func(values []string, set map[string]bool) []string {
		out := []string{}
		for _, v := range values {
			if !set[v] {
				out = append(out, v)
			}
		}
		return out
	}
	base.NewSources = unseen(keys.sources, seen.sources)
	base.NewPaths = unseen(keys.paths, seen.paths)
	base.NewUserAgents = unseen(keys.agents, seen.agents)
	for i, a := range logs.Anomalies {
		switch a.Kind {
		case AnomalyAuthFailures, AnomalyPathScan:
			logs.Anomalies[i].New = slices.Contains(base.NewSources, a.Subject)
		case AnomalyAttackTool:
			logs.Anomalies[i].New = slices.Contains(base.NewUserAgents, a.Subject)
		}
	}
	return base, nil
}
