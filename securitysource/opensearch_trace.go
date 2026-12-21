package securitysource

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// The SIEM overview's drill-down: the audit log requests behind one anomaly,
// one bar of the request trend or one value of a top list, with their own
// breakdown and the requests themselves. Like the overview it only reads, and
// its filters are exact values on fields found with _field_caps, never query
// text, so a value cannot widen or rewrite the search.

const (
	traceEvents     = 100 // requests listed, newest first
	traceMaxBuckets = 60  // the finest trend that keeps at most this many bars
	traceMaxValue   = 1024
	// TraceExportEvents is the most requests an export lists: OpenSearch's
	// default max_result_window, the deepest one search reads.
	TraceExportEvents = 10000
)

// Trace statuses: a class of responses rather than one code.
const (
	TraceStatusClient = "4xx"
	TraceStatusServer = "5xx"
	TraceStatusAuth   = "auth" // 401 and 403
)

var traceSteps = []struct {
	step  time.Duration
	label string
}{{time.Minute, "1m"}, {5 * time.Minute, "5m"}, {10 * time.Minute, "10m"}, {30 * time.Minute, "30m"},
	{time.Hour, "1h"}, {3 * time.Hour, "3h"}, {12 * time.Hour, "12h"}}

// TraceRequest is one drill-down: the overview's range and index, narrowed to
// a time window and exact field values. Every filter is optional.
type TraceRequest struct {
	Range         string
	Index         string
	OffsetMinutes int
	Now           time.Time
	From, To      time.Time        // a window inside the range; zero means its edge
	Runs          VerificationRuns // see OverviewRequest
	// Events is how many requests to list, newest first: zero means the
	// panel's 100, at most TraceExportEvents.
	Events int
	TraceFilter
}

// TraceFilter holds the exact values a trace keeps.
type TraceFilter struct {
	SourceIP  string `json:"source_ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	Path      string `json:"path,omitempty"`
	Status    string `json:"status,omitempty"` // 4xx, 5xx or auth
	// artex: ARTEX's own requests; unverified: those with a verification ID
	// ARTEX did not issue; other: all but ARTEX's own.
	Origin string `json:"origin,omitempty"`
}

// Trace is what a drill-down found.
type Trace struct {
	Range    string         `json:"range"`
	Start    time.Time      `json:"start"`
	End      time.Time      `json:"end"`
	Interval string         `json:"interval"`
	Index    string         `json:"index,omitempty"`
	Filter   TraceFilter    `json:"filter"`
	Fields   OverviewFields `json:"fields"`
	Streams  []string       `json:"streams"`
	Total    int            `json:"total"`
	// Of Total, ARTEX's own requests and those with an unverified ID; nil
	// when no index searched records the ID or requests are not told apart.
	Artex      *int             `json:"artex"`
	Unverified *int             `json:"unverified"`
	First      *time.Time       `json:"first,omitempty"`
	Last       *time.Time       `json:"last,omitempty"`
	Timeline   []OverviewBucket `json:"timeline"`
	// Whether the timeline splits 4xx and 5xx: a bucket leaves out a class
	// it has none of, so its absence alone says nothing.
	StatusClasses bool            `json:"status_classes"`
	Status        []OverviewTerm  `json:"status"`
	Methods       []OverviewTerm  `json:"methods"`
	Paths         []OverviewTerm  `json:"paths"`
	Sources       []OverviewTerm  `json:"sources"`
	UserAgents    []OverviewTerm  `json:"user_agents"`
	Targets       []OverviewTerm  `json:"targets"` // the assets the requests went to; a hunt is scoped to one
	Actions       []OverviewTerm  `json:"actions"`
	Events        []OverviewEvent `json:"events"`
	// Discover opens each searched index's part in OpenSearch Dashboards;
	// empty without the connection's Dashboards address.
	Discover    []TraceDiscover `json:"discover"`
	Approximate bool            `json:"approximate"`
	Warnings    []string        `json:"warnings"`
}

func traceValue(name, value string) error {
	if len(value) > traceMaxValue || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return fmt.Errorf("%w: %s 값을 확인해 주세요", ErrInvalid, name)
	}
	return nil
}

// traceStep is the finest bucket that keeps the window under the bar limit.
func traceStep(window time.Duration) (time.Duration, string) {
	for _, s := range traceSteps {
		if window <= s.step*traceMaxBuckets {
			return s.step, s.label
		}
	}
	last := traceSteps[len(traceSteps)-1]
	return last.step, last.label
}

// traceClauses turns the filter into exact clauses on one index's fields,
// or names the field the index lacks.
func traceClauses(filter TraceFilter, f OverviewFields, numericStatus bool, m artexMarks) ([]any, string) {
	var clauses []any
	for _, p := range []struct{ value, field, name string }{
		{filter.SourceIP, f.SourceIP, "출발지 IP"}, {filter.UserAgent, f.UserAgent, "User-Agent"}, {filter.Path, f.Path, "경로"},
	} {
		if p.value == "" {
			continue
		}
		if p.field == "" {
			return nil, p.name
		}
		clauses = append(clauses, map[string]any{"term": map[string]any{p.field: p.value}})
	}
	switch filter.Status {
	case "":
	case TraceStatusAuth:
		if f.Status == "" {
			return nil, "상태 코드"
		}
		clauses = append(clauses, map[string]any{"terms": map[string]any{f.Status: []string{"401", "403"}}})
	default:
		if f.Status == "" || !numericStatus {
			return nil, "정수형 상태 코드"
		}
		from := 400
		if filter.Status == TraceStatusServer {
			from = 500
		}
		clauses = append(clauses, map[string]any{"range": map[string]any{f.Status: map[string]any{"gte": from, "lt": from + 100}}})
	}
	switch filter.Origin {
	case "":
	case OriginOther:
		// An index that records no ID has none of ARTEX's requests.
		if m.run != "" {
			clauses = append(clauses, map[string]any{"bool": map[string]any{"must_not": []any{m.known()}}})
		}
	default:
		if m.run == "" {
			return nil, "검증 ID"
		}
		if filter.Origin == OriginARTEX {
			clauses = append(clauses, m.known())
		} else {
			clauses = append(clauses, m.unverified())
		}
	}
	return clauses, ""
}

// OpenSearchTrace reads the audit log requests that match one drill-down.
func OpenSearchTrace(ctx context.Context, c Config, auth Credentials, req TraceRequest) (*Trace, error) {
	if !IsOpenSearch(c) {
		return nil, fmt.Errorf("%w: 상세 추적은 OpenSearch 연결에서만 볼 수 있습니다", ErrInvalid)
	}
	c, err := validateOpenSearch(c)
	if err != nil {
		return nil, err
	}
	if req.Range == "" {
		req.Range = "24h"
	}
	span, ok := overviewRanges[req.Range]
	if !ok {
		return nil, fmt.Errorf("%w: 기간은 1h·24h·7d·30d 중에서 골라 주세요", ErrInvalid)
	}
	if req.OffsetMinutes < -overviewMaxOffset || req.OffsetMinutes > overviewMaxOffset {
		return nil, fmt.Errorf("%w: 시간대 오프셋을 확인해 주세요", ErrInvalid)
	}
	for _, v := range []struct{ name, value string }{{"출발지 IP", req.SourceIP}, {"User-Agent", req.UserAgent}, {"경로", req.Path}} {
		if err := traceValue(v.name, v.value); err != nil {
			return nil, err
		}
	}
	if !slices.Contains([]string{"", TraceStatusClient, TraceStatusServer, TraceStatusAuth}, req.Status) {
		return nil, fmt.Errorf("%w: 상태는 4xx·5xx·auth 중에서 골라 주세요", ErrInvalid)
	}
	if !slices.Contains([]string{"", OriginARTEX, OriginUnverified, OriginOther}, req.Origin) {
		return nil, fmt.Errorf("%w: 요청 출처는 artex·unverified·other 중에서 골라 주세요", ErrInvalid)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	end := now.UTC().Truncate(time.Second)
	start := end.Add(-span.span)
	// A window is read as given when it starts at most one bar before the
	// range: a shared link or an export pins the window it was made for and
	// is opened a little later, when "now" has moved on. (The page widens the
	// range for older windows, and trims a bar of its charts to the period
	// it was counted in, so the trace matches the bar.) Only the end is kept
	// to now: nothing has been logged after it.
	if !req.From.IsZero() {
		if !req.From.Before(end) || req.From.Before(start.Add(-span.interval)) {
			return nil, fmt.Errorf("%w: 추적 구간이 조회 기간 밖에 있습니다", ErrInvalid)
		}
		start = req.From.UTC()
	}
	if !req.To.IsZero() {
		if !req.To.After(start) {
			return nil, fmt.Errorf("%w: 추적 구간의 끝이 시작보다 앞섭니다", ErrInvalid)
		}
		end = minTime(end, req.To.UTC())
	}
	step, label := traceStep(end.Sub(start))
	out := &Trace{Range: req.Range, Start: start, End: end, Interval: label, Index: req.Index, Filter: req.TraceFilter,
		Fields: OverviewFields{Timestamp: c.TimestampField, Dataset: c.SourcetypeField}, Streams: []string{},
		Status: []OverviewTerm{}, Methods: []OverviewTerm{}, Paths: []OverviewTerm{}, Sources: []OverviewTerm{},
		UserAgents: []OverviewTerm{}, Actions: []OverviewTerm{}, Targets: []OverviewTerm{}, Events: []OverviewEvent{},
		Discover: []TraceDiscover{}, Warnings: []string{}}
	limit := traceEvents
	if req.Events > 0 {
		limit = min(req.Events, TraceExportEvents)
	}
	tl := overviewTimeline{start: start, end: end, step: step, offset: time.Duration(req.OffsetMinutes) * time.Minute}
	out.Timeline = tl.buckets()

	var groups []*overviewGroup
	var indexes []string
	for _, s := range EffectiveStreams(c) {
		if !slices.Contains(indexes, s.Index) {
			indexes = append(indexes, s.Index)
		}
		if s.Kind != "audit" || s.Findings != "" || (req.Index != "" && s.Index != req.Index) {
			continue
		}
		groups = addOverviewGroup(groups, s)
		out.Streams = append(out.Streams, streamLabel(s))
	}
	if req.Index != "" && !slices.Contains(indexes, req.Index) {
		return nil, fmt.Errorf("%w: 이 연결에 저장된 인덱스를 골라 주세요", ErrInvalid)
	}
	// Without the run records nothing is ARTEX's: a filter on origin still
	// applies, with the warning loadRuns left saying why.
	runs, marking := loadRuns(req.Runs, start, end, &out.Warnings)
	tallies := map[string]overviewTally{}
	searched := 0
	for _, g := range groups {
		caps, err := overviewFieldCaps(ctx, c, auth, g.index, overviewCandidates(c))
		if err != nil {
			return nil, fmt.Errorf("%w (감사 로그 인덱스 %s)", err, g.index)
		}
		f := overviewLogFields(c, caps)
		numericStatus := f.Status != "" && caps[f.Status].numeric
		clauses, missing := traceClauses(req.TraceFilter, f, numericStatus, artexMarks{run: f.Run, timestamp: c.TimestampField, runs: runs})
		if missing != "" {
			out.Warnings = append(out.Warnings, g.index+"에는 "+missing+" 필드가 없어 추적에서 뺐습니다")
			continue
		}
		mergeOverviewFields(&out.Fields, f)
		searched++
		out.StatusClasses = out.StatusClasses || numericStatus
		filter := append([]any{openSearchRange(c.TimestampField, start, end)}, clauses...)
		datasets := g.filterDatasets()
		if len(datasets) > 0 {
			filter = append(filter, map[string]any{"terms": map[string]any{c.SourcetypeField: datasets}})
		}
		if pattern := DashboardsPattern(g.index); c.DashboardsURL != "" && pattern != "" {
			out.Discover = append(out.Discover, TraceDiscover{Index: g.index,
				URL: discoverURL(c, pattern, f, start, end, discoverQuery(c, f, numericStatus, datasets, req.TraceFilter))})
		}
		marks := newArtexMarks(marking, c, f, runs)
		body, err := json.Marshal(traceBody(c, f, numericStatus, filter, tl, marks, limit))
		if err != nil {
			return nil, err
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, g.index, body)
		if err != nil {
			return nil, fmt.Errorf("%w (감사 로그 인덱스 %s)", err, g.index)
		}
		if !resp.shardsComplete() {
			out.Warnings = append(out.Warnings, "일부 샤드가 제때 응답하지 않아 "+g.index+" 결과가 실제보다 적을 수 있습니다")
		}
		var payload struct {
			Aggregations struct {
				overviewAggs
				First *overviewValue `json:"first"`
				Last  *overviewValue `json:"last"`
			} `json:"aggregations"`
		}
		if json.Unmarshal(raw, &payload) != nil {
			return nil, fmt.Errorf("%w: 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		a := payload.Aggregations
		if resp.Hits.Total != nil {
			out.Total += resp.Hits.Total.Value
		}
		if a.Timeline != nil {
			for _, bucket := range a.Timeline.Buckets {
				var ms int64
				if json.Unmarshal(bucket.Key, &ms) != nil {
					continue
				}
				slot := &out.Timeline[tl.index(out.Timeline, time.UnixMilli(ms))]
				slot.Total += bucket.DocCount
				if bucket.Classes != nil {
					for _, class := range bucket.Classes.Buckets {
						switch overviewKey(class.Key) {
						case "client":
							slot.ClientErrors += class.DocCount
						case "server":
							slot.ServerErrors += class.DocCount
						}
					}
				}
			}
		}
		if marks.run != "" {
			addCount(&out.Artex, a.Artex.count())
			addCount(&out.Unverified, a.Unverified.count())
		}
		if a.First != nil && a.First.Value != nil {
			if at := time.UnixMilli(int64(*a.First.Value)).UTC(); out.First == nil || at.Before(*out.First) {
				out.First = &at
			}
		}
		if a.Last != nil && a.Last.Value != nil {
			if at := time.UnixMilli(int64(*a.Last.Value)).UTC(); out.Last == nil || at.After(*out.Last) {
				out.Last = &at
			}
		}
		for name, b := range map[string]*overviewBuckets{"status": a.Status, "methods": a.Methods, "paths": a.Paths,
			"sources": a.Sources, "user_agents": a.UserAgents, "actions": a.Actions, "targets": a.Targets} {
			if tallies[name] == nil {
				tallies[name] = overviewTally{}
			}
			tallies[name].add(b)
		}
		for _, hit := range resp.Hits.Hits {
			if event, ok := overviewEvent(c, f, hit); ok {
				if marks.run != "" {
					event.Origin = requestOrigin(runs, event.Run, event.Time)
				}
				out.Events = append(out.Events, event)
			}
		}
	}
	out.Approximate = searched > 1
	for name, dst := range map[string]*[]OverviewTerm{"status": &out.Status, "methods": &out.Methods, "paths": &out.Paths,
		"sources": &out.Sources, "user_agents": &out.UserAgents, "actions": &out.Actions, "targets": &out.Targets} {
		if tallies[name] != nil {
			*dst = tallies[name].top(overviewTopN)
		}
	}
	slices.SortStableFunc(out.Events, func(a, b OverviewEvent) int { return b.Time.Compare(a.Time) })
	out.Events = out.Events[:min(len(out.Events), limit)]
	return out, nil
}

func traceBody(c Config, f OverviewFields, numericStatus bool, filter []any, tl overviewTimeline, m artexMarks, size int) map[string]any {
	timeline := tl.histogram(c.TimestampField)
	aggs := map[string]any{"timeline": timeline,
		"first": map[string]any{"min": map[string]any{"field": c.TimestampField}},
		"last":  map[string]any{"max": map[string]any{"field": c.TimestampField}}}
	if numericStatus {
		timeline["aggs"] = map[string]any{"classes": overviewClasses(f.Status)}
	}
	m.addAggs(aggs)
	for _, p := range []struct{ name, field string }{{"status", f.Status}, {"methods", f.Method}, {"paths", f.Path},
		{"sources", f.SourceIP}, {"user_agents", f.UserAgent}, {"actions", f.Action}, {"targets", f.Target}} {
		if p.field != "" {
			aggs[p.name] = overviewTerms(p.field, overviewTopN)
		}
	}
	source := []string{c.TimestampField}
	for _, name := range []string{f.Method, f.Path, f.Query, f.Status, f.SourceIP, f.UserAgent, f.Action, f.Run} {
		if name = strings.TrimSuffix(name, ".keyword"); name != "" && !slices.Contains(source, name) {
			source = append(source, name)
		}
	}
	return map[string]any{
		"size":             size,
		"track_total_hits": true,
		"timeout":          openSearchSearchTimeout,
		"sort":             []any{map[string]any{c.TimestampField: map[string]any{"order": "desc", "unmapped_type": "date"}}},
		"_source":          source,
		"docvalue_fields":  []any{map[string]any{"field": c.TimestampField, "format": openSearchTimeFormat}},
		"query":            map[string]any{"bool": map[string]any{"filter": filter}},
		"aggs":             aggs,
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
