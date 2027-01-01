package securitysource

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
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
	traceEvents     = 100 // requests listed, newest first, and listed by each page after
	traceMaxBuckets = 60  // the finest trend that keeps at most this many bars
	traceMaxValue   = 1024
	// TraceEventsPage is the most requests one page lists. A page searches
	// for one more, which stays under OpenSearch's default max_result_window.
	TraceEventsPage = 5000
	// traceTieMax is the most requests logged at one time a page takes in
	// (see tracePlan.page): OpenSearch's default max_result_window.
	traceTieMax = 10000
	// TraceExportEvents is the most requests an export lists, read a page at
	// a time.
	TraceExportEvents = 100000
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
	Range         string // as in OverviewRequest: custom reads Start to Now
	Index         string
	OffsetMinutes int
	Start, Now    time.Time        // Start is read with custom only; a zero Now means the current time
	From, To      time.Time        // a window inside the range; zero means its edge
	Runs          VerificationRuns // see OverviewRequest
	Retro         bool             // a rule's requests include those of the stored logs, as in OverviewRequest
	Rules         RuleDefinitions
	// Events is how many requests to list, newest first: zero means the
	// panel's 100, at most TraceEventsPage.
	Events int
	// Before lists only the requests logged before it: it is the Next of the
	// page before, and OpenSearchTraceEvents needs it.
	Before time.Time
	TraceFilter
}

// TraceFilter holds the exact values a trace keeps.
type TraceFilter struct {
	SourceIP  string `json:"source_ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty"`
	User      string `json:"user,omitempty"` // the account a request signed in as, or tried to
	Path      string `json:"path,omitempty"`
	Status    string `json:"status,omitempty"` // 4xx, 5xx or auth
	// artex: ARTEX's own requests; unverified: those with a verification ID
	// ARTEX did not issue; other: all but ARTEX's own.
	Origin string `json:"origin,omitempty"`
	// Rule keeps the requests a Security Analytics detection rule matched,
	// by its name as the overview lists it: the documents its findings name.
	Rule string `json:"rule,omitempty"`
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
	Users         []OverviewTerm  `json:"users"`
	Targets       []OverviewTerm  `json:"targets"` // the assets the requests went to; a hunt is scoped to one
	Actions       []OverviewTerm  `json:"actions"`
	Events        []OverviewEvent `json:"events"`
	// Next is where the page after Events starts (TraceRequest.Before);
	// absent when Events holds every request.
	Next *time.Time `json:"next,omitempty"`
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
		{filter.SourceIP, f.SourceIP, "출발지 IP"}, {filter.UserAgent, f.UserAgent, "User-Agent"}, {filter.User, f.User, "계정"}, {filter.Path, f.Path, "경로"},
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

// TraceEvents is a page of a trace's requests after the first.
type TraceEvents struct {
	Events   []OverviewEvent `json:"events"`
	Next     *time.Time      `json:"next,omitempty"` // as in Trace; it may lead to an empty page
	Warnings []string        `json:"warnings"`
}

// tracePlan is a checked trace request, ready to search.
type tracePlan struct {
	c        Config
	out      *Trace // what the plan already tells: window, streams, fields, links and warnings
	tl       overviewTimeline
	runs     []VerificationRun
	searches []*traceSearch
	limit    int // requests a page lists
}

// traceSearch is one search of a trace: a pass of indexes and the clauses
// that keep its requests. The window is added per search.
type traceSearch struct {
	pass          *overviewPass
	fields        OverviewFields
	numericStatus bool
	clauses       []any
	marks         artexMarks
}

// planTrace checks a request and readies its searches.
func planTrace(ctx context.Context, c Config, auth Credentials, req TraceRequest) (*tracePlan, error) {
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
	if !ok && req.Range != "custom" {
		return nil, fmt.Errorf("%w: 기간은 1h·24h·7d·30d 중에서 고르거나 직접 지정해 주세요", ErrInvalid)
	}
	if req.OffsetMinutes < -overviewMaxOffset || req.OffsetMinutes > overviewMaxOffset {
		return nil, fmt.Errorf("%w: 시간대 오프셋을 확인해 주세요", ErrInvalid)
	}
	for _, v := range []struct{ name, value string }{{"출발지 IP", req.SourceIP}, {"User-Agent", req.UserAgent}, {"계정", req.User}, {"경로", req.Path}, {"탐지 규칙", req.Rule}} {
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
	rangeKey := req.Range
	if rangeKey == "custom" {
		if start, err = overviewCustomStart(req.Start, end); err != nil {
			return nil, err
		}
		rangeKey, _, _ = overviewCustomSpan(end.Sub(start))
	}
	// A window is read as given when it starts at most one bar before the
	// range: a shared link or an export pins the window it was made for and
	// is opened a little later, when "now" has moved on. (The page widens the
	// range for older windows, and trims a bar of its charts to the period
	// it was counted in, so the trace matches the bar.) A directly-chosen
	// window stands still and needs no such room. Only the end is kept to
	// now: nothing has been logged after it.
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
	if !req.Before.IsZero() && (!req.Before.After(start) || req.Before.After(end)) {
		return nil, fmt.Errorf("%w: 다음 목록의 시작 시각이 추적 구간 밖에 있습니다", ErrInvalid)
	}
	step, label := traceStep(end.Sub(start))
	out := &Trace{Range: rangeKey, Start: start, End: end, Interval: label, Index: req.Index, Filter: req.TraceFilter,
		Fields: OverviewFields{Timestamp: c.TimestampField, Dataset: c.SourcetypeField}, Streams: []string{},
		Status: []OverviewTerm{}, Methods: []OverviewTerm{}, Paths: []OverviewTerm{}, Sources: []OverviewTerm{},
		UserAgents: []OverviewTerm{}, Users: []OverviewTerm{}, Actions: []OverviewTerm{}, Targets: []OverviewTerm{}, Events: []OverviewEvent{},
		Discover: []TraceDiscover{}, Warnings: []string{}}
	plan := &tracePlan{c: c, out: out, limit: traceEvents,
		tl: overviewTimeline{start: start, end: end, step: step, offset: time.Duration(req.OffsetMinutes) * time.Minute}}
	if req.Events > 0 {
		plan.limit = min(req.Events, TraceEventsPage)
	}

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
	plan.runs = runs
	passes, _, err := planOverviewPasses(ctx, c, auth, groups)
	if err != nil {
		return nil, err
	}
	var ruleClause any
	if req.Rule != "" {
		docs, err := traceRuleDocs(ctx, c, auth, req, start, end, groups, &out.Warnings)
		if err != nil {
			return nil, err
		}
		ruleClause = docs.clause()
	}
	for _, p := range passes {
		f, numericStatus := p.fields, p.numericStatus
		clauses, missing := traceClauses(req.TraceFilter, f, numericStatus, artexMarks{run: f.Run, timestamp: c.TimestampField, runs: runs})
		if missing != "" {
			out.Warnings = append(out.Warnings, p.label()+"에는 "+missing+" 필드가 없어 추적에서 뺐습니다")
			continue
		}
		mergeOverviewFields(&out.Fields, f)
		out.StatusClasses = out.StatusClasses || numericStatus
		for _, g := range p.groups {
			if pattern := DashboardsPattern(g.index); c.DashboardsURL != "" && pattern != "" {
				out.Discover = append(out.Discover, TraceDiscover{Index: g.index,
					URL: discoverURL(c, pattern, f, start, end, discoverQuery(c, f, numericStatus, g.filterDatasets(), req.TraceFilter))})
			}
		}
		clauses = append(clauses, p.scope(c)...)
		if ruleClause != nil {
			clauses = append(clauses, ruleClause)
		}
		plan.searches = append(plan.searches, &traceSearch{pass: p, fields: f, numericStatus: numericStatus,
			clauses: clauses, marks: newArtexMarks(marking, c, f, runs)})
	}
	return plan, nil
}

// traceDocs are documents by index: the ones a detection rule matched.
type traceDocs map[string][]string

// clause keeps exactly these documents; with none it keeps nothing. An _id
// is only unique within its index, so each index names its own.
func (d traceDocs) clause() any {
	if len(d) == 0 {
		return map[string]any{"ids": map[string]any{"values": []string{}}}
	}
	indexes := make([]string, 0, len(d))
	for index := range d {
		indexes = append(indexes, index)
	}
	slices.Sort(indexes)
	should := make([]any, 0, len(indexes))
	for _, index := range indexes {
		should = append(should, map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"term": map[string]any{"_index": index}},
			map[string]any{"ids": map[string]any{"values": d[index]}},
		}}})
	}
	return map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}}
}

// traceRuleDocs reads the findings of the connection's detection streams in
// the window, as the overview counts them, and keeps the documents the named
// rule matched there. Documents outside the audit indexes the trace searches
// cannot be listed; a warning says how many.
func traceRuleDocs(ctx context.Context, c Config, auth Credentials, req TraceRequest, start, end time.Time,
	audit []*overviewGroup, warnings *[]string) (traceDocs, error) {
	var plans []openSearchFindingsPlan
	for _, s := range EffectiveStreams(c) {
		if s.Findings != "" && (req.Index == "" || s.Index == req.Index) {
			plans = appendFindingsPlan(plans, s, start, end)
		}
	}
	if len(plans) == 0 {
		return nil, fmt.Errorf("%w: 이 연결에는 탐지 로그 유형을 지정한 경보 스트림이 없어 탐지 규칙으로 추적할 수 없습니다", ErrInvalid)
	}
	docs := traceDocs{}
	seen := map[string]bool{}
	read := map[string][]openSearchFinding{}
	found := foundPairs{}
	budget := overviewFindingsBudget
	truncated, outside := false, 0
	keep := func(alerts []findingAlert) {
		for _, alert := range alerts {
			if name, _ := alert.doc["rule_name"].(string); name != req.Rule || alert.at.Before(start) || !alert.at.Before(end) {
				continue
			}
			key := alert.index + "\x00" + alert.docID
			if seen[key] {
				continue
			}
			seen[key] = true
			if !slices.ContainsFunc(audit, func(g *overviewGroup) bool { return openSearchIndexMatch(g.index, alert.index) }) {
				outside++
				continue
			}
			docs[alert.index] = append(docs[alert.index], alert.docID)
		}
	}
	var types []string
	for _, plan := range plans {
		findings, ok := read[plan.LogType]
		if !ok {
			raw, got, cut, err := openSearchFindings(ctx, c, auth, plan.LogType, time.UnixMilli(plan.StartTime), time.UnixMilli(plan.EndTime), maxOpenSearchFindings, budget)
			if err != nil {
				return nil, err
			}
			budget -= len(raw)
			truncated = truncated || cut
			findings = got
			read[plan.LogType] = got
			types = append(types, plan.LogType)
		}
		alerts, _ := openSearchFindingAlerts(c, plan, "", "", findings, true)
		found.add(findings)
		keep(alerts)
	}
	// The overview counts the stored logs' matches too, only of this rule.
	if req.Retro {
		book := readRuleBook(ctx, c, auth, types, req.Rules)
		maps.DeleteFunc(book.defs, func(_ string, d RuleDefinition) bool { return d.Title != req.Rule })
		again, retro, err := retroAgain(ctx, c, auth, plans, book, start, end, nil, found, truncated)
		if err != nil {
			*warnings = append(*warnings, retro.Note)
		}
		if retro.Truncated {
			*warnings = append(*warnings, fmt.Sprintf("지난 로그에서 이 규칙에 걸리는 요청이 많아 최근 %d건에서만 찾았습니다", retroHits))
		}
		for _, rows := range again {
			keep(rows)
		}
	}
	if truncated {
		*warnings = append(*warnings, fmt.Sprintf("탐지 결과가 많아 앞의 %d건까지만 읽어 이 규칙의 요청을 찾았습니다", maxOpenSearchFindings))
	}
	if outside > 0 {
		*warnings = append(*warnings, fmt.Sprintf("이 규칙에 걸린 문서 %d건은 감사 로그 인덱스 밖에 있어 목록에 없습니다", outside))
	}
	return docs, nil
}

// filter keeps the search's requests logged in [from, to).
func (s *traceSearch) filter(c Config, from, to time.Time) []any {
	return append([]any{openSearchRange(c.TimestampField, from, to)}, s.clauses...)
}

// events reads hits as requests, keeping those logged in [from, to): a
// range is whole milliseconds, and a nanosecond time can fall outside it.
func (s *traceSearch) events(p *tracePlan, hits []openSearchHit, from, to time.Time) []OverviewEvent {
	var out []OverviewEvent
	for _, hit := range hits {
		event, ok := overviewEvent(p.c, s.fields, hit)
		if !ok || event.Time.Before(from) || !event.Time.Before(to) {
			continue
		}
		if s.marks.run != "" {
			event.Origin = requestOrigin(p.runs, event.Run, event.Time)
		}
		out = append(out, event)
	}
	return out
}

// list reads the search's newest requests logged in [from, to), at most
// size, and whether there were as many hits: then there may be more.
func (s *traceSearch) list(ctx context.Context, p *tracePlan, auth Credentials, from, to time.Time, size int,
	warnings *[]string) ([]OverviewEvent, bool, error) {
	body, err := json.Marshal(traceEventsBody(p.c, s.fields, s.filter(p.c, from, to), size))
	if err != nil {
		return nil, false, err
	}
	_, resp, err := openSearchSearch(ctx, p.c, auth, s.pass.target(), body)
	if err != nil {
		return nil, false, fmt.Errorf("%w (감사 로그 인덱스 %s)", err, s.pass.label())
	}
	s.shards(resp, warnings)
	if resp.Hits == nil {
		return nil, false, nil
	}
	return s.events(p, resp.Hits.Hits, from, to), len(resp.Hits.Hits) >= size, nil
}

// shards warns, once per search, when shards did not all answer.
func (s *traceSearch) shards(resp *openSearchSearchResponse, warnings *[]string) {
	if w := "일부 샤드가 제때 응답하지 않아 " + s.pass.label() + " 결과가 실제보다 적을 수 있습니다"; !resp.shardsComplete() &&
		!slices.Contains(*warnings, w) {
		*warnings = append(*warnings, w)
	}
}

// page cuts the requests the searches found, newest first, to the plan's
// limit; full says a search had more. A page never splits the requests
// logged at one time: it takes all of them in, and the next page starts
// before that time, so none is listed twice or left out. It returns where
// the next page starts, nil when every request is listed.
func (p *tracePlan) page(ctx context.Context, auth Credentials, all []OverviewEvent, full bool,
	warnings *[]string) ([]OverviewEvent, *time.Time, error) {
	sortTraceEvents(all)
	if len(all) == 0 || (len(all) <= p.limit && !full) {
		return all, nil, nil
	}
	cut := all[min(p.limit, len(all))-1].Time
	page := make([]OverviewEvent, 0, p.limit)
	for _, e := range all {
		if e.Time.After(cut) {
			page = append(page, e)
		}
	}
	for _, s := range p.searches {
		tied, more, err := s.list(ctx, p, auth, cut, cut.Add(time.Nanosecond), traceTieMax, warnings)
		if err != nil {
			return nil, nil, err
		}
		if more {
			*warnings = append(*warnings, fmt.Sprintf("%s에 %s에 기록된 요청이 %d건을 넘어 일부만 보여 줍니다",
				s.pass.label(), cut.Format(time.RFC3339Nano), traceTieMax))
		}
		page = append(page, tied...)
	}
	sortTraceEvents(page)
	return page, &cut, nil
}

func sortTraceEvents(events []OverviewEvent) {
	slices.SortStableFunc(events, func(a, b OverviewEvent) int { return b.Time.Compare(a.Time) })
}

// OpenSearchTrace reads the audit log requests that match one drill-down.
func OpenSearchTrace(ctx context.Context, c Config, auth Credentials, req TraceRequest) (*Trace, error) {
	plan, err := planTrace(ctx, c, auth, req)
	if err != nil {
		return nil, err
	}
	c, out, tl := plan.c, plan.out, plan.tl
	out.Timeline = tl.buckets()
	tallies := map[string]overviewTally{}
	all, full := []OverviewEvent{}, false
	for _, s := range plan.searches {
		body, err := json.Marshal(traceBody(c, s.fields, s.numericStatus, s.filter(c, out.Start, out.End), tl, s.marks, plan.limit+1))
		if err != nil {
			return nil, err
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, s.pass.target(), body)
		if err != nil {
			return nil, fmt.Errorf("%w (감사 로그 인덱스 %s)", err, s.pass.label())
		}
		s.shards(resp, &out.Warnings)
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
		if resp.Hits != nil {
			if resp.Hits.Total != nil {
				out.Total += resp.Hits.Total.Value
			}
			full = full || len(resp.Hits.Hits) > plan.limit
			all = append(all, s.events(plan, resp.Hits.Hits, out.Start, out.End)...)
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
		if s.marks.run != "" {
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
			"sources": a.Sources, "user_agents": a.UserAgents, "users": a.Users, "actions": a.Actions, "targets": a.Targets} {
			if tallies[name] == nil {
				tallies[name] = overviewTally{}
			}
			tallies[name].add(b)
		}
	}
	out.Approximate = len(plan.searches) > 1
	for name, dst := range map[string]*[]OverviewTerm{"status": &out.Status, "methods": &out.Methods, "paths": &out.Paths,
		"sources": &out.Sources, "user_agents": &out.UserAgents, "users": &out.Users, "actions": &out.Actions, "targets": &out.Targets} {
		if tallies[name] != nil {
			*dst = tallies[name].top(overviewTopN)
		}
	}
	events, next, err := plan.page(ctx, auth, all, full, &out.Warnings)
	if err != nil {
		return nil, err
	}
	out.Events = events
	if next != nil && out.Total > len(events) {
		out.Next = next
	}
	return out, nil
}

// OpenSearchTraceEvents lists the page of a trace's requests that starts
// at req.Before. The other fields must be the first page's, its window
// pinned with From and To, so the pages read the same requests.
func OpenSearchTraceEvents(ctx context.Context, c Config, auth Credentials, req TraceRequest) (*TraceEvents, error) {
	if req.Before.IsZero() {
		return nil, fmt.Errorf("%w: 다음 목록의 시작 시각을 주세요", ErrInvalid)
	}
	plan, err := planTrace(ctx, c, auth, req)
	if err != nil {
		return nil, err
	}
	out := &TraceEvents{Warnings: plan.out.Warnings}
	all, full := []OverviewEvent{}, false
	for _, s := range plan.searches {
		events, more, err := s.list(ctx, plan, auth, plan.out.Start, req.Before, plan.limit+1, &out.Warnings)
		if err != nil {
			return nil, err
		}
		all = append(all, events...)
		full = full || more
	}
	events, next, err := plan.page(ctx, auth, all, full, &out.Warnings)
	if err != nil {
		return nil, err
	}
	out.Events, out.Next = events, next
	return out, nil
}

// traceEventsBody lists requests, newest first.
func traceEventsBody(c Config, f OverviewFields, filter []any, size int) map[string]any {
	source := []string{c.TimestampField}
	for _, name := range []string{f.Method, f.Path, f.Query, f.Status, f.SourceIP, f.UserAgent, f.User, f.Action, f.Run} {
		if name = strings.TrimSuffix(name, ".keyword"); name != "" && !slices.Contains(source, name) {
			source = append(source, name)
		}
	}
	return map[string]any{
		"size":             size,
		"track_total_hits": false,
		"timeout":          openSearchSearchTimeout,
		"sort":             []any{map[string]any{c.TimestampField: map[string]any{"order": "desc", "unmapped_type": "date"}}},
		"_source":          source,
		"docvalue_fields":  []any{map[string]any{"field": c.TimestampField, "format": openSearchTimeFormat}},
		"query":            map[string]any{"bool": map[string]any{"filter": filter}},
	}
}

// traceBody lists requests as traceEventsBody does, and counts them all.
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
	if f.User != "" {
		users := overviewTerms(f.User, overviewTopN)
		users["terms"].(map[string]any)["exclude"] = noAccount
		aggs["users"] = users
	}
	body := traceEventsBody(c, f, filter, size)
	body["track_total_hits"] = true
	body["aggs"] = aggs
	return body
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
