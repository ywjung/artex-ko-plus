package securitysource

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"
)

// Requests a detection rule matched by mistake, as the examples its check
// reads (lab/practice-opensearch/tests/rule-events/<rule>.json): an analyst's
// false positives become requests the rule must leave alone.

const (
	ruleExampleRequests = 1000 // matched requests read
	ruleExamples        = 20   // distinct ones listed
)

// RuleEvent is a request with the fields the rules read, named and ordered as
// in the example files. Two requests that look the same to the rules are one.
type RuleEvent struct {
	EventKind  string `json:"event_kind,omitempty"`
	Method     string `json:"method,omitempty"`
	Path       string `json:"path,omitempty"`
	Status     int    `json:"status,omitempty"`
	UserAgent  string `json:"user_agent,omitempty"`
	Query      string `json:"query,omitempty"`
	BodyFields string `json:"body_fields,omitempty"`
}

var ruleEventFields = []string{"event_kind", "method", "path", "status", "user_agent", "query", "body_fields"}

type RuleExample struct {
	Event RuleEvent `json:"event"`
	Count int       `json:"count"` // requests that look like it
	Last  time.Time `json:"last"`
}

// RuleExamples are the most frequent distinct requests, Distinct in all,
// out of Requests from Sources addresses.
type RuleExamples struct {
	Examples []RuleExample `json:"examples"`
	Distinct int           `json:"distinct"`
	Requests int           `json:"requests"`
	Sources  int           `json:"sources"`
	Warnings []string      `json:"warnings"`
}

// RuleExamplesRequest names a rule and the source addresses whose matches
// are wanted, each through the latest one reviewed.
type RuleExamplesRequest struct {
	Range      string
	Index      string
	Rule       string
	Sources    map[string]time.Time
	Runs       VerificationRuns // see OverviewRequest
	Retro      bool             // see TraceRequest
	Rules      RuleDefinitions
	Start, Now time.Time // see TraceRequest
}

// OpenSearchRuleExamples reads the requests a rule matched from the named
// addresses in the range. ARTEX's own are left out: a diagnosis sends attacks
// on purpose, so a match on one is no mistake. Nothing is written.
func OpenSearchRuleExamples(ctx context.Context, c Config, auth Credentials, req RuleExamplesRequest) (*RuleExamples, error) {
	if req.Rule == "" || len(req.Sources) == 0 {
		return nil, fmt.Errorf("%w: 탐지 규칙과 출발지를 골라 주세요", ErrInvalid)
	}
	plan, err := planTrace(ctx, c, auth, TraceRequest{Range: req.Range, Index: req.Index, Start: req.Start, Now: req.Now, Runs: req.Runs, Retro: req.Retro, Rules: req.Rules,
		TraceFilter: TraceFilter{Rule: req.Rule, Origin: OriginOther}})
	if err != nil {
		return nil, err
	}
	out := &RuleExamples{Examples: []RuleExample{}, Sources: len(req.Sources), Warnings: plan.out.Warnings}
	addresses := make([]string, 0, len(req.Sources))
	for ip := range req.Sources {
		addresses = append(addresses, ip)
	}
	slices.Sort(addresses)
	found, foreign := map[RuleEvent]*RuleExample{}, 0
	for _, s := range plan.searches {
		filter := s.filter(plan.c, plan.out.Start, plan.out.End)
		// A group without an address holds the requests that have none, which
		// no term names: those are told apart below.
		if s.fields.SourceIP != "" && addresses[0] != "" {
			filter = append(filter, map[string]any{"terms": map[string]any{s.fields.SourceIP: addresses}})
		}
		body := traceEventsBody(plan.c, s.fields, filter, ruleExampleRequests)
		source := body["_source"].([]string)
		for _, name := range ruleEventFields {
			if !slices.Contains(source, name) {
				source = append(source, name)
			}
		}
		body["_source"] = source
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		_, resp, err := openSearchSearch(ctx, plan.c, auth, s.pass.target(), raw)
		if err != nil {
			return nil, fmt.Errorf("%w (감사 로그 인덱스 %s)", err, s.pass.label())
		}
		s.shards(resp, &out.Warnings)
		if resp.Hits == nil {
			continue
		}
		if len(resp.Hits.Hits) >= ruleExampleRequests {
			out.Warnings = append(out.Warnings, fmt.Sprintf("요청이 많아 최근 %d건에서만 골랐습니다", ruleExampleRequests))
		}
		for _, hit := range resp.Hits.Hits {
			event, ok := overviewEvent(plan.c, s.fields, hit)
			if !ok {
				continue
			}
			through, wanted := req.Sources[event.SourceIP]
			// What arrived after the review has not been judged.
			if !wanted || event.Time.After(through) {
				continue
			}
			example, ok := ruleEventOf(hit.Source)
			if !ok {
				foreign++
				continue
			}
			out.Requests++
			e := found[example]
			if e == nil {
				e = &RuleExample{Event: example}
				found[example] = e
			}
			e.Count++
			if event.Time.After(e.Last) {
				e.Last = event.Time
			}
		}
	}
	if foreign > 0 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("실습 감사 프록시의 로그 형식이 아닌 요청 %d건은 예시로 바꾸지 못했습니다", foreign))
	}
	for _, e := range found {
		out.Examples = append(out.Examples, *e)
	}
	slices.SortFunc(out.Examples, func(a, b RuleExample) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		if !a.Last.Equal(b.Last) {
			return b.Last.Compare(a.Last)
		}
		x, _ := json.Marshal(a.Event)
		y, _ := json.Marshal(b.Event)
		return slices.Compare(x, y)
	})
	out.Distinct = len(out.Examples)
	out.Examples = out.Examples[:min(len(out.Examples), ruleExamples)]
	return out, nil
}

// ruleEventOf reads the fields the rules read from a logged request; false
// when it has none, as in a log that names its fields otherwise.
func ruleEventOf(source json.RawMessage) (RuleEvent, bool) {
	var fields map[string]any
	if json.Unmarshal(source, &fields) != nil {
		return RuleEvent{}, false
	}
	text := func(name string) string {
		value, _ := fields[name].(string)
		return value
	}
	e := RuleEvent{EventKind: text("event_kind"), Method: text("method"), Path: text("path"), UserAgent: text("user_agent"),
		Query: text("query"), BodyFields: text("body_fields")}
	if status, ok := fields["status"].(float64); ok {
		e.Status = int(status)
	}
	return e, e.EventKind != "" && e.Path != ""
}
