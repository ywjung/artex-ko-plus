package securitysource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Which findings the detection rules would not notice ("탐지 공백"). A finding names the
// endpoint ARTEX attacked and is dated by the diagnosis, so the requests that proved it
// are the ones that reached that endpoint in that time. The rules of the enabled
// detectors are run over them as an ordinary search: what they match now counts, also
// when the rule was written after the request. Nothing is written to the cluster.

const (
	gapFindings = 50 // findings asked about in one search
	gapPaths    = 3  // requested paths named for each
)

// TimeWindow is a time ARTEX tested a finding in.
type TimeWindow struct{ Start, End time.Time }

// FindingRequests says which requests belong to a finding: those to its endpoints in one
// of the windows. A path is lower case, {id} stands for one variable part, and what lies
// below it belongs to it.
type FindingRequests struct {
	ID      int64
	Paths   []string
	Windows []TimeWindow
}

// FindingLog is what the audit logs hold of a finding's requests.
type FindingLog struct {
	ID        int64      `json:"finding_id,string"`
	Requests  int        `json:"requests"`
	Succeeded int        `json:"succeeded"` // answered with 2xx or 3xx
	Input     int        `json:"-"`         // logged with a query or body fields
	Paths     []string   `json:"log_paths"` // the most requested ones, as logged
	Last      *time.Time `json:"last,omitempty"`
	// Alerted: another security device did raise an alert on the endpoint in that time.
	Alerted bool `json:"alerted"`
	// Rules names the rules that match at least one of the requests now. That is a
	// trial on stored logs, not an alert that was raised.
	Rules []string `json:"rules"`
}

// FindingLogs answers OpenSearchFindingLogs.
type FindingLogs struct {
	Rules    int           `json:"rules"` // rules run
	Findings []*FindingLog `json:"-"`
	Warnings []string      `json:"warnings"`
}

// OpenSearchFindingLogs looks up the requests of each finding and runs the detection
// rules over them.
func OpenSearchFindingLogs(ctx context.Context, c Config, auth Credentials, findings []FindingRequests, kept RuleDefinitions) (*FindingLogs, error) {
	if !IsOpenSearch(c) {
		return nil, fmt.Errorf("%w: 탐지 공백은 OpenSearch 연결에서만 볼 수 있습니다", ErrInvalid)
	}
	c, err := validateOpenSearch(c)
	if err != nil {
		return nil, err
	}
	var audits, alerts []*overviewGroup
	var types []string
	for _, s := range EffectiveStreams(c) {
		switch {
		case s.Findings != "":
			if !slices.Contains(types, s.Findings) {
				types = append(types, s.Findings)
			}
		case s.Kind == "alert":
			alerts = addOverviewGroup(alerts, s)
		default:
			audits = addOverviewGroup(audits, s)
		}
	}
	if len(audits) == 0 || len(types)+len(alerts) == 0 {
		return nil, fmt.Errorf("%w: 감사 로그 스트림과 경보 스트림이 모두 있는 연결이 필요합니다", ErrInvalid)
	}
	out := &FindingLogs{Findings: []*FindingLog{}, Warnings: []string{}}
	var rules []RuleDefinition
	if len(types) > 0 {
		book := readRuleBook(ctx, c, auth, types, kept)
		if book.note != "" {
			// Without the rules every request would look unnoticed.
			return nil, fmt.Errorf("%w: %s", ErrInvalid, book.note)
		}
		var defs []RuleDefinition
		for _, t := range types {
			defs = append(defs, book.of(t)...)
		}
		var left int
		if rules, left = usableRules(defs); left > 0 {
			out.Warnings = append(out.Warnings, fmt.Sprintf("횟수를 세는 규칙 등 %d개는 요청 하나로 판정할 수 없어 뺐습니다", left))
		}
		out.Rules = len(rules)
	}
	logs := map[int64]*FindingLog{}
	var asked []FindingRequests
	for _, f := range findings {
		if len(f.Paths) == 0 || len(f.Windows) == 0 {
			continue
		}
		entry := &FindingLog{ID: f.ID, Paths: []string{}, Rules: []string{}}
		logs[f.ID] = entry
		out.Findings = append(out.Findings, entry)
		asked = append(asked, f)
	}
	for i, groups := range [][]*overviewGroup{audits, alerts} {
		alert := i == 1
		if len(groups) == 0 || len(asked) == 0 {
			continue
		}
		passes, _, err := planOverviewPasses(ctx, c, auth, groups)
		if err != nil {
			return nil, err
		}
		for _, p := range passes {
			if p.fields.Path == "" {
				out.Warnings = append(out.Warnings, p.label()+"에는 경로 필드가 없어 뺐습니다")
				continue
			}
			for chunk := range slices.Chunk(asked, gapFindings) {
				if err := findingLogsSearch(ctx, c, auth, p, chunk, rules, alert, logs); err != nil {
					return nil, err
				}
			}
		}
	}
	return out, nil
}

// findingLogsSearch adds what one pass's documents say about the findings. In an alert
// stream every document on the endpoint is a detection of its own.
func findingLogsSearch(ctx context.Context, c Config, auth Credentials, p *overviewPass, findings []FindingRequests, rules []RuleDefinition, alert bool, logs map[int64]*FindingLog) error {
	filters := map[string]any{}
	start, end := findings[0].Windows[0].Start, findings[0].Windows[0].End
	for _, f := range findings {
		var windows, paths []any
		for _, w := range f.Windows {
			windows = append(windows, openSearchRange(c.TimestampField, w.Start, w.End))
			if w.Start.Before(start) {
				start = w.Start
			}
			if w.End.After(end) {
				end = w.End
			}
		}
		for _, path := range f.Paths {
			pattern := pathPattern(path)
			for _, value := range []string{pattern, pattern + "/*"} {
				paths = append(paths, map[string]any{"wildcard": map[string]any{p.fields.Path: map[string]any{"value": value, "case_insensitive": true}}})
			}
		}
		filters[strconv.FormatInt(f.ID, 10)] = map[string]any{"bool": map[string]any{"filter": []any{anyOf(windows), anyOf(paths)}}}
	}
	aggs := map[string]any{}
	if !alert {
		aggs["last"] = map[string]any{"max": map[string]any{"field": c.TimestampField}}
		aggs["paths"] = map[string]any{"terms": map[string]any{"field": p.fields.Path, "size": gapPaths}}
		// A field an index does not have matches nothing.
		input := []any{map[string]any{"exists": map[string]any{"field": "body_fields"}}}
		if p.fields.Query != "" {
			input = append(input, map[string]any{"exists": map[string]any{"field": p.fields.Query}})
		}
		aggs["input"] = map[string]any{"filter": anyOf(input)}
		if p.numericStatus {
			aggs["succeeded"] = map[string]any{"filter": map[string]any{"range": map[string]any{p.fields.Status: map[string]any{"gte": 200, "lt": 400}}}}
		}
		if len(rules) > 0 {
			named := map[string]any{}
			for _, r := range rules {
				named[r.ID] = map[string]any{"query_string": map[string]any{"query": strings.ReplaceAll(r.Query, "_ws_", `\ `), "lenient": true}}
			}
			aggs["rules"] = map[string]any{"filters": map[string]any{"filters": named}}
		}
	}
	perFinding := map[string]any{"filters": map[string]any{"filters": filters}}
	if len(aggs) > 0 {
		perFinding["aggs"] = aggs
	}
	body, err := json.Marshal(map[string]any{"size": 0, "track_total_hits": false, "timeout": openSearchSearchTimeout,
		"query": map[string]any{"bool": map[string]any{"filter": append([]any{openSearchRange(c.TimestampField, start, end)}, p.scope(c)...)}},
		"aggs":  map[string]any{"findings": perFinding}})
	if err != nil {
		return err
	}
	raw, resp, err := openSearchSearch(ctx, c, auth, p.target(), body)
	if err != nil {
		return fmt.Errorf("%w (인덱스 %s)", err, p.label())
	}
	if !resp.shardsComplete() {
		return fmt.Errorf("%w: 일부 샤드가 제때 응답하지 않았습니다", ErrOpenSearchSearch)
	}
	type count struct {
		Count int `json:"doc_count"`
	}
	var answer struct {
		Aggregations struct {
			Findings struct {
				Buckets map[string]struct {
					count
					Succeeded count `json:"succeeded"`
					Input     count `json:"input"`
					Last      struct {
						Value *float64 `json:"value"`
					} `json:"last"`
					Paths struct {
						Buckets []struct {
							Key string `json:"key"`
						} `json:"buckets"`
					} `json:"paths"`
					Rules struct {
						Buckets map[string]count `json:"buckets"`
					} `json:"rules"`
				} `json:"buckets"`
			} `json:"findings"`
		} `json:"aggregations"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil || answer.Aggregations.Findings.Buckets == nil {
		return errors.Join(fmt.Errorf("%w: 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch), err)
	}
	for _, f := range findings {
		b := answer.Aggregations.Findings.Buckets[strconv.FormatInt(f.ID, 10)]
		entry := logs[f.ID]
		if b.Count == 0 {
			continue
		}
		if alert {
			entry.Alerted = true
			continue
		}
		entry.Requests += b.Count
		entry.Succeeded += b.Succeeded.Count
		entry.Input += b.Input.Count
		for _, path := range b.Paths.Buckets {
			if len(entry.Paths) < gapPaths && !slices.Contains(entry.Paths, path.Key) {
				entry.Paths = append(entry.Paths, path.Key)
			}
		}
		if b.Last.Value != nil {
			if at := time.UnixMilli(int64(*b.Last.Value)).UTC(); entry.Last == nil || at.After(*entry.Last) {
				entry.Last = &at
			}
		}
		for _, r := range rules {
			if b.Rules.Buckets[r.ID].Count > 0 && !slices.Contains(entry.Rules, r.Title) {
				entry.Rules = append(entry.Rules, r.Title)
			}
		}
	}
	return nil
}

func anyOf(clauses []any) any {
	return map[string]any{"bool": map[string]any{"should": clauses, "minimum_should_match": 1}}
}

// pathPattern writes a finding's path as a wildcard query value.
func pathPattern(path string) string {
	return strings.ReplaceAll(strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`).Replace(path), "{id}", "*")
}
