package securitysource

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Checking the stored logs again ("소급 탐지"). A detector only checks the
// logs that arrive while it runs: what came before it, or before a rule was
// added, never became a finding, and Security Analytics hides the findings of
// a deleted detector. So the enabled detectors' rules are run over the stored
// logs as an ordinary search, and the matches no finding names are added to
// the findings, marked as such. Nothing is written to the cluster.

const (
	// retroGrace leaves the latest logs to the detector, which runs every
	// minute or so: a match it has yet to report is not one it missed.
	retroGrace = 10 * time.Minute
	retroHits  = 2000 // matched requests read, the latest first
	retroPage  = 500
	retroRules = 200 // rules run in one search
	// watchMissedRules is how many rules OverviewWatch names, and
	// watchMissedWait how long counting what the detectors missed may take: a
	// slow cluster must not cost the caller the detections themselves.
	watchMissedRules = 3
	watchMissedWait  = 15 * time.Second
)

// OverviewRetro is what checking the stored logs again found.
type OverviewRetro struct {
	Rules int `json:"rules"` // rules run
	Count int `json:"count"` // rule and request pairs no finding names
	// Until is the end of what was checked again; the detector reports what
	// came later.
	Until time.Time `json:"until"`
	// Truncated: more requests matched than were read, the latest first.
	Truncated bool `json:"truncated,omitempty"`
	// Note says why the logs were not checked, or not with every rule.
	Note string `json:"note,omitempty"`
}

// foundPairs are the rule and document pairs that already are detections. A
// rule goes by its title: a changed one is another rule document.
type foundPairs map[string]bool

func foundPair(rule, index, docID string) string { return rule + "\x00" + index + "\x00" + docID }

func (f foundPairs) add(findings []openSearchFinding) {
	for _, finding := range findings {
		for _, q := range finding.Queries {
			for _, d := range finding.Documents {
				f[foundPair(q.Name, d.Index, d.ID)] = true
			}
		}
	}
}

// retroFields are the document fields overviewDetections reads, by the names
// found in the audit streams and the conventional ones.
func retroFields(f OverviewFields) []string {
	return slices.Concat([]string{f.SourceIP, f.Path, f.Status, f.Action, f.Run, f.Target, f.User}, overviewFieldCandidates.sourceIP,
		overviewFieldCandidates.path, overviewFieldCandidates.status, overviewFieldCandidates.target, outcomeSizeFields)
}

// retroSearch runs rules over one findings stream's stored logs.
type retroSearch struct {
	c     Config
	auth  Credentials
	plan  openSearchFindingsPlan
	rules []RuleDefinition
	// The window; end is already cut to leave the latest logs alone.
	start, end time.Time
	// fields are the document fields the caller reads.
	fields []string
	found  foundPairs
}

// retroEnd is where checking again stops.
func retroEnd(end time.Time) time.Time {
	return minTime(end, time.Now().UTC().Add(-retroGrace).Truncate(time.Second))
}

// usableRules leaves out the rules a search alone cannot stand for, and says
// how many of them there are.
func usableRules(defs []RuleDefinition) (rules []RuleDefinition, left int) {
	for _, d := range defs {
		if d.Aggregation || d.Query == "" || len(rules) == retroRules {
			left++
			continue
		}
		rules = append(rules, d)
	}
	return rules, left
}

// run returns one row per rule and matched request that no finding names, as
// openSearchFindingAlerts does for the findings, and adds them to found.
func (s retroSearch) run(ctx context.Context) (rows []findingAlert, truncated bool, err error) {
	if len(s.rules) == 0 || !s.start.Before(s.end) {
		return nil, false, nil
	}
	byID := map[string]RuleDefinition{}
	should := make([]any, 0, len(s.rules))
	for _, r := range s.rules {
		byID[r.ID] = r
		// Security Analytics writes a space inside a value as _ws_. A type a
		// field does not have (status: abc) matches nothing, as in the
		// detector, instead of failing the other rules.
		should = append(should, map[string]any{"query_string": map[string]any{
			"query": strings.ReplaceAll(r.Query, "_ws_", `\ `), "lenient": true, "_name": r.ID}})
	}
	filter := []any{openSearchRange(s.c.TimestampField, s.start, s.end)}
	if s.plan.Dataset != "" {
		filter = append(filter, map[string]any{"terms": map[string]any{s.c.SourcetypeField: []string{s.plan.Dataset}}})
	}
	source := []string{s.c.TimestampField}
	for _, name := range s.fields {
		if name = strings.TrimSuffix(name, ".keyword"); name != "" && !slices.Contains(source, name) {
			source = append(source, name)
		}
	}
	for from := 0; from < retroHits; from += retroPage {
		body, err := json.Marshal(map[string]any{"from": from, "size": retroPage, "track_total_hits": false,
			"timeout": openSearchSearchTimeout, "_source": source,
			"sort":            []any{map[string]any{s.c.TimestampField: map[string]any{"order": "desc", "unmapped_type": "date"}}},
			"docvalue_fields": []any{map[string]any{"field": s.c.TimestampField, "format": openSearchTimeFormat}},
			"query": map[string]any{"bool": map[string]any{"filter": filter,
				"should": should, "minimum_should_match": 1}}})
		if err != nil {
			return nil, false, err
		}
		_, resp, err := openSearchSearch(ctx, s.c, s.auth, s.plan.Index, body)
		if err != nil {
			return nil, false, err
		}
		if !resp.shardsComplete() {
			return nil, false, fmt.Errorf("%w: 일부 샤드가 제때 응답하지 않았습니다", ErrOpenSearchSearch)
		}
		for _, hit := range resp.Hits.Hits {
			for _, id := range hit.Matched {
				rule, ok := byID[id]
				if !ok {
					continue
				}
				key := foundPair(rule.Title, hit.Index, hit.ID)
				if s.found[key] {
					continue
				}
				// Each row gets a document of its own: it names its rule.
				doc, at, ok := openSearchHitDocument(s.c, hit)
				if !ok {
					continue
				}
				s.found[key] = true
				level := strings.ToLower(rule.Level)
				if !slices.Contains(findingLevels, level) {
					level = "unknown"
				}
				doc["rule_id"], doc["rule_name"], doc["severity"] = rule.ID, rule.Title, level
				rows = append(rows, findingAlert{doc: doc, at: at, index: hit.Index, docID: hit.ID, retro: true})
			}
		}
		if len(resp.Hits.Hits) < retroPage {
			return rows, false, nil
		}
	}
	return rows, true, nil
}

// retroAgain checks the plans' stored logs again: rows by plan, and what to
// say of it. truncated is whether the findings were cut: which matches have
// one is then unknown. A search that failed adds nothing, and Note says so.
func retroAgain(ctx context.Context, c Config, auth Credentials, plans []openSearchFindingsPlan, book *ruleBook,
	start, end time.Time, fields []string, found foundPairs, truncated bool) ([][]findingAlert, *OverviewRetro, error) {
	out := &OverviewRetro{Until: retroEnd(end)}
	rows := make([][]findingAlert, len(plans))
	switch {
	case book.note != "":
		out.Note = book.note
		return rows, out, nil
	case truncated:
		out.Note = fmt.Sprintf("탐지 결과가 조회 한도(%d건)를 넘어 어느 로그가 빠졌는지 가릴 수 없습니다. 기간을 좁혀 보세요", maxOpenSearchFindings)
		return rows, out, nil
	}
	counted := map[string]bool{}
	left := 0
	for i, plan := range plans {
		rules, skipped := usableRules(book.of(plan.LogType))
		if !counted[plan.LogType] {
			counted[plan.LogType] = true
			out.Rules += len(rules)
			left += skipped
		}
		got, cut, err := retroSearch{c: c, auth: auth, plan: plan, rules: rules, start: start, end: out.Until, fields: fields, found: found}.run(ctx)
		if err != nil {
			out.Note = "지난 로그를 다시 검사하지 못했습니다: " + err.Error()
			return make([][]findingAlert, len(plans)), out, err
		}
		rows[i] = got
		out.Truncated = out.Truncated || cut
	}
	if left > 0 {
		out.Note = fmt.Sprintf("개수나 기준값을 세는 규칙처럼 검색 하나로 옮길 수 없는 규칙 %d개는 뺐습니다", left)
	}
	return rows, out, nil
}
