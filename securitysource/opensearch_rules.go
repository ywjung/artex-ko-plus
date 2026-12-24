package securitysource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
)

// The rules of the enabled detectors, as Security Analytics keeps them: what
// the coverage places by technique and what the stored logs are checked with
// again (opensearch_retro.go).

const (
	coverageDetectors = 50  // detectors read
	coverageRuleBatch = 500 // rule ids asked per search
	// retiredDetectorPrefix names the detectors the practice lab's setup
	// script turned off itself, having put new ones in their place
	// (RETIRED_PREFIX in scripts/opensearch-setup.py).
	retiredDetectorPrefix = "artex-practice-juice-shop-old-"
)

// RuleDefinition is one detection rule. Query is what the detector runs, in
// Lucene syntax; an aggregation rule counts the documents its query matches,
// so the query alone is not the rule.
type RuleDefinition struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Level       string   `json:"level"`
	Tags        []string `json:"tags"`
	Query       string   `json:"query,omitempty"`
	Aggregation bool     `json:"aggregation,omitempty"`
	RuleAbout
}

// RuleAbout is what a rule's author wrote for whoever handles its matches.
type RuleAbout struct {
	Description    string   `json:"description,omitempty"`
	FalsePositives []string `json:"false_positives,omitempty"`
}

// RuleDefinitions are rules someone else read, for a connection whose account
// may not: the practice lab's setup script leaves its own with the app. They
// are used by rule ID, so those of another cluster never apply.
type RuleDefinitions func() ([]RuleDefinition, error)

// ruleDetector is one enabled detector.
type ruleDetector struct {
	logType          string
	custom, packaged []string  // rule ids
	since            time.Time // enabled or last changed at; zero when not told
}

// ruleBook is what is known of the enabled detectors' rules. note says why
// they could not all be read; empty means they were. listed is whether the
// detectors at least were.
type ruleBook struct {
	detectors []ruleDetector
	listing   *DetectorListing
	defs      map[string]RuleDefinition
	note      string
	listed    bool
	// missedOnly: the rules are run over the stored logs only to count what
	// the detectors missed (OverviewWatch); the detections stay as reported.
	missedOnly bool
}

// OverviewWatch is since when the enabled detectors check the logs as they
// arrive. What came before was checked by an earlier detector, if any, or only
// by checking the stored logs again.
type OverviewWatch struct {
	Detectors int `json:"detectors"`
	// Since is when the last of them was enabled or changed: from then on
	// every rule ran.
	// Nil when there is none or its time is not told.
	Since *time.Time `json:"since,omitempty"`
	// Missed counts the matches found by checking again that came while the
	// detectors were enabled: they ran, but not over these logs. The rest
	// says from when to when they came, by which rules (the first few) and
	// the highest level among them.
	Missed      int            `json:"missed,omitempty"`
	MissedFrom  *time.Time     `json:"missed_from,omitempty"`
	MissedTo    *time.Time     `json:"missed_to,omitempty"`
	MissedRules []OverviewTerm `json:"missed_rules,omitempty"`
	MissedLevel string         `json:"missed_level,omitempty"`
	// Stopped are the detectors turned off in the range and off still, the
	// latest first: their rules check nothing while the others run on.
	Stopped []StoppedDetector `json:"stopped,omitempty"`
	// Deleted are the detectors found gone in the range, the latest first.
	// OpenSearch keeps no trace of them: whoever remembers earlier listings
	// compares this one's with them (server/siem_detectors.go).
	Deleted []DeletedDetector `json:"deleted,omitempty"`
	Listing *DetectorListing  `json:"-"`
}

// StoppedDetector is a detector that was turned off, not one another took the
// place of.
type StoppedDetector struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	At    time.Time `json:"at"`    // turned off, or last changed since
	Rules int       `json:"rules"` // how many it ran
}

// DeletedDetector is a detector that is no longer listed.
type DeletedDetector struct {
	ID     string    `json:"id"`
	Name   string    `json:"name"`
	SeenAt time.Time `json:"seen_at"` // listed last
	At     time.Time `json:"at"`      // first found gone
	Rules  int       `json:"rules"`   // how many it ran
}

// DetectorListing is the log types' detectors as one search listed them.
type DetectorListing struct {
	At       time.Time // just before it was asked
	Types    []string
	Complete bool // none was left out
	// Detectors are the disabled ones too.
	Detectors []ListedDetector
}

type ListedDetector struct {
	ID, Name, LogType string
	Rules             int
	Enabled           bool
	// StoppedAt is when it was turned off; nil when that is not told, or the
	// practice lab's setup replaced it.
	StoppedAt *time.Time
}

// stopped are the detectors someone turned off, the latest first.
func (l *DetectorListing) stopped() []StoppedDetector {
	var out []StoppedDetector
	for _, d := range l.Detectors {
		if d.StoppedAt != nil {
			out = append(out, StoppedDetector{ID: d.ID, Name: d.Name, At: *d.StoppedAt, Rules: d.Rules})
		}
	}
	slices.SortStableFunc(out, func(a, b StoppedDetector) int { return b.At.Compare(a.At) })
	return out
}

// miss fills in what the detectors missed of the matches found by checking
// again between start and end.
func (w *OverviewWatch) miss(again [][]findingAlert, start, end time.Time) {
	if w == nil || w.Since == nil {
		return
	}
	from := w.Since.Add(retroGrace) // a detector starts a little after it is enabled
	rules := overviewTally{}
	for _, rows := range again {
		for _, a := range rows {
			if !a.at.After(from) || a.at.Before(start) || !a.at.Before(end) {
				continue
			}
			w.Missed++
			if at := a.at; w.MissedFrom == nil || at.Before(*w.MissedFrom) {
				w.MissedFrom = &at
			}
			if at := a.at; w.MissedTo == nil || at.After(*w.MissedTo) {
				w.MissedTo = &at
			}
			name, _ := a.doc["rule_name"].(string)
			rules[name]++
			if level, _ := a.doc["severity"].(string); w.MissedLevel == "" || slices.Index(findingLevels, level) > slices.Index(findingLevels, w.MissedLevel) {
				w.MissedLevel = level
			}
		}
	}
	w.MissedRules = rules.top(watchMissedRules)
}

// watch sums the detectors up, with those turned off between start and end;
// nil when they could not be listed.
func (b *ruleBook) watch(start, end time.Time) *OverviewWatch {
	if !b.listed {
		return nil
	}
	w := &OverviewWatch{Detectors: len(b.detectors), Listing: b.listing}
	if b.listing != nil {
		for _, d := range b.listing.stopped() {
			if !d.At.Before(start) && d.At.Before(end) {
				w.Stopped = append(w.Stopped, d)
			}
		}
	}
	var since time.Time
	for _, d := range b.detectors {
		if d.since.IsZero() {
			return w
		}
		if d.since.After(since) {
			since = d.since
		}
	}
	if !since.IsZero() {
		w.Since = &since
	}
	return w
}

// of returns the rules of the log type's detectors, in the detectors' order.
func (b *ruleBook) of(logType string) []RuleDefinition {
	var out []RuleDefinition
	seen := map[string]bool{}
	for _, d := range b.detectors {
		if d.logType != logType {
			continue
		}
		for _, id := range slices.Concat(d.custom, d.packaged) {
			if def, ok := b.defs[id]; ok && !seen[id] {
				seen[id] = true
				out = append(out, def)
			}
		}
	}
	return out
}

// about returns what the authors wrote about the incidents' rules, by title;
// a rule nothing was written about, or whose definition was not read, is left
// out.
func (b *ruleBook) about(incidents []OverviewIncident) map[string]RuleAbout {
	named := map[string]bool{}
	for _, incident := range incidents {
		for _, rule := range incident.Rules {
			named[rule.Rule] = true
		}
	}
	out := map[string]RuleAbout{}
	for _, def := range b.defs {
		if named[def.Title] && (def.Description != "" || len(def.FalsePositives) > 0) {
			out[def.Title] = def.RuleAbout
		}
	}
	return out
}

// readRuleBook reads the enabled detectors of the log types and their rules.
// Reading either may fail or be refused; kept, when given, then stands in for
// the rules the connection's account may not read.
func readRuleBook(ctx context.Context, c Config, auth Credentials, types []string, kept RuleDefinitions) *ruleBook {
	b := &ruleBook{defs: map[string]RuleDefinition{}}
	var err error
	if b.detectors, b.listing, err = searchDetectors(ctx, c, auth, types); err != nil {
		b.note = "탐지기 목록을 읽지 못했습니다: " + err.Error()
		return b
	}
	b.listed = true
	var custom, packaged []string
	add := func(list, ids []string) []string {
		for _, id := range ids {
			if !slices.Contains(list, id) {
				list = append(list, id)
			}
		}
		return list
	}
	for _, d := range b.detectors {
		custom, packaged = add(custom, d.custom), add(packaged, d.packaged)
	}
	for _, set := range []struct {
		ids      []string
		packaged bool
	}{{custom, false}, {packaged, true}} {
		defs, err := searchRules(ctx, c, auth, set.ids, set.packaged)
		if err != nil {
			if defs = keptRules(kept, set.ids); defs == nil {
				b.note = "규칙 정의를 읽지 못했습니다: " + err.Error()
				if errors.Is(err, ErrOpenSearchPermission) {
					b.note = "연결 계정에 규칙 정의를 읽을 권한(cluster:admin/opensearch/securityanalytics/rule/search)이 없습니다"
				}
				clear(b.defs)
				return b
			}
		}
		for _, d := range defs {
			b.defs[d.ID] = d
		}
	}
	return b
}

// keptRules returns the definitions of exactly these rules, or nil when any
// is missing: a detector changed since they were left has other rules now.
func keptRules(kept RuleDefinitions, ids []string) []RuleDefinition {
	if kept == nil {
		return nil
	}
	list, err := kept()
	if err != nil {
		return nil
	}
	out := []RuleDefinition{}
	for _, d := range list {
		if slices.Contains(ids, d.ID) && !slices.ContainsFunc(out, func(o RuleDefinition) bool { return o.ID == d.ID }) {
			out = append(out, d)
		}
	}
	if len(out) < len(ids) {
		return nil
	}
	return out
}

// searchDetectors lists the enabled detectors of the log types, and all of
// them, disabled ones too, as listed.
func searchDetectors(ctx context.Context, c Config, auth Credentials, types []string) ([]ruleDetector, *DetectorListing, error) {
	listing := &DetectorListing{At: time.Now().UTC(), Types: types}
	body, err := json.Marshal(map[string]any{"size": coverageDetectors, "query": map[string]any{"nested": map[string]any{
		"path": "detector", "query": map[string]any{"terms": map[string]any{"detector.detector_type": types}}}}})
	if err != nil {
		return nil, nil, err
	}
	raw, err := openSearchRequest(ctx, c, auth, http.MethodPost, "/_plugins/_security_analytics/detectors/_search", body)
	if err != nil {
		return nil, nil, err
	}
	type ruleRef struct {
		ID string `json:"id"`
	}
	var payload struct {
		TimedOut bool `json:"timed_out"`
		Shards   struct {
			Failed int `json:"failed"`
		} `json:"_shards"`
		Hits *struct {
			Hits []struct {
				ID     string `json:"_id"`
				Source struct {
					Name    string `json:"name"`
					Type    string `json:"detector_type"`
					Enabled bool   `json:"enabled"`
					Since   *int64 `json:"enabled_time"`
					Changed *int64 `json:"last_update_time"`
					Inputs  []struct {
						Input struct {
							Custom   []ruleRef `json:"custom_rules"`
							Packaged []ruleRef `json:"pre_packaged_rules"`
						} `json:"detector_input"`
					} `json:"inputs"`
				} `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if json.Unmarshal(raw, &payload) != nil || payload.Hits == nil {
		return nil, nil, fmt.Errorf("%w: 탐지기 목록 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
	}
	ids := func(refs []ruleRef) (list []string) {
		for _, r := range refs {
			if r.ID != "" {
				list = append(list, r.ID)
			}
		}
		return list
	}
	listing.Complete = !payload.TimedOut && payload.Shards.Failed == 0 && len(payload.Hits.Hits) < coverageDetectors
	var out []ruleDetector
	for _, hit := range payload.Hits.Hits {
		d := ruleDetector{logType: hit.Source.Type}
		for _, in := range hit.Source.Inputs {
			d.custom = append(d.custom, ids(in.Input.Custom)...)
			d.packaged = append(d.packaged, ids(in.Input.Packaged)...)
		}
		item := ListedDetector{ID: hit.ID, Name: hit.Source.Name, LogType: hit.Source.Type, Rules: len(d.custom) + len(d.packaged), Enabled: hit.Source.Enabled}
		// Turning one off clears its enabled_time and counts as a change.
		if at := hit.Source.Changed; !item.Enabled && at != nil && *at > 0 && !strings.HasPrefix(item.Name, retiredDetectorPrefix) {
			t := time.UnixMilli(*at).UTC()
			item.StoppedAt = &t
		}
		listing.Detectors = append(listing.Detectors, item)
		if !item.Enabled {
			continue
		}
		if at := hit.Source.Since; at != nil && *at > 0 {
			d.since = time.UnixMilli(*at).UTC()
			// A rule edited or added since did not run before that.
			if at := hit.Source.Changed; at != nil && *at > d.since.UnixMilli() {
				d.since = time.UnixMilli(*at).UTC()
			}
		}
		out = append(out, d)
	}
	return out, listing, nil
}

// ruleSource is a rule's definition as the rule search returns it.
type ruleSource struct {
	Title       string `json:"title"`
	Level       string `json:"level"`
	Description string `json:"description"`
	Tags        []struct {
		Value string `json:"value"`
	} `json:"tags"`
	FalsePositives []struct {
		Value string `json:"value"`
	} `json:"false_positives"`
	Queries []struct {
		Value string `json:"value"`
	} `json:"queries"`
	Aggregations []json.RawMessage `json:"aggregationQueries"`
}

// searchRules reads the rules' definitions. Only the fields used are asked
// for: a pre-packaged rule is some 2 KB whole, and a detector may enable
// hundreds. Asked for so, the rule comes under "rule" as stored; whole, the
// search lifts it to the top.
func searchRules(ctx context.Context, c Config, auth Credentials, ids []string, packaged bool) ([]RuleDefinition, error) {
	var out []RuleDefinition
	for start := 0; start < len(ids); start += coverageRuleBatch {
		batch := ids[start:min(len(ids), start+coverageRuleBatch)]
		body, err := json.Marshal(map[string]any{"size": len(batch),
			"_source": []string{"rule.title", "rule.level", "rule.tags", "rule.queries.value", "rule.aggregationQueries",
				"rule.description", "rule.false_positives"},
			"query": map[string]any{"ids": map[string]any{"values": batch}}})
		if err != nil {
			return nil, err
		}
		raw, err := openSearchRequest(ctx, c, auth, http.MethodPost,
			fmt.Sprintf("/_plugins/_security_analytics/rules/_search?pre_packaged=%t", packaged), body)
		if err != nil {
			return nil, err
		}
		var payload struct {
			Hits *struct {
				Hits []struct {
					ID     string `json:"_id"`
					Source struct {
						Rule *ruleSource `json:"rule"`
						ruleSource
					} `json:"_source"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if json.Unmarshal(raw, &payload) != nil || payload.Hits == nil {
			return nil, fmt.Errorf("%w: 규칙 목록 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		for _, hit := range payload.Hits.Hits {
			src := hit.Source.ruleSource
			if hit.Source.Rule != nil {
				src = *hit.Source.Rule
			}
			d := RuleDefinition{ID: hit.ID, Title: src.Title, Level: src.Level, Aggregation: len(src.Aggregations) > 0}
			for _, tag := range src.Tags {
				d.Tags = append(d.Tags, tag.Value)
			}
			d.Description = strings.TrimSpace(src.Description)
			for _, fp := range src.FalsePositives {
				if fp.Value = strings.TrimSpace(fp.Value); fp.Value != "" {
					d.FalsePositives = append(d.FalsePositives, fp.Value)
				}
			}
			if len(src.Queries) > 0 {
				d.Query = src.Queries[0].Value
			}
			out = append(out, d)
		}
	}
	return out, nil
}
