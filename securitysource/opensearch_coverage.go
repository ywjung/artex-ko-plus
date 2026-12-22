package securitysource

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// MITRE ATT&CK coverage, and how far each technique is proven. A rule that
// exists says the technique could be detected; a rule that matched in the
// range says the logs reach it; a rule that ARTEX's own attack set off says
// it detects that attack end to end. Commercial SIEMs show the first; the
// last is what a purple team adds.

// Coverage statuses of a technique, strongest first.
const (
	CoverageValidated = "validated" // ARTEX's own diagnosis set off one of its rules in the range
	CoverageDetected  = "detected"  // one of its rules matched in the range
	CoverageRuleOnly  = "rule"      // it has rules, none matched in the range
)

const (
	coverageDetectors = 50  // detectors read
	coverageRuleBatch = 500 // rule ids asked per search
)

// CoverageRule is one detection rule and what it did in the range.
type CoverageRule struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Level string `json:"level,omitempty"`
	Count int    `json:"count,omitempty"` // matches in the range
	Artex int    `json:"artex,omitempty"` // of them, ARTEX's own diagnosis requests
}

// CoverageTechnique is one ATT&CK technique the rules name.
type CoverageTechnique struct {
	ID      string         `json:"id"`      // T1190, T1595.002
	Tactics []string       `json:"tactics"` // as its rules tag them, in ATT&CK order
	Status  string         `json:"status"`
	Rules   []CoverageRule `json:"rules"`
}

// OverviewCoverage is the rules of the enabled detectors of the findings
// streams' log types, by technique.
type OverviewCoverage struct {
	Detectors int `json:"detectors"` // enabled detectors read
	Rules     int `json:"rules"`     // their rules, and other rules that matched in the range
	// Read reports whether the rules' definitions were read. Without them,
	// only the rules that matched in the range, whose tags the findings
	// carry, are placed; Note says why.
	Read       bool                `json:"read"`
	Note       string              `json:"note,omitempty"`
	Techniques []CoverageTechnique `json:"techniques"`
	// Untagged are the rules that name no technique.
	Untagged []CoverageRule `json:"untagged"`
}

// firedRule is a rule as the findings in the range show it.
type firedRule struct {
	CoverageRule
	tags []string
}

// coverageFired records one matched request of a rule.
func coverageFired(fired map[string]*firedRule, id, name, level string, tags []string, artex bool) {
	if id == "" {
		return
	}
	r := fired[id]
	if r == nil {
		r = &firedRule{CoverageRule: CoverageRule{ID: id, Name: name, Level: level}, tags: tags}
		fired[id] = r
	}
	r.Count++
	if artex {
		r.Artex++
	}
}

// overviewCoverage places the rules by technique. Reading the detectors or
// the rules may fail or be refused: the rules that matched are placed all
// the same, and Note says what is missing.
func overviewCoverage(ctx context.Context, c Config, auth Credentials, types []string, fired map[string]*firedRule) *OverviewCoverage {
	out := &OverviewCoverage{Techniques: []CoverageTechnique{}, Untagged: []CoverageRule{}}
	rules := map[string]*firedRule{}
	custom, packaged, detectors, err := coverageDetectorRules(ctx, c, auth, types)
	out.Detectors = detectors
	if err != nil {
		out.Note = "탐지기 목록을 읽지 못해 이 기간에 걸린 규칙만 넣었습니다: " + err.Error()
	} else {
		out.Read = true
		for _, set := range []struct {
			ids      []string
			packaged bool
		}{{custom, false}, {packaged, true}} {
			defs, err := coverageRuleDefs(ctx, c, auth, set.ids, set.packaged)
			if err != nil {
				out.Read = false
				out.Note = "규칙 정의를 읽지 못해 이 기간에 걸린 규칙만 넣었습니다: " + err.Error()
				if errors.Is(err, ErrOpenSearchPermission) {
					out.Note = "연결 계정에 규칙 정의를 읽을 권한(cluster:admin/opensearch/securityanalytics/rule/search)이 없어 이 기간에 걸린 규칙만 넣었습니다"
				}
				break
			}
			for _, d := range defs {
				rules[d.ID] = d
			}
		}
		if !out.Read {
			clear(rules)
		}
	}
	for id, f := range fired {
		if r := rules[id]; r != nil {
			r.Count, r.Artex = f.Count, f.Artex
			continue
		}
		copied := *f
		rules[id] = &copied
	}
	out.Rules = len(rules)

	by := map[string]*CoverageTechnique{}
	for _, r := range rules {
		var techniques, tactics []string
		for _, tag := range r.tags {
			tag = strings.ToLower(tag)
			if m := overviewTechnique.FindStringSubmatch(tag); m != nil {
				techniques = append(techniques, strings.ToUpper(m[1]))
			} else if tactic, ok := strings.CutPrefix(tag, "attack."); ok && slices.Contains(overviewTactics, tactic) {
				tactics = append(tactics, tactic)
			}
		}
		if len(techniques) == 0 {
			out.Untagged = append(out.Untagged, r.CoverageRule)
			continue
		}
		for _, id := range techniques {
			t := by[id]
			if t == nil {
				t = &CoverageTechnique{ID: id, Tactics: []string{}}
				by[id] = t
			}
			for _, tactic := range tactics {
				if !slices.Contains(t.Tactics, tactic) {
					t.Tactics = append(t.Tactics, tactic)
				}
			}
			t.Rules = append(t.Rules, r.CoverageRule)
		}
	}
	compareRules := func(a, b CoverageRule) int {
		return cmp.Or(cmp.Compare(b.Artex, a.Artex), cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	}
	for _, t := range by {
		slices.SortFunc(t.Tactics, func(a, b string) int {
			return cmp.Compare(slices.Index(overviewTactics, a), slices.Index(overviewTactics, b))
		})
		slices.SortFunc(t.Rules, compareRules)
		t.Status = CoverageRuleOnly
		for _, r := range t.Rules {
			switch {
			case r.Artex > 0:
				t.Status = CoverageValidated
			case r.Count > 0 && t.Status == CoverageRuleOnly:
				t.Status = CoverageDetected
			}
		}
		out.Techniques = append(out.Techniques, *t)
	}
	// In ATT&CK order: by first tactic (untagged ones last), then ID.
	first := func(t CoverageTechnique) int {
		if len(t.Tactics) == 0 {
			return len(overviewTactics)
		}
		return slices.Index(overviewTactics, t.Tactics[0])
	}
	slices.SortFunc(out.Techniques, func(a, b CoverageTechnique) int {
		return cmp.Or(cmp.Compare(first(a), first(b)), cmp.Compare(a.ID, b.ID))
	})
	slices.SortFunc(out.Untagged, compareRules)
	return out
}

// coverageDetectorRules lists the rule ids of the enabled detectors of the
// log types, custom and pre-packaged apart.
func coverageDetectorRules(ctx context.Context, c Config, auth Credentials, types []string) (custom, packaged []string, detectors int, err error) {
	body, err := json.Marshal(map[string]any{"size": coverageDetectors, "query": map[string]any{"nested": map[string]any{
		"path": "detector", "query": map[string]any{"terms": map[string]any{"detector.detector_type": types}}}}})
	if err != nil {
		return nil, nil, 0, err
	}
	raw, err := openSearchRequest(ctx, c, auth, http.MethodPost, "/_plugins/_security_analytics/detectors/_search", body)
	if err != nil {
		return nil, nil, 0, err
	}
	type ruleRef struct {
		ID string `json:"id"`
	}
	var payload struct {
		Hits *struct {
			Hits []struct {
				Source struct {
					Enabled bool `json:"enabled"`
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
		return nil, nil, 0, fmt.Errorf("%w: 탐지기 목록 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
	}
	add := func(list []string, refs []ruleRef) []string {
		for _, r := range refs {
			if r.ID != "" && !slices.Contains(list, r.ID) {
				list = append(list, r.ID)
			}
		}
		return list
	}
	for _, hit := range payload.Hits.Hits {
		if !hit.Source.Enabled {
			continue
		}
		detectors++
		for _, in := range hit.Source.Inputs {
			custom = add(custom, in.Input.Custom)
			packaged = add(packaged, in.Input.Packaged)
		}
	}
	return custom, packaged, detectors, nil
}

// coverageRuleSource is a rule's definition as the rule search returns it.
type coverageRuleSource struct {
	Title string `json:"title"`
	Level string `json:"level"`
	Tags  []struct {
		Value string `json:"value"`
	} `json:"tags"`
}

// coverageRuleDefs reads the rules' titles, levels and tags. Only those
// fields are asked for: a pre-packaged rule is some 2 KB whole, and a
// detector may enable hundreds. Asked for so, the rule comes under "rule"
// as stored; whole, the search lifts it to the top.
func coverageRuleDefs(ctx context.Context, c Config, auth Credentials, ids []string, packaged bool) ([]*firedRule, error) {
	var out []*firedRule
	for start := 0; start < len(ids); start += coverageRuleBatch {
		batch := ids[start:min(len(ids), start+coverageRuleBatch)]
		body, err := json.Marshal(map[string]any{"size": len(batch), "_source": []string{"rule.title", "rule.level", "rule.tags"},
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
						Rule *coverageRuleSource `json:"rule"`
						coverageRuleSource
					} `json:"_source"`
				} `json:"hits"`
			} `json:"hits"`
		}
		if json.Unmarshal(raw, &payload) != nil || payload.Hits == nil {
			return nil, fmt.Errorf("%w: 규칙 목록 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		for _, hit := range payload.Hits.Hits {
			src := hit.Source.coverageRuleSource
			if hit.Source.Rule != nil {
				src = *hit.Source.Rule
			}
			r := &firedRule{CoverageRule: CoverageRule{ID: hit.ID, Name: src.Title, Level: src.Level}}
			for _, tag := range src.Tags {
				r.tags = append(r.tags, tag.Value)
			}
			out = append(out, r)
		}
	}
	return out, nil
}
