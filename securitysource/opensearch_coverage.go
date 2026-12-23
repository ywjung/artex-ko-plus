package securitysource

import (
	"cmp"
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

// overviewCoverage places the rules by technique. When the detectors or the
// rules could not be read, the rules that matched are placed all the same,
// and Note says what is missing.
func overviewCoverage(book *ruleBook, fired map[string]*firedRule) *OverviewCoverage {
	out := &OverviewCoverage{Detectors: len(book.detectors), Read: book.note == "", Techniques: []CoverageTechnique{}, Untagged: []CoverageRule{}}
	if !out.Read {
		out.Note = book.note + ". 이 기간에 걸린 규칙만 넣었습니다"
	}
	rules := map[string]*firedRule{}
	for id, d := range book.defs {
		rules[id] = &firedRule{CoverageRule: CoverageRule{ID: id, Name: d.Title, Level: d.Level}, tags: d.Tags}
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
