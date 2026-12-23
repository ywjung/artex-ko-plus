package securitysource

import (
	"cmp"
	"slices"
	"time"
)

// Triage groups the overview's detections the way an analyst reviews them:
// one rule's matches from one source address. The app keeps each group's
// review (status, verdict, note) and joins it here; a group closed up to some
// time opens again when the rule matches that source after it.

// Triage statuses an analyst sets, and the verdicts a closed group carries.
const (
	TriageOpen       = "open"
	TriageInProgress = "in_progress"
	TriageClosed     = "closed"
)

var (
	TriageStatuses = []string{TriageOpen, TriageInProgress, TriageClosed}
	TriageVerdicts = []string{"true_positive", "false_positive", "benign", "test"}
)

// A group's state in the queue: what the analyst set, unless the rule matched
// again after a close (reopened), or every match was ARTEX's own diagnosis and
// nobody reviewed it (artex).
const (
	TriageStateNew        = "new"
	TriageStateInProgress = "in_progress"
	TriageStateClosed     = "closed"
	TriageStateReopened   = "reopened"
	TriageStateARTEX      = "artex"
)

// overviewTriageGroups is how many groups the overview returns: the most
// severe, then the latest.
const overviewTriageGroups = 300

// DetectionTriage is an analyst's review of one group, kept by the app.
// ReviewedThrough is the latest match the analyst saw when saving it.
type DetectionTriage struct {
	Status          string    `json:"status"`
	Verdict         string    `json:"verdict,omitempty"`
	Note            string    `json:"note,omitempty"`
	ReviewedThrough time.Time `json:"reviewed_through"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// OverviewDetectionGroup is one rule's matches from one source address in
// the range; SourceIP is empty for documents without one.
type OverviewDetectionGroup struct {
	Rule       string         `json:"rule"`
	Level      string         `json:"level"`
	SourceIP   string         `json:"source_ip"`
	Count      int            `json:"count"`
	First      time.Time      `json:"first"`
	Last       time.Time      `json:"last"`
	Artex      int            `json:"artex,omitempty"`
	Unverified int            `json:"unverified,omitempty"`
	Retro      int            `json:"retro,omitempty"` // found by checking the stored logs again
	Paths      []OverviewTerm `json:"paths,omitempty"`
	State      string         `json:"state"`
	// New counts the matches after the review's ReviewedThrough: what
	// reopened a closed group, or arrived while it was in progress.
	New    int              `json:"new,omitempty"`
	Triage *DetectionTriage `json:"triage,omitempty"`
	// Outcomes count how its requests were answered; a group with a
	// suspected success comes first within its state.
	Outcomes OverviewOutcomes `json:"outcomes"`

	times []time.Time
}

// TriageKey is how the app stores a group's review.
func (g *OverviewDetectionGroup) TriageKey() (rule, sourceIP string) { return g.Rule, g.SourceIP }

// CountAfter counts the group's matches later than at.
func (g *OverviewDetectionGroup) CountAfter(at time.Time) int {
	n := 0
	for _, t := range g.times {
		if t.After(at) {
			n++
		}
	}
	return n
}

// ApplyTriage sets the group's state from its review; nil means none.
func (g *OverviewDetectionGroup) ApplyTriage(t *DetectionTriage) {
	g.Triage, g.New = t, 0
	switch {
	case t == nil || t.Status == TriageOpen:
		g.State = TriageStateNew
		if t == nil && g.Artex > 0 && g.Artex >= g.Count {
			g.State = TriageStateARTEX
		}
	case t.Status == TriageInProgress:
		g.State, g.New = TriageStateInProgress, g.CountAfter(t.ReviewedThrough)
	default:
		g.State = TriageStateClosed
		if g.New = g.CountAfter(t.ReviewedThrough); g.New > 0 {
			g.State = TriageStateReopened
		}
	}
}

// triageStateRank orders the queue: what needs a look first.
var triageStateRank = map[string]int{TriageStateReopened: 0, TriageStateNew: 1, TriageStateInProgress: 2,
	TriageStateClosed: 3, TriageStateARTEX: 4}

// SortTriageGroups puts the groups in queue order: state, then the most
// severe, then the latest.
func SortTriageGroups(groups []OverviewDetectionGroup) {
	slices.SortStableFunc(groups, func(a, b OverviewDetectionGroup) int {
		return cmp.Or(cmp.Compare(triageStateRank[a.State], triageStateRank[b.State]), compareGroups(a, b))
	})
}

func compareGroups(a, b OverviewDetectionGroup) int {
	return cmp.Or(cmp.Compare(boolRank(a.Outcomes.Success == 0), boolRank(b.Outcomes.Success == 0)),
		cmp.Compare(slices.Index(findingLevels, b.Level), slices.Index(findingLevels, a.Level)),
		b.Last.Compare(a.Last), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.SourceIP, b.SourceIP))
}

// triageGroups collects the groups while the overview reads the findings.
type triageGroups map[[2]string]*triageGroup

type triageGroup struct {
	OverviewDetectionGroup
	paths overviewTally
}

func (t triageGroups) add(rule, level, sourceIP, path string, at time.Time, origin string, retro bool) {
	key := [2]string{rule, sourceIP}
	g := t[key]
	if g == nil {
		g = &triageGroup{OverviewDetectionGroup: OverviewDetectionGroup{Rule: rule, Level: level, SourceIP: sourceIP,
			First: at, Last: at}, paths: overviewTally{}}
		t[key] = g
	}
	g.Count++
	g.times = append(g.times, at)
	if at.Before(g.First) {
		g.First = at
	}
	if at.After(g.Last) {
		g.Last = at
	}
	// A rule has one level; a group keeps the most severe should two rules
	// share a name.
	if slices.Index(findingLevels, level) > slices.Index(findingLevels, g.Level) {
		g.Level = level
	}
	if path != "" {
		g.paths[path]++
	}
	if retro {
		g.Retro++
	}
	switch origin {
	case OriginARTEX:
		g.Artex++
	case OriginUnverified:
		g.Unverified++
	}
}

// list returns the groups, unreviewed, in queue order and cut to the limit.
func (t triageGroups) list() (out []OverviewDetectionGroup, truncated bool) {
	out = make([]OverviewDetectionGroup, 0, len(t))
	for _, g := range t {
		g.Paths = g.paths.top(3)
		g.ApplyTriage(nil)
		out = append(out, g.OverviewDetectionGroup)
	}
	slices.SortFunc(out, compareGroups)
	if len(out) > overviewTriageGroups {
		out, truncated = out[:overviewTriageGroups], true
	}
	SortTriageGroups(out)
	return out, truncated
}
