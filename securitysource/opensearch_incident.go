package securitysource

import (
	"cmp"
	"slices"
	"time"
)

// Incidents. The triage queue holds one rule's matches from one source
// address and the attacker list one address over the whole range; neither
// says what one visit did. An incident is an address's detections with no
// pause of IncidentGap or longer between them: what it tried in that sitting,
// in order, and how it was answered. ARTEX's own diagnosis requests are left
// out. The app keeps each incident's review and joins it here.

const (
	// IncidentGap is the silence that ends an incident: a detection from the
	// same address after it starts another.
	IncidentGap = time.Hour
	// incidentChainWindow is how long before a suspected success the
	// reconnaissance may have come for the two to read as one attack.
	incidentChainWindow = 30 * time.Minute
	overviewIncidents   = 100 // incidents listed, those that need a look first
	incidentPaths       = 5
)

// IncidentChain is reconnaissance, an attack attempt and an attempt answered
// 2xx, in that order and within incidentChainWindow.
type IncidentChain struct {
	Recon   time.Time `json:"recon"`
	Attempt time.Time `json:"attempt"`
	Success time.Time `json:"success"`
}

// IncidentRule is one detection rule's matches in an incident.
type IncidentRule struct {
	Rule  string    `json:"rule"`
	Level string    `json:"level"`
	Stage string    `json:"stage"` // the furthest its matches got
	Count int       `json:"count"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	// Success is when an attempt it matched was first answered 2xx.
	Success  *time.Time       `json:"success,omitempty"`
	Outcomes OverviewOutcomes `json:"outcomes"`
}

// IncidentReview is an analyst's review of an incident, kept by the app: a
// status and verdict as for the triage queue. It covers the incident from
// StartedAt through ReviewedThrough, the latest detection the analyst saw.
type IncidentReview struct {
	StartedAt time.Time `json:"started_at"`
	DetectionTriage
}

// OverviewIncident is one incident in the range.
type OverviewIncident struct {
	SourceIP string    `json:"source_ip"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	// Cut: it starts so soon after the range does that it may have begun
	// before it. Ongoing: it ended so recently that it may go on.
	Cut     bool `json:"cut,omitempty"`
	Ongoing bool `json:"ongoing,omitempty"`
	Count   int  `json:"count"` // detections
	// The furthest stage, its most severe detection's level, and when each
	// stage was first seen.
	Stage    string           `json:"stage"`
	Level    string           `json:"level"`
	Recon    *time.Time       `json:"recon,omitempty"`
	Attempt  *time.Time       `json:"attempt,omitempty"`
	Success  *time.Time       `json:"success,omitempty"`
	Outcomes OverviewOutcomes `json:"outcomes"`
	// Risk scores its detections and successes as for an address (see
	// opensearch_risk.go); anomalies have no time to place them by.
	Risk  OverviewRisk   `json:"risk"`
	Chain *IncidentChain `json:"chain,omitempty"`
	Rules []IncidentRule `json:"rules"` // in the order they first matched
	Paths []OverviewTerm `json:"paths"`
	// Target is the asset most of its requests went to; a hunt is scoped to
	// one. Empty when the documents name none.
	Target string `json:"target,omitempty"`
	// State is as for a triage group; New counts the detections after the
	// review.
	State  string          `json:"state"`
	New    int             `json:"new,omitempty"`
	Review *IncidentReview `json:"review,omitempty"`
	// ByGroups: nobody reviewed the incident itself, but every rule's group
	// in the triage queue was closed after it.
	ByGroups bool `json:"by_groups,omitempty"`

	times []time.Time // of its detections, in order
}

// SameIncident reports whether two spans of one address's detections belong
// to one incident: no IncidentGap between them.
func SameIncident(aStart, aEnd, bStart, bEnd time.Time) bool {
	return aStart.Sub(bEnd) < IncidentGap && bStart.Sub(aEnd) < IncidentGap
}

// ApplyReviews sets the incident's state from its address's reviews: the
// latest saved that is about this incident, or else its rules' groups in the
// triage queue when all of them were closed after it. A group another
// incident's review closed says nothing about this one, which nobody looked at.
func (i *OverviewIncident) ApplyReviews(reviews []IncidentReview, group func(rule string) *DetectionTriage) {
	i.State, i.New, i.Review, i.ByGroups = TriageStateNew, 0, nil, false
	for _, r := range reviews {
		if SameIncident(i.Start, i.End, r.StartedAt, r.ReviewedThrough) && (i.Review == nil || r.UpdatedAt.After(i.Review.UpdatedAt)) {
			i.Review = &r
		}
	}
	if i.Review == nil {
		i.applyGroups(reviews, group)
		return
	}
	if i.Review.Status == TriageOpen {
		return
	}
	for _, t := range i.times {
		if t.After(i.Review.ReviewedThrough) {
			i.New++
		}
	}
	switch {
	case i.Review.Status == TriageInProgress:
		i.State = TriageStateInProgress
	case i.New > 0:
		i.State = TriageStateReopened
	default:
		i.State = TriageStateClosed
	}
}

func (i *OverviewIncident) applyGroups(others []IncidentReview, group func(rule string) *DetectionTriage) {
	if group == nil || len(i.Rules) == 0 {
		return
	}
	review := IncidentReview{StartedAt: i.Start, DetectionTriage: DetectionTriage{Status: TriageClosed, ReviewedThrough: i.End}}
	for n, rule := range i.Rules {
		t := group(rule.Rule)
		if t == nil || t.Status != TriageClosed || rule.Last.After(t.ReviewedThrough) ||
			slices.ContainsFunc(others, func(r IncidentReview) bool {
				return !t.ReviewedThrough.Before(r.StartedAt) && !t.ReviewedThrough.After(r.ReviewedThrough)
			}) {
			return
		}
		// The groups' common verdict; none when they differ.
		if n == 0 {
			review.Verdict = t.Verdict
		} else if review.Verdict != t.Verdict {
			review.Verdict = ""
		}
		if t.UpdatedAt.After(review.UpdatedAt) {
			review.UpdatedAt = t.UpdatedAt
		}
	}
	i.State, i.Review, i.ByGroups = TriageStateClosed, &review, true
}

// SortIncidents puts the incidents in the order to look at them: closed ones
// last, then a whole chain, the furthest stage, the highest risk, the most
// severe and the latest first.
func SortIncidents(list []OverviewIncident) {
	slices.SortStableFunc(list, func(a, b OverviewIncident) int {
		return cmp.Or(cmp.Compare(boolRank(a.State == TriageStateClosed), boolRank(b.State == TriageStateClosed)),
			cmp.Compare(boolRank(a.Chain == nil), boolRank(b.Chain == nil)),
			cmp.Compare(slices.Index(attackStages, a.Stage), slices.Index(attackStages, b.Stage)),
			cmp.Compare(b.Risk.Score, a.Risk.Score),
			cmp.Compare(slices.Index(findingLevels, b.Level), slices.Index(findingLevels, a.Level)),
			b.End.Compare(a.End), cmp.Compare(a.SourceIP, b.SourceIP))
	})
}

// incidents splits each source address's detections, ARTEX's own left out,
// where it paused for IncidentGap. start and end are the range's.
func (o *outcomeRecords) incidents(start, end time.Time) (list []OverviewIncident, total int) {
	by := map[string][]*outcomeRecord{}
	for _, r := range o.list {
		if r.sourceIP != "" && r.origin != OriginARTEX {
			by[r.sourceIP] = append(by[r.sourceIP], r)
		}
	}
	list = []OverviewIncident{}
	for ip, records := range by {
		slices.SortStableFunc(records, func(a, b *outcomeRecord) int { return a.at.Compare(b.at) })
		from := 0
		for n := range records {
			if n+1 == len(records) || records[n+1].at.Sub(records[n].at) >= IncidentGap {
				list = append(list, newIncident(ip, records[from:n+1], start, end))
				from = n + 1
			}
		}
	}
	SortIncidents(list)
	return list[:min(len(list), overviewIncidents)], len(list)
}

// newIncident sums up one incident's detections, given in time order.
func newIncident(ip string, records []*outcomeRecord, start, end time.Time) OverviewIncident {
	first, last := records[0].at, records[len(records)-1].at
	out := OverviewIncident{SourceIP: ip, Start: first, End: last, Cut: first.Sub(start) < IncidentGap, Ongoing: end.Sub(last) < IncidentGap,
		Count: len(records), Stage: StageRecon, Rules: []IncidentRule{}, State: TriageStateNew, Chain: incidentChain(records)}
	once := func(dst **time.Time, at time.Time) {
		if *dst == nil {
			*dst = &at
		}
	}
	var risk riskTally
	paths, targets := overviewTally{}, overviewTally{}
	rules := map[string]int{} // each rule's place in out.Rules
	for _, r := range records {
		out.times = append(out.times, r.at)
		out.Outcomes.add(r)
		risk.rule(r.rule, r.level)
		risk.success, risk.large = risk.success || r.success, risk.large || r.large
		if r.path != "" {
			paths[r.path]++
		}
		if r.target != "" {
			targets[r.target]++
		}
		if slices.Index(findingLevels, r.level) > slices.Index(findingLevels, out.Level) {
			out.Level = r.level
		}
		n, ok := rules[r.rule]
		if !ok {
			n = len(out.Rules)
			rules[r.rule] = n
			out.Rules = append(out.Rules, IncidentRule{Rule: r.rule, Level: r.level, Stage: StageRecon, First: r.at})
		}
		rule := &out.Rules[n]
		rule.Count++
		rule.Last = r.at
		rule.Outcomes.add(r)
		if slices.Index(findingLevels, r.level) > slices.Index(findingLevels, rule.Level) {
			rule.Level = r.level
		}
		switch {
		case r.success:
			once(&out.Attempt, r.at)
			once(&out.Success, r.at)
			once(&rule.Success, r.at)
			rule.Stage, out.Stage = StageSuccess, StageSuccess
		case r.recon:
			once(&out.Recon, r.at)
		default:
			once(&out.Attempt, r.at)
			if rule.Stage == StageRecon {
				rule.Stage = StageAttempt
			}
			if out.Stage == StageRecon {
				out.Stage = StageAttempt
			}
		}
	}
	out.Risk = risk.risk()
	out.Paths = paths.top(incidentPaths)
	if top := targets.top(1); len(top) > 0 {
		out.Target = top[0].Key
	}
	return out
}

// incidentChain finds the first suspected success that reconnaissance came
// before within incidentChainWindow, in records given in time order. A rule
// for scanners and one for attacks may match the same request, so the
// reconnaissance has to be earlier, not merely as early.
func incidentChain(records []*outcomeRecord) *IncidentChain {
	from := 0
	for _, s := range records {
		if !s.success {
			continue
		}
		for s.at.Sub(records[from].at) > incidentChainWindow {
			from++
		}
		recon := slices.IndexFunc(records[from:], func(r *outcomeRecord) bool { return r.recon || !r.at.Before(s.at) })
		if recon < 0 || !records[from+recon].at.Before(s.at) {
			continue
		}
		start := records[from+recon].at
		attempt := slices.IndexFunc(records, func(r *outcomeRecord) bool { return !r.recon && !r.at.Before(start) })
		return &IncidentChain{Recon: start, Attempt: records[attempt].at, Success: s.at}
	}
	return nil
}
