package securitysource

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Attempt or success. A detection says a request looked like an attack; the
// response says what came of it. A request refused (4xx) or blocked did not
// work; one answered 2xx may have, the more so when the answer is far larger
// than that path's usual one (a dump rather than a page). Per source address
// the detections then read as a sequence: reconnaissance, attack attempts,
// and attempts that were answered.

// Response classes of a matched request.
const (
	OutcomeOK       = "ok"       // 2xx
	OutcomeBlocked  = "blocked"  // the action field says something stopped it
	OutcomeRejected = "rejected" // 4xx
	OutcomeError    = "error"    // 5xx
	OutcomeOther    = "other"    // no status, 1xx or 3xx
)

// Attack stages of a source address, furthest first.
const (
	StageSuccess = "success" // an attack attempt was answered 2xx
	StageAttempt = "attempt" // attack attempts, none answered 2xx
	StageRecon   = "recon"   // only reconnaissance
)

var attackStages = []string{StageSuccess, StageAttempt, StageRecon}

const (
	// A 2xx answer this many times the path's median, and this many bytes
	// over it, is large.
	outcomeLargeRatio = 2
	outcomeLargeBytes = 1024
	outcomeSizePaths  = 20 // paths whose usual size is looked up
	overviewAttackers = 20 // source addresses listed, the riskiest
	attackerRules     = 5  // rules named per source address
)

// outcomeBlockActions are action values that mean the request was stopped.
var outcomeBlockActions = []string{"block", "blocked", "deny", "denied", "drop", "dropped", "reject", "rejected"}

// Response size fields: what the practice proxy writes, then ECS names.
var outcomeSizeFields = []string{"response_bytes", "http.response.body.bytes", "http.response.bytes", "bytes"}

// OverviewOutcomes counts how matched requests were answered.
type OverviewOutcomes struct {
	OK       int `json:"ok,omitempty"`
	Blocked  int `json:"blocked,omitempty"`
	Rejected int `json:"rejected,omitempty"`
	Error    int `json:"error,omitempty"`
	Other    int `json:"other,omitempty"`
	// Success counts the 2xx answers to attack attempts (not
	// reconnaissance) of medium level or above: the attack may have worked.
	// Large counts those answered far larger than the path usually is.
	Success int `json:"success,omitempty"`
	Large   int `json:"large,omitempty"`
}

func (o *OverviewOutcomes) add(r *outcomeRecord) {
	switch r.outcome {
	case OutcomeOK:
		o.OK++
	case OutcomeBlocked:
		o.Blocked++
	case OutcomeRejected:
		o.Rejected++
	case OutcomeError:
		o.Error++
	default:
		o.Other++
	}
	if r.success {
		o.Success++
	}
	if r.large {
		o.Large++
	}
}

// BlockAction reports whether an action field value says something stopped
// the request.
func BlockAction(action string) bool {
	return slices.Contains(outcomeBlockActions, strings.ToLower(strings.TrimSpace(action)))
}

// requestOutcome classes a response by the action field, then the status.
func requestOutcome(status, action string) string {
	if BlockAction(action) {
		return OutcomeBlocked
	}
	code, err := strconv.Atoi(strings.TrimSpace(status))
	switch {
	case err != nil:
		return OutcomeOther
	case code >= 200 && code < 300:
		return OutcomeOK
	case code >= 400 && code < 500:
		return OutcomeRejected
	case code >= 500 && code < 600:
		return OutcomeError
	default:
		return OutcomeOther
	}
}

// OverviewAttacker is how far one source address got in the range.
type OverviewAttacker struct {
	SourceIP string `json:"source_ip"`
	Stage    string `json:"stage"`
	Level    string `json:"level,omitempty"` // its most severe detection's
	// When each stage was first seen. A stage seen only in the anomalies,
	// which have no time of their own, has none.
	Recon      *time.Time       `json:"recon,omitempty"`
	Attempt    *time.Time       `json:"attempt,omitempty"`
	Success    *time.Time       `json:"success,omitempty"`
	Last       *time.Time       `json:"last,omitempty"`
	Detections int              `json:"detections"`
	Outcomes   OverviewOutcomes `json:"outcomes"`
	Rules      []OverviewTerm   `json:"rules"`
	// Anomaly kinds that name it (see opensearch_anomaly.go).
	Anomalies []string `json:"anomalies,omitempty"`
	// SignIns are the accounts it got into after guessing.
	SignIns []SignIn `json:"sign_ins,omitempty"`
	// Of Detections, those ARTEX's own diagnosis sent.
	Artex int `json:"artex,omitempty"`
	// Risk is how much it all calls for a look (see opensearch_risk.go).
	Risk OverviewRisk `json:"risk"`
}

// ARTEXOnly reports an address whose every detection ARTEX's own diagnosis
// sent and that no other anomaly names.
func (a OverviewAttacker) ARTEXOnly() bool {
	return a.Artex > 0 && a.Artex >= a.Detections && len(a.Anomalies) == 0
}

// outcomeRecord is one matched request, kept until the path sizes are known.
type outcomeRecord struct {
	rule, level, sourceIP, path, target, origin string
	account, status, docID                      string
	at                                          time.Time
	recon, retro                                bool
	outcome                                     string
	size                                        int64 // -1 when the document has none
	success, large                              bool
	// signIn is set on the one kind of record no rule matched: a sign-in that
	// ended a password attack (see opensearch_signin.go). It has no rule.
	signIn *SignIn
}

// outcomeRecords collects the matched requests while the overview reads the
// findings, and the names of the fields their documents answered with.
type outcomeRecords struct {
	list                   []*outcomeRecord
	statusField, sizeField string
}

// add classes one matched request from its document.
func (o *outcomeRecords) add(doc map[string]any, f OverviewFields, rule, level, sourceIP, path, origin string, at time.Time, recon bool) *outcomeRecord {
	status := ""
	for _, name := range append([]string{f.Status}, overviewFieldCandidates.status...) {
		if status = overviewText(doc, name); status != "" {
			if o.statusField == "" {
				o.statusField = strings.TrimSuffix(name, ".keyword")
			}
			break
		}
	}
	r := &outcomeRecord{rule: rule, level: level, sourceIP: sourceIP, path: path, origin: origin, at: at, recon: recon,
		account: overviewText(doc, f.User), status: status,
		outcome: requestOutcome(status, overviewText(doc, f.Action)), size: -1}
	for _, name := range outcomeSizeFields {
		if n, err := strconv.ParseInt(overviewText(doc, name), 10, 64); err == nil && n >= 0 {
			r.size = n
			if o.sizeField == "" {
				o.sizeField = name
			}
			break
		}
	}
	for _, name := range append([]string{f.Target}, overviewFieldCandidates.target...) {
		if r.target = overviewText(doc, name); r.target != "" {
			break
		}
	}
	r.success = r.outcome == OutcomeOK && !recon && slices.Index(findingLevels, level) >= slices.Index(findingLevels, "medium")
	o.list = append(o.list, r)
	return r
}

// successPaths are the paths of the successes with a size, most first.
func (o *outcomeRecords) successPaths() []string {
	paths := overviewTally{}
	for _, r := range o.list {
		if r.success && r.size >= 0 && r.path != "" {
			paths[r.path]++
		}
	}
	top := paths.top(outcomeSizePaths)
	out := make([]string, len(top))
	for i, t := range top {
		out[i] = t.Key
	}
	return out
}

// markLarge flags the successes answered far larger than their path's
// median 2xx answer.
func (o *outcomeRecords) markLarge(medians map[string]float64) {
	for _, r := range o.list {
		median, ok := medians[r.path]
		if !r.success || r.size < 0 || !ok {
			continue
		}
		r.large = float64(r.size) >= outcomeLargeRatio*median && float64(r.size)-median >= outcomeLargeBytes
	}
}

// overviewPathSizes is the median size of each path's 2xx answers in the
// range, from the indexes the findings streams name. An index that has two
// medians for one path (two streams) keeps the larger, so that less is
// called large.
func overviewPathSizes(ctx context.Context, c Config, auth Credentials, plans []openSearchFindingsPlan, out *Overview,
	pathField, statusField, sizeField string, paths []string) (map[string]float64, error) {
	medians := map[string]float64{}
	searched := map[[2]string]bool{}
	for _, plan := range plans {
		key := [2]string{plan.Index, plan.Dataset}
		if searched[key] {
			continue
		}
		searched[key] = true
		filter := []any{openSearchRange(c.TimestampField, out.Start, out.End),
			map[string]any{"range": map[string]any{statusField: map[string]any{"gte": 200, "lt": 300}}}}
		if plan.Dataset != "" {
			filter = append(filter, map[string]any{"term": map[string]any{c.SourcetypeField: plan.Dataset}})
		}
		body, err := json.Marshal(map[string]any{
			"size": 0, "track_total_hits": false, "timeout": openSearchSearchTimeout,
			"query": map[string]any{"bool": map[string]any{"filter": filter}},
			"aggs": map[string]any{"paths": map[string]any{
				"terms": map[string]any{"field": pathField, "include": paths, "size": len(paths)},
				"aggs":  map[string]any{"size": map[string]any{"percentiles": map[string]any{"field": sizeField, "percents": []float64{50}}}},
			}},
		})
		if err != nil {
			return nil, err
		}
		raw, _, err := openSearchSearch(ctx, c, auth, plan.Index, body)
		if err != nil {
			return nil, err
		}
		var payload struct {
			Aggregations struct {
				Paths *struct {
					Buckets []struct {
						Key  json.RawMessage `json:"key"`
						Size struct {
							Values map[string]*float64 `json:"values"`
						} `json:"size"`
					} `json:"buckets"`
				} `json:"paths"`
			} `json:"aggregations"`
		}
		if json.Unmarshal(raw, &payload) != nil || payload.Aggregations.Paths == nil {
			return nil, fmt.Errorf("%w: 경로별 응답 크기 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		for _, b := range payload.Aggregations.Paths.Buckets {
			if v := b.Size.Values["50.0"]; v != nil {
				path := overviewKey(b.Key)
				medians[path] = max(medians[path], *v)
			}
		}
	}
	return medians, nil
}

// attackers builds each source address's progression from the matched
// requests and the anomalies that name addresses.
func (o *outcomeRecords) attackers(anomalies []OverviewAnomaly) (list []OverviewAttacker, total int) {
	type acc struct {
		OverviewAttacker
		rules overviewTally
		risk  riskTally
	}
	by := map[string]*acc{}
	get := func(ip string) *acc {
		a := by[ip]
		if a == nil {
			a = &acc{OverviewAttacker: OverviewAttacker{SourceIP: ip, Rules: []OverviewTerm{}}, rules: overviewTally{}}
			by[ip] = a
		}
		return a
	}
	first := func(dst **time.Time, at time.Time) {
		if *dst == nil || at.Before(**dst) {
			t := at
			*dst = &t
		}
	}
	for _, r := range o.list {
		if r.sourceIP == "" {
			continue
		}
		a := get(r.sourceIP)
		if a.Last == nil || r.at.After(*a.Last) {
			t := r.at
			a.Last = &t
		}
		if r.signIn != nil {
			first(&a.Success, r.at)
			a.risk.signIn = true
			a.SignIns = append(a.SignIns, *r.signIn)
			continue
		}
		a.Detections++
		a.rules[r.rule]++
		a.Outcomes.add(r)
		if r.origin == OriginARTEX {
			a.Artex++
		} else {
			a.risk.rule(r.rule, r.level)
			a.risk.success = a.risk.success || r.success
			a.risk.large = a.risk.large || r.large
		}
		if slices.Index(findingLevels, r.level) > slices.Index(findingLevels, a.Level) {
			a.Level = r.level
		}
		switch {
		case r.recon:
			first(&a.Recon, r.at)
		default:
			first(&a.Attempt, r.at)
			if r.success {
				first(&a.Success, r.at)
			}
		}
	}
	// Anomalies add the addresses they name, unless ARTEX's own diagnosis
	// explains them: a scan or an attack tool is reconnaissance, repeated
	// authentication failures an attempt. One address failing on many
	// accounts also has many failures: the two count once, as the stronger.
	guessing := map[string]int{}
	for _, an := range anomalies {
		if an.ARTEXOnly() {
			continue
		}
		var ips []string
		switch an.Kind {
		case AnomalyPathScan, AnomalyAuthFailures, AnomalyPasswordSpray:
			ips = []string{an.Subject}
		case AnomalyAttackTool:
			for _, s := range an.Sources {
				ips = append(ips, s.Key)
			}
		}
		for _, ip := range ips {
			if ip == "" {
				continue
			}
			a := get(ip)
			if !slices.Contains(a.Anomalies, an.Kind) {
				a.Anomalies = append(a.Anomalies, an.Kind)
			}
			points := riskAnomalyPoints[an.Severity]
			if attemptAnomaly(an.Kind) {
				points = max(0, points-guessing[ip])
				guessing[ip] += points
			}
			a.risk.anomalies += points
		}
	}
	for _, a := range by {
		a.Rules = a.rules.top(attackerRules)
		recon := a.Recon != nil || slices.ContainsFunc(a.Anomalies, func(k string) bool { return !attemptAnomaly(k) })
		switch {
		case a.Success != nil:
			a.Stage = StageSuccess
		case a.Attempt != nil || slices.ContainsFunc(a.Anomalies, attemptAnomaly):
			a.Stage = StageAttempt
		case recon:
			a.Stage = StageRecon
		}
		a.Risk = a.risk.risk()
		list = append(list, a.OverviewAttacker)
	}
	slices.SortFunc(list, func(a, b OverviewAttacker) int {
		last := func(x OverviewAttacker) time.Time {
			if x.Last == nil {
				return time.Time{}
			}
			return *x.Last
		}
		return cmp.Or(cmp.Compare(b.Risk.Score, a.Risk.Score),
			cmp.Compare(slices.Index(attackStages, a.Stage), slices.Index(attackStages, b.Stage)),
			cmp.Compare(boolRank(a.ARTEXOnly()), boolRank(b.ARTEXOnly())),
			cmp.Compare(slices.Index(findingLevels, b.Level), slices.Index(findingLevels, a.Level)),
			cmp.Compare(b.Outcomes.Success, a.Outcomes.Success), last(b).Compare(last(a)), cmp.Compare(a.SourceIP, b.SourceIP))
	})
	return list[:min(len(list), overviewAttackers)], len(list)
}
