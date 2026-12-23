package securitysource

// Risk per source address. One detection says little; one address that
// scanned, tried several attacks and got an answer says a lot. As in
// risk-based alerting, every finding about an address adds points, and the
// address is worth a look once its sum crosses a threshold, whatever each
// finding was worth alone. The points are plain so that the score can be
// explained: they are listed with it.

// Risk thresholds and cap.
const (
	RiskMax    = 100
	RiskHigh   = 60 // notified (server/siem_risk.go)
	RiskMedium = 30
)

// Risk levels.
const (
	RiskLevelHigh   = "high"
	RiskLevelMedium = "medium"
	RiskLevelLow    = "low"
)

const (
	// A rule's matches past the first raise its points by a tenth each, at
	// most riskRepeats times: repeats count, but less than another rule.
	riskRepeats = 5
	// A suspected success, and a large one, add these once per address.
	riskSuccess = 30
	riskLarge   = 20
	// A guessed sign-in adds this instead of riskSuccess: high by itself,
	// as an account in someone else's hands is, whatever else was done.
	riskSignIn = RiskHigh
)

// riskRulePoints are a detection rule's points by its level.
var riskRulePoints = map[string]int{"informational": 1, "low": 5, "medium": 15, "high": 30, "critical": 50}

// riskAnomalyPoints are an anomaly's points by its severity.
var riskAnomalyPoints = map[string]int{"medium": 15, "high": 30}

// OverviewRisk is one address's score and where its points came from.
// ARTEX's own diagnosis requests add nothing.
type OverviewRisk struct {
	Score int    `json:"score"` // the parts' sum, at most RiskMax
	Level string `json:"level"` // RiskLevelHigh at RiskHigh, RiskLevelMedium at RiskMedium
	// The parts, before the cap.
	Detections int `json:"detections"`
	Anomalies  int `json:"anomalies"`
	Success    int `json:"success"`
}

// riskRule is the points of one rule matched count times.
func riskRule(level string, count int) int {
	if count <= 0 {
		return 0
	}
	points := riskRulePoints[level]
	return points + points*min(count-1, riskRepeats)/10
}

// riskTally sums one address's points as its findings are read.
type riskTally struct {
	rules                  map[string]int    // matches per rule, ARTEX's left out
	levels                 map[string]string // each rule's level
	anomalies              int
	success, large, signIn bool
}

func (r *riskTally) rule(name, level string) {
	if r.rules == nil {
		r.rules, r.levels = map[string]int{}, map[string]string{}
	}
	r.rules[name]++
	if riskRulePoints[level] > riskRulePoints[r.levels[name]] {
		r.levels[name] = level
	}
}

func (r *riskTally) risk() OverviewRisk {
	out := OverviewRisk{Anomalies: r.anomalies}
	for name, count := range r.rules {
		out.Detections += riskRule(r.levels[name], count)
	}
	switch {
	case r.signIn:
		out.Success += riskSignIn
	case r.success:
		out.Success += riskSuccess
	}
	if r.large {
		out.Success += riskLarge
	}
	out.Score = min(out.Detections+out.Anomalies+out.Success, RiskMax)
	switch {
	case out.Score >= RiskHigh:
		out.Level = RiskLevelHigh
	case out.Score >= RiskMedium:
		out.Level = RiskLevelMedium
	default:
		out.Level = RiskLevelLow
	}
	return out
}
