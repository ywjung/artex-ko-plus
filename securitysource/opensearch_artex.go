package securitysource

import (
	"fmt"
	"slices"
	"time"
)

// ARTEX's own requests in the SIEM screens. A defense verification run puts
// its UUID in the X-ARTEX-Verification-ID header and the audit proxy logs it
// in the correlation field. Anyone can send that header, so a request only
// counts as ARTEX's when ARTEX issued its ID and the request came inside that
// run's window. Any other ID is unverified, which deserves a look by itself:
// it may be an attacker dressing traffic up as a diagnosis.

// VerificationRunsMax is how many runs, most recent first, one view tells apart.
const VerificationRunsMax = 200

// Request origins.
const (
	OriginARTEX      = "artex"      // a run ARTEX issued, inside its window
	OriginUnverified = "unverified" // a verification ID ARTEX did not issue then
	OriginOther      = "other"      // trace filter only: all but ARTEX's own
)

// VerificationRun is one ARTEX defense verification run: the ID its requests
// carry and the window they may carry it in.
type VerificationRun struct {
	ID         string
	Start, End time.Time
}

// VerificationRuns lists the runs that overlap a period, most recent first.
type VerificationRuns func(start, end time.Time) ([]VerificationRun, error)

// loadRuns reads the runs for a view. The second result says whether
// requests can be told apart at all; when they cannot, a warning says why.
func loadRuns(load VerificationRuns, start, end time.Time, warnings *[]string) ([]VerificationRun, bool) {
	if load == nil {
		return nil, false
	}
	runs, err := load(start, end)
	if err != nil {
		*warnings = append(*warnings, "ARTEX 진단 실행 기록을 읽지 못해 진단 요청을 구분하지 않았습니다")
		return nil, false
	}
	if len(runs) > VerificationRunsMax {
		*warnings = append(*warnings, fmt.Sprintf("ARTEX 진단 실행이 많아 최근 %d개만 진단 요청으로 구분했습니다. 나머지 실행의 요청은 확인 안 된 검증 ID로 보입니다", VerificationRunsMax))
		runs = runs[:VerificationRunsMax]
	}
	return runs, true
}

// artexMarks tells requests apart on one index: run is its correlation
// field, empty when the index records none or marking is off.
type artexMarks struct {
	run, timestamp string
	runs           []VerificationRun
}

func newArtexMarks(on bool, c Config, f OverviewFields, runs []VerificationRun) artexMarks {
	if !on {
		return artexMarks{}
	}
	return artexMarks{run: f.Run, timestamp: c.TimestampField, runs: runs}
}

// known matches the requests a known run sent inside its window.
func (m artexMarks) known() map[string]any {
	if len(m.runs) == 0 {
		return map[string]any{"match_none": map[string]any{}}
	}
	should := make([]any, len(m.runs))
	for i, r := range m.runs {
		should[i] = map[string]any{"bool": map[string]any{"filter": []any{
			map[string]any{"term": map[string]any{m.run: r.ID}}, openSearchRange(m.timestamp, r.Start, r.End)}}}
	}
	return map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}}
}

// unverified matches requests that carry an ID no known run explains.
func (m artexMarks) unverified() map[string]any {
	return map[string]any{"bool": map[string]any{
		"filter":   []any{map[string]any{"exists": map[string]any{"field": m.run}}},
		"must_not": []any{m.known()}}}
}

// addAggs adds the sub-aggregations that count both kinds to aggs.
func (m artexMarks) addAggs(aggs map[string]any) {
	if m.run == "" {
		return
	}
	aggs["artex"] = map[string]any{"filter": m.known()}
	aggs["unverified"] = map[string]any{"filter": m.unverified()}
}

// withAggs adds them to an aggregation's own sub-aggregations.
func (m artexMarks) withAggs(agg map[string]any) map[string]any {
	if m.run == "" {
		return agg
	}
	sub, _ := agg["aggs"].(map[string]any)
	if sub == nil {
		sub = map[string]any{}
		agg["aggs"] = sub
	}
	m.addAggs(sub)
	return agg
}

// requestOrigin classifies one logged request by its verification ID.
func requestOrigin(runs []VerificationRun, id string, at time.Time) string {
	if id == "" {
		return ""
	}
	if slices.ContainsFunc(runs, func(r VerificationRun) bool { return r.ID == id && !at.Before(r.Start) && at.Before(r.End) }) {
		return OriginARTEX
	}
	return OriginUnverified
}

// requestMarks counts, in one bucket, ARTEX's own requests and those with an
// unverified verification ID.
type requestMarks struct{ artex, unverified int }

func (r *requestMarks) add(artex, unverified *overviewCount) {
	r.artex += artex.count()
	r.unverified += unverified.count()
}

type overviewCount struct {
	DocCount int `json:"doc_count"`
}

// count is the document count of an aggregation the response may lack.
func (c *overviewCount) count() int {
	if c == nil {
		return 0
	}
	return c.DocCount
}
