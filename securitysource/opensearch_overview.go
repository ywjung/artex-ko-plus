package securitysource

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The in-app SIEM overview: a fixed set of read-only aggregations over the
// streams an OpenSearch connection already has saved, for the Defensive
// dashboard. Field names are discovered with _field_caps, so a cluster that
// lacks a field (or keeps it only as analyzed text) leaves that one panel empty
// instead of failing the whole view. The request carries no query text from
// the user: only a preset range, an offset and one of the saved index names.
// Nothing is ever written to the cluster.

const (
	overviewTopN      = 10
	overviewRecent    = 20
	overviewRuns      = 10
	overviewMaxOffset = 14 * 60
	// The longest view, a calendar month.
	overviewMaxSpan = 31 * 24 * time.Hour
	// Raw findings pages read for one overview, across log types.
	overviewFindingsBudget = 4 * maxResponseBytes
)

type overviewSpan struct {
	span, interval time.Duration
	fixed          string
}

var overviewRanges = map[string]overviewSpan{
	"1h":  {time.Hour, time.Minute, "1m"},
	"24h": {24 * time.Hour, 30 * time.Minute, "30m"},
	"7d":  {7 * 24 * time.Hour, 3 * time.Hour, "3h"},
	"30d": {30 * 24 * time.Hour, 12 * time.Hour, "12h"},
}

// overviewCustomStart checks a directly-chosen window that ends at end and
// returns its start, in whole seconds like the end.
func overviewCustomStart(start, end time.Time) (time.Time, error) {
	if start.IsZero() {
		return start, fmt.Errorf("%w: 직접 지정한 기간에는 시작 시각이 필요합니다", ErrInvalid)
	}
	start = start.UTC().Truncate(time.Second)
	if length := end.Sub(start); length <= 0 || length > overviewMaxSpan {
		return start, fmt.Errorf("%w: 직접 지정한 기간은 종료가 시작보다 뒤여야 하고 31일을 넘을 수 없습니다", ErrInvalid)
	}
	return start, nil
}

// overviewCustomSpan sizes a directly-chosen window's buckets. It returns the
// bucket step and its label (minutes or hours, so the web client can parse it),
// and the preset range name whose label granularity reads best for the span —
// 1h/24h show the hour, 7d/30d show the date — so the chart ticks stay legible
// whatever window the viewer picks. The step keeps each chart near 30–72 bars.
func overviewCustomSpan(length time.Duration) (rangeKey string, step time.Duration, fixed string) {
	for _, tier := range []struct {
		upTo     time.Duration
		rangeKey string
		step     time.Duration
		fixed    string
	}{
		{time.Hour, "1h", time.Minute, "1m"},
		{3 * time.Hour, "24h", 5 * time.Minute, "5m"},
		{6 * time.Hour, "24h", 10 * time.Minute, "10m"},
		{12 * time.Hour, "24h", 15 * time.Minute, "15m"},
		{24 * time.Hour, "24h", 30 * time.Minute, "30m"},
		{3 * 24 * time.Hour, "7d", time.Hour, "1h"},
		{7 * 24 * time.Hour, "7d", 3 * time.Hour, "3h"},
		{14 * 24 * time.Hour, "30d", 6 * time.Hour, "6h"},
	} {
		if length <= tier.upTo {
			return tier.rangeKey, tier.step, tier.fixed
		}
	}
	return "30d", 12 * time.Hour, "12h"
}

// Conventional names first (what the ARTEX audit logger and the practice lab
// write), then the Elastic Common Schema names many shippers use.
var overviewFieldCandidates = struct{ path, query, method, status, sourceIP, userAgent, user, target []string }{
	path:      []string{"path", "url.path", "url.original"},
	query:     []string{"query", "url.query"},
	method:    []string{"method", "http.request.method"},
	status:    []string{"status", "http.response.status_code"},
	sourceIP:  []string{"source_ip", "source.ip", "client.ip"},
	userAgent: []string{"user_agent", "user_agent.original"},
	// The account a request signed in as, or tried to.
	user: []string{"user", "user.name"},
	// The asset a request was sent to (host or host:port), as a hunt names it.
	target: []string{"target", "url.domain"},
}

var overviewNumericTypes = map[string]bool{"long": true, "integer": true, "short": true, "byte": true, "unsigned_long": true}

// MITRE ATT&CK enterprise tactics as Sigma tags them (attack.<name>).
var overviewTactics = []string{"reconnaissance", "resource_development", "initial_access", "execution", "persistence",
	"privilege_escalation", "defense_evasion", "credential_access", "discovery", "lateral_movement", "collection",
	"command_and_control", "exfiltration", "impact"}

var overviewTechnique = regexp.MustCompile(`^attack\.(t\d{4}(?:\.\d{3})?)$`)

// OverviewRequest selects what the overview covers.
type OverviewRequest struct {
	Range string // 1h, 24h, 7d or 30d; empty means 24h
	Index string // only the streams saved with this index; empty means all
	// The viewer's UTC offset in minutes east (540 for KST), so timeline
	// buckets start on the viewer's own hour and day boundaries.
	OffsetMinutes int
	Now           time.Time // zero means the current time
	// Start, when set, begins the view there instead of the range's length
	// before Now, for a calendar month; the range still sets its buckets.
	Start time.Time
	// Runs, when set, lists ARTEX's verification runs, so that its own
	// requests can be told apart from everyone else's.
	Runs VerificationRuns
	// Ingest also checks whether each stream still receives data (see
	// opensearch_ingest.go): two more searches per stream. IngestAt is the
	// time that is asked of, when it is not the view's end: a screen asks of
	// now whatever window it shows, a report of the end of its period.
	Ingest   bool
	IngestAt time.Time
	// Coverage also places the detectors' rules by ATT&CK technique (see
	// opensearch_coverage.go): a detector search and a rule search or two.
	Coverage bool
	// Retro also runs the detectors' rules over the stored logs and adds the
	// matches no finding names, marked (see opensearch_retro.go): the
	// detector search, a rule search or two and a search per findings stream.
	Retro bool
	// Missed only counts what Retro would find of the time the detectors ran
	// (Detections.Watch), leaving the detections as they reported them.
	Missed bool
	// Rules stands in for the rule definitions the account may not read.
	Rules RuleDefinitions
}

type OverviewTerm struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

type OverviewBucket struct {
	Time         time.Time      `json:"time"`
	Total        int            `json:"total"`
	ClientErrors int            `json:"client_errors,omitempty"`
	ServerErrors int            `json:"server_errors,omitempty"`
	Levels       map[string]int `json:"levels,omitempty"`
	// Retro counts the detections among them found by checking again.
	Retro int `json:"retro,omitempty"`
	// ARTEX's own requests and unverified IDs, in all and among the 5xx;
	// only the anomaly checks read them.
	marks, serverMarks requestMarks
}

type OverviewRun struct {
	ID      string         `json:"id"`
	Events  int            `json:"events"`
	First   time.Time      `json:"first"`
	Last    time.Time      `json:"last"`
	Actions []OverviewTerm `json:"actions"`
	// artex when ARTEX issued the ID, unverified when it did not; empty
	// when the connection's requests are not told apart.
	Origin string `json:"origin,omitempty"`
}

type OverviewEvent struct {
	Time      time.Time `json:"time"`
	Index     string    `json:"index"`
	Method    string    `json:"method,omitempty"`
	Path      string    `json:"path,omitempty"`
	Query     string    `json:"query,omitempty"`
	Status    string    `json:"status,omitempty"`
	SourceIP  string    `json:"source_ip,omitempty"`
	UserAgent string    `json:"user_agent,omitempty"`
	User      string    `json:"user,omitempty"`
	Action    string    `json:"action,omitempty"`
	Run       string    `json:"run,omitempty"`
	Origin    string    `json:"origin,omitempty"` // artex or unverified, when Run is set
}

// OverviewFields names the fields each panel read; empty means the indexes
// have no aggregatable field of that kind, so the panel is left empty.
type OverviewFields struct {
	Timestamp string `json:"timestamp"`
	Dataset   string `json:"dataset"`
	Path      string `json:"path"`
	Query     string `json:"query,omitempty"`
	Method    string `json:"method"`
	Status    string `json:"status"`
	SourceIP  string `json:"source_ip"`
	UserAgent string `json:"user_agent"`
	User      string `json:"user,omitempty"`
	Action    string `json:"action"`
	Run       string `json:"run"`
	Target    string `json:"target,omitempty"`
}

// OverviewLogs summarizes the audit streams. A nil count means its field is
// missing, which is not the same as zero.
type OverviewLogs struct {
	Streams      []string `json:"streams"`
	Total        int      `json:"total"`
	Sources      *int     `json:"sources"`
	ClientErrors *int     `json:"client_errors"`
	ServerErrors *int     `json:"server_errors"`
	AuthFailures *int     `json:"auth_failures"`
	Runs         *int     `json:"runs"`
	// ARTEX's own requests and those with an unverified ID; nil when no
	// index records the ID or the requests are not told apart.
	Artex       *int             `json:"artex"`
	Unverified  *int             `json:"unverified"`
	Timeline    []OverviewBucket `json:"timeline"`
	Status      []OverviewTerm   `json:"status"`
	Methods     []OverviewTerm   `json:"methods"`
	Paths       []OverviewTerm   `json:"paths"`
	TopSources  []OverviewTerm   `json:"top_sources"`
	UserAgents  []OverviewTerm   `json:"user_agents"`
	Actions     []OverviewTerm   `json:"actions"`
	AuthSources []OverviewTerm   `json:"auth_sources"`
	RunList     []OverviewRun    `json:"run_list"`
	Recent      []OverviewEvent  `json:"recent"`
	// Anomalies are the signals found; AnomalyChecks the ones the fields
	// allowed, so an empty list can be told apart from a skipped check.
	Anomalies     []OverviewAnomaly `json:"anomalies"`
	AnomalyChecks []string          `json:"anomaly_checks"`
	// Baseline compares the range with the time before it; nil when that
	// search failed (a warning says so).
	Baseline *OverviewBaseline `json:"baseline,omitempty"`
}

// OverviewAlerts counts documents in alert streams that are plain indexes.
type OverviewAlerts struct {
	Streams  []string         `json:"streams"`
	Total    int              `json:"total"`
	Timeline []OverviewBucket `json:"timeline"`
}

type OverviewRule struct {
	Name  string `json:"name"`
	Level string `json:"level"`
	Count int    `json:"count"`
	// Last is the time of the rule's latest matched request in the range.
	Last time.Time `json:"last"`
	// Artex and Unverified count the matched requests ARTEX's own diagnosis
	// sent and those with an unverified verification ID, as for anomalies.
	Artex      int `json:"artex,omitempty"`
	Unverified int `json:"unverified,omitempty"`
	// Retro counts the matches found by checking the stored logs again.
	Retro int `json:"retro,omitempty"`
	// Sources are the rule's top source addresses.
	Sources []OverviewTerm `json:"sources,omitempty"`
	// Verdicts count the rule's closed triage groups by verdict, over all
	// time; the app fills them in.
	Verdicts map[string]int `json:"verdicts,omitempty"`
	// Outcomes count how its matched requests were answered.
	Outcomes OverviewOutcomes `json:"outcomes"`
}

// overviewRuleSources is how many source addresses a rule names.
const overviewRuleSources = 3

// ARTEXOnly reports a rule whose every match ARTEX's own diagnosis sent.
func (r OverviewRule) ARTEXOnly() bool {
	return r.Artex > 0 && r.Artex >= r.Count
}

type OverviewFinding struct {
	Time     time.Time `json:"time"`
	Rule     string    `json:"rule"`
	Level    string    `json:"level"`
	Index    string    `json:"index"`
	SourceIP string    `json:"source_ip,omitempty"`
	Path     string    `json:"path,omitempty"`
	Run      string    `json:"run,omitempty"`
	Retro    bool      `json:"retro,omitempty"`
}

// OverviewDetections summarizes Security Analytics findings: one entry per
// rule and matched document still present, placed at the document's time. With
// Retro they include the matches in the stored logs that no finding names.
type OverviewDetections struct {
	Streams   []string `json:"streams"`
	Total     int      `json:"total"`
	Truncated bool     `json:"truncated"`
	// Missing counts the rule and document pairs whose document could not be
	// read (deleted, or past its retention): left out of the counts, and
	// shown in the detection panel, not as a warning on the whole page.
	Missing    int               `json:"missing"`
	Timeline   []OverviewBucket  `json:"timeline"`
	Rules      []OverviewRule    `json:"rules"`
	Levels     []OverviewTerm    `json:"levels"`
	Tactics    []OverviewTerm    `json:"tactics"`
	Techniques []OverviewTerm    `json:"techniques"`
	Sources    []OverviewTerm    `json:"sources"`
	Recent     []OverviewFinding `json:"recent"`
	// Groups are the triage queue: one per rule and source address, the
	// queue's first overviewTriageGroups when GroupsTruncated.
	Groups          []OverviewDetectionGroup `json:"groups"`
	GroupsTruncated bool                     `json:"groups_truncated,omitempty"`
	// Attackers are the source addresses by how far they got, the first
	// overviewAttackers of AttackerTotal (see opensearch_outcome.go).
	Attackers     []OverviewAttacker `json:"attackers"`
	AttackerTotal int                `json:"attacker_total"`
	// Incidents are what each address did in one sitting, the first
	// overviewIncidents of IncidentTotal (see opensearch_incident.go).
	Incidents     []OverviewIncident `json:"incidents"`
	IncidentTotal int                `json:"incident_total"`
	// About is what the incidents' rules say of themselves, by rule name,
	// where their definitions were read.
	About map[string]RuleAbout `json:"about,omitempty"`
	// SizeField is the response size field 2xx answers were compared by;
	// empty when the documents have none or the comparison failed.
	SizeField string `json:"size_field,omitempty"`
	// Coverage is the rules by technique, when asked for.
	Coverage *OverviewCoverage `json:"coverage,omitempty"`
	// Retro is what checking the stored logs again added, when asked for.
	Retro *OverviewRetro `json:"retro,omitempty"`
	// Watch comes with Retro: since when the detectors check the logs as they
	// arrive. Nil when the detectors could not be listed.
	Watch *OverviewWatch `json:"watch,omitempty"`

	records *outcomeRecords
	fired   map[string]*firedRule // by rule id
}

type Overview struct {
	Range    string    `json:"range"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Interval string    `json:"interval"`
	// Every index the connection's streams name, for the index filter.
	Indexes    []string            `json:"indexes"`
	Index      string              `json:"index,omitempty"`
	Fields     OverviewFields      `json:"fields"`
	Logs       *OverviewLogs       `json:"logs"`
	Alerts     *OverviewAlerts     `json:"alerts"`
	Detections *OverviewDetections `json:"detections"`
	// Ingest is each stream's ingestion health as of IngestAt, when the
	// request asked.
	Ingest   []OverviewIngest `json:"ingest,omitempty"`
	IngestAt time.Time        `json:"ingest_at,omitzero"`
	// Indexes whose fields differ were searched separately and their top
	// lists and distinct counts added up, so those are approximations.
	Approximate bool     `json:"approximate"`
	Warnings    []string `json:"warnings"`
}

// overviewGroup is one search: an index and the datasets its streams name
// (none means every document in the index).
type overviewGroup struct {
	index    string
	all      bool
	datasets []string
}

func (g *overviewGroup) add(dataset string) {
	if dataset == "" {
		g.all = true
	} else if !slices.Contains(g.datasets, dataset) {
		g.datasets = append(g.datasets, dataset)
	}
}

func (g *overviewGroup) filterDatasets() []string {
	if g.all {
		return nil
	}
	return g.datasets
}

func streamLabel(s LogStream) string {
	label := s.Index
	if s.Sourcetype != "" {
		label += " · " + s.Sourcetype
	}
	if s.Findings != "" {
		label += " · 탐지 " + s.Findings
	}
	return label
}

// overviewPass is one search over the audit index groups whose panels read
// the same fields the same way. One search ranks the top lists and counts
// distinct values exactly; adding up several searches only approximates them.
type overviewPass struct {
	groups        []*overviewGroup
	indexes       [][]string // each group's concrete indexes, as _field_caps resolved them
	fields        OverviewFields
	numericStatus bool
	ipSource      bool   // the source IP field is ip-typed
	kinds         string // how the fields the panels read are typed
	alone         bool   // its group cannot share a search
}

// sameFields is whether f reads the same fields. An index without an account
// adds nothing to what reads it, and need not be searched on its own for it.
func (p *overviewPass) sameFields(f OverviewFields) bool {
	if p.fields.User == "" || f.User == "" {
		f.User = p.fields.User
	}
	return p.fields == f
}

// target is the index list the search runs on.
func (p *overviewPass) target() string { return p.join(",") }

// label names the pass's indexes in messages.
func (p *overviewPass) label() string { return p.join(", ") }

func (p *overviewPass) join(sep string) string {
	names := make([]string, len(p.groups))
	for i, g := range p.groups {
		names[i] = g.index
	}
	return strings.Join(names, sep)
}

// scope keeps each group to its own datasets. A lone group needs only its
// dataset filter; groups sharing a search also name their indexes, so one
// group's datasets neither narrow nor widen another's.
func (p *overviewPass) scope(c Config) []any {
	datasets := func(g *overviewGroup) any {
		return map[string]any{"terms": map[string]any{c.SourcetypeField: g.filterDatasets()}}
	}
	if len(p.groups) == 1 {
		if len(p.groups[0].filterDatasets()) == 0 {
			return nil
		}
		return []any{datasets(p.groups[0])}
	}
	if !slices.ContainsFunc(p.groups, func(g *overviewGroup) bool { return len(g.filterDatasets()) > 0 }) {
		return nil // every document of every index
	}
	should := make([]any, len(p.groups))
	for i, g := range p.groups {
		clause := []any{map[string]any{"terms": map[string]any{"_index": p.indexes[i]}}}
		if len(g.filterDatasets()) > 0 {
			clause = append(clause, datasets(g))
		}
		should[i] = map[string]any{"bool": map[string]any{"filter": clause}}
	}
	return []any{map[string]any{"bool": map[string]any{"should": should, "minimum_should_match": 1}}}
}

// overviewFieldKinds sums up how each field the panels read is typed: one
// aggregation over indexes that type a field differently fails.
func overviewFieldKinds(f OverviewFields, caps map[string]overviewFieldCap) string {
	var b strings.Builder
	for _, name := range []string{f.Path, f.Query, f.Method, f.Status, f.SourceIP, f.UserAgent, f.Action, f.Run, f.Target} {
		fmt.Fprintf(&b, "%t/%t;", caps[name].numeric, caps[name].ip)
	}
	return b.String()
}

// planOverviewPasses reads each audit group's fields and puts the groups
// whose panels read the same fields the same way into one search. It also
// reports whether a group lacks the timestamp field.
func planOverviewPasses(ctx context.Context, c Config, auth Credentials, groups []*overviewGroup) ([]*overviewPass, bool, error) {
	var passes []*overviewPass
	missingTime := false
	for _, g := range groups {
		caps, indexes, err := overviewFieldCaps(ctx, c, auth, g.index, overviewCandidates(c))
		if err != nil {
			return nil, false, fmt.Errorf("%w (감사 로그 인덱스 %s)", err, g.index)
		}
		if _, ok := caps[c.TimestampField]; !ok {
			missingTime = true
		}
		f := overviewLogFields(c, caps)
		if caps[f.User].numeric || caps[f.User].ip {
			f.User = "" // an account is compared as text (see namesAccount)
		}
		kinds := overviewFieldKinds(f, caps)
		// A shared search tells its groups apart by concrete index name.
		alone := len(indexes) == 0
		if i := slices.IndexFunc(passes, func(p *overviewPass) bool { return !p.alone && p.sameFields(f) && p.kinds == kinds }); !alone && i >= 0 {
			passes[i].fields.User = cmp.Or(passes[i].fields.User, f.User)
			passes[i].groups = append(passes[i].groups, g)
			passes[i].indexes = append(passes[i].indexes, indexes)
			continue
		}
		passes = append(passes, &overviewPass{groups: []*overviewGroup{g}, indexes: [][]string{indexes}, fields: f, kinds: kinds, alone: alone,
			numericStatus: f.Status != "" && caps[f.Status].numeric, ipSource: f.SourceIP != "" && caps[f.SourceIP].ip})
	}
	return passes, missingTime, nil
}

// OpenSearchOverview reads the dashboard for one OpenSearch connection.
func OpenSearchOverview(ctx context.Context, c Config, auth Credentials, req OverviewRequest) (*Overview, error) {
	if !IsOpenSearch(c) {
		return nil, fmt.Errorf("%w: SIEM 개요는 OpenSearch 연결에서만 볼 수 있습니다", ErrInvalid)
	}
	c, err := validateOpenSearch(c)
	if err != nil {
		return nil, err
	}
	if req.Range == "" {
		req.Range = "24h"
	}
	if req.OffsetMinutes < -overviewMaxOffset || req.OffsetMinutes > overviewMaxOffset {
		return nil, fmt.Errorf("%w: 시간대 오프셋을 확인해 주세요", ErrInvalid)
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now()
	}
	end := now.UTC().Truncate(time.Second)

	// A preset range is a fixed length ending now; "custom" takes the viewer's
	// own Start and End (Now) instead and sizes the buckets to that span, but
	// still reports one of the presets as Range so the chart labels its ticks.
	rangeKey, fixed := req.Range, ""
	var start, step = time.Time{}, time.Duration(0)
	if req.Range == "custom" {
		// Today is chosen up to midnight. The hours to come hold no logs: counted in, they
		// make an attack that goes on look finished and today's requests look fewer.
		at := time.Now().UTC().Truncate(time.Second)
		if !req.Start.Before(at) {
			return nil, fmt.Errorf("%w: 아직 오지 않은 기간입니다. 시작 시각을 지금보다 앞으로 골라 주세요", ErrInvalid)
		}
		end = minTime(end, at)
		if start, err = overviewCustomStart(req.Start, end); err != nil {
			return nil, err
		}
		rangeKey, step, fixed = overviewCustomSpan(end.Sub(start))
	} else {
		span, ok := overviewRanges[req.Range]
		if !ok {
			return nil, fmt.Errorf("%w: 기간은 1h·24h·7d·30d 중에서 골라 주세요", ErrInvalid)
		}
		step, fixed = span.interval, span.fixed
		start = end.Add(-span.span)
		if !req.Start.IsZero() { // a calendar month: the range still sets its buckets
			start = req.Start.UTC().Truncate(time.Second)
			if length := end.Sub(start); length <= 0 || length > overviewMaxSpan {
				return nil, fmt.Errorf("%w: 기간은 31일까지 볼 수 있습니다", ErrInvalid)
			}
		}
	}
	out := &Overview{Range: rangeKey, Start: start, End: end, Interval: fixed, Index: req.Index,
		Fields: OverviewFields{Timestamp: c.TimestampField, Dataset: c.SourcetypeField}, Warnings: []string{}}
	streams := EffectiveStreams(c)
	for _, s := range streams {
		if !slices.Contains(out.Indexes, s.Index) {
			out.Indexes = append(out.Indexes, s.Index)
		}
	}
	if req.Index != "" && !slices.Contains(out.Indexes, req.Index) {
		return nil, fmt.Errorf("%w: 이 연결에 저장된 인덱스를 골라 주세요", ErrInvalid)
	}
	tl := overviewTimeline{start: out.Start, end: out.End, step: step, offset: time.Duration(req.OffsetMinutes) * time.Minute}

	var audit, alerts []*overviewGroup
	var auditLabels, alertLabels, findingLabels []string
	var findings []openSearchFindingsPlan
	var shown []LogStream
	for _, s := range streams {
		if req.Index != "" && s.Index != req.Index {
			continue
		}
		shown = append(shown, s)
		switch {
		case s.Findings != "":
			findings = appendFindingsPlan(findings, s, out.Start, out.End)
			findingLabels = append(findingLabels, streamLabel(s))
		case s.Kind == "audit":
			audit = addOverviewGroup(audit, s)
			auditLabels = append(auditLabels, streamLabel(s))
		default:
			alerts = addOverviewGroup(alerts, s)
			alertLabels = append(alertLabels, streamLabel(s))
		}
	}
	var runs []VerificationRun
	marking := false
	if len(audit) > 0 || len(findings) > 0 {
		runs, marking = loadRuns(req.Runs, out.Start, out.End, &out.Warnings)
	}
	if len(audit) > 0 {
		if out.Logs, err = overviewLogs(ctx, c, auth, audit, out, tl, runs, marking); err != nil {
			return nil, err
		}
		out.Logs.Streams = auditLabels
	}
	if len(alerts) > 0 {
		out.Alerts = overviewAlertDocs(ctx, c, auth, alerts, out, tl)
		if out.Alerts != nil {
			out.Alerts.Streams = alertLabels
		}
	}
	if len(findings) > 0 {
		var book *ruleBook
		if req.Coverage || req.Retro || req.Missed {
			var types []string
			for _, plan := range findings {
				if !slices.Contains(types, plan.LogType) {
					types = append(types, plan.LogType)
				}
			}
			book = readRuleBook(ctx, c, auth, types, req.Rules)
		}
		var retro *ruleBook
		if req.Retro || req.Missed {
			retro = book
			retro.missedOnly = !req.Retro
		}
		out.Detections = overviewDetections(ctx, c, auth, findings, out, tl, runs, marking, retro)
		if out.Detections != nil {
			out.Detections.Streams = findingLabels
			var anomalies []OverviewAnomaly
			if out.Logs != nil {
				anomalies = out.Logs.Anomalies
			}
			if err := out.Detections.addSignIns(ctx, c, auth, findings, out.Fields, anomalies); err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				out.Warnings = append(out.Warnings, "비밀번호 대입이 로그인으로 이어졌는지 확인하지 못했습니다: "+err.Error())
			}
			out.Detections.Attackers, out.Detections.AttackerTotal = out.Detections.records.attackers(anomalies)
			out.Detections.Incidents, out.Detections.IncidentTotal = out.Detections.records.incidents(out.Start, out.End)
			if book != nil {
				out.Detections.About = book.about(out.Detections.Incidents)
			}
			if req.Coverage {
				out.Detections.Coverage = overviewCoverage(book, out.Detections.fired)
			}
		}
	}
	if req.Ingest {
		if out.IngestAt = req.IngestAt.UTC().Truncate(time.Second); req.IngestAt.IsZero() {
			out.IngestAt = end
		}
		out.Ingest = overviewIngest(ctx, c, auth, shown, out.IngestAt)
	}
	return out, nil
}

func addOverviewGroup(groups []*overviewGroup, s LogStream) []*overviewGroup {
	for _, g := range groups {
		if g.index == s.Index {
			g.add(s.Sourcetype)
			return groups
		}
	}
	g := &overviewGroup{index: s.Index}
	g.add(s.Sourcetype)
	return append(groups, g)
}

// overviewTimeline places counts in fixed buckets that start on the viewer's
// local boundaries. Each returned bucket is slotted by its time, so a cluster
// that rounds differently still lands every count in the window.
type overviewTimeline struct {
	start, end   time.Time
	step, offset time.Duration
}

func (t overviewTimeline) slot(at time.Time) time.Time {
	return at.Add(t.offset).Truncate(t.step).Add(-t.offset).UTC()
}

func (t overviewTimeline) buckets() []OverviewBucket {
	var out []OverviewBucket
	for at := t.slot(t.start); at.Before(t.end); at = at.Add(t.step) {
		out = append(out, OverviewBucket{Time: at})
	}
	return out
}

func (t overviewTimeline) index(buckets []OverviewBucket, at time.Time) int {
	if len(buckets) == 0 {
		return -1
	}
	i := int(t.slot(at).Sub(buckets[0].Time) / t.step)
	return min(max(i, 0), len(buckets)-1)
}

func (t overviewTimeline) histogram(field string) map[string]any {
	return map[string]any{"date_histogram": map[string]any{
		"field": field, "fixed_interval": fmt.Sprintf("%ds", int(t.step/time.Second)), "time_zone": overviewZone(t.offset),
	}}
}

func overviewZone(offset time.Duration) string {
	sign, minutes := "+", int(offset/time.Minute)
	if minutes < 0 {
		sign, minutes = "-", -minutes
	}
	return fmt.Sprintf("%s%02d:%02d", sign, minutes/60, minutes%60)
}

type overviewFieldCap struct {
	aggregatable, numeric, ip, object bool
	oneCase                           string // a type of it that runs no regular expression
}

// overviewFieldCaps reports, for each requested field present in the index,
// whether every mapping of it can be aggregated and is an integer type, and
// the concrete indexes the name resolved to.
func overviewFieldCaps(ctx context.Context, c Config, auth Credentials, index string, names []string) (map[string]overviewFieldCap, []string, error) {
	path := "/" + index + "/_field_caps?ignore_unavailable=true&allow_no_indices=true&fields=" + url.QueryEscape(strings.Join(names, ","))
	raw, err := openSearchRequest(ctx, c, auth, http.MethodGet, path, nil)
	if err != nil {
		return nil, nil, err
	}
	var payload struct {
		Indices []string `json:"indices"`
		Fields  map[string]map[string]struct {
			Aggregatable bool `json:"aggregatable"`
		} `json:"fields"`
	}
	if json.Unmarshal(raw, &payload) != nil {
		return nil, nil, fmt.Errorf("%w: 필드 정보 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
	}
	caps := make(map[string]overviewFieldCap, len(payload.Fields))
	for name, types := range payload.Fields {
		fc := overviewFieldCap{aggregatable: len(types) > 0, numeric: len(types) > 0, ip: len(types) > 0}
		for kind, info := range types {
			fc.aggregatable = fc.aggregatable && info.Aggregatable
			fc.numeric = fc.numeric && overviewNumericTypes[kind]
			fc.ip = fc.ip && kind == "ip"
			fc.object = fc.object || slices.Contains([]string{"object", "nested", "flat_object", "geo_point", "geo_shape"}, kind)
			if kind == "wildcard" || kind == "constant_keyword" {
				fc.oneCase = kind
			}
		}
		caps[name] = fc
	}
	return caps, payload.Indices, nil
}

// overviewPick returns the first candidate that can be aggregated, or its
// keyword sub-field when the candidate itself is analyzed text.
func overviewPick(caps map[string]overviewFieldCap, candidates ...string) string {
	for _, name := range candidates {
		if caps[name].aggregatable {
			return name
		}
		if caps[name+".keyword"].aggregatable {
			return name + ".keyword"
		}
	}
	return ""
}

func overviewCandidates(c Config) []string {
	var names []string
	for _, list := range [][]string{overviewFieldCandidates.path, overviewFieldCandidates.query, overviewFieldCandidates.method, overviewFieldCandidates.status,
		overviewFieldCandidates.sourceIP, overviewFieldCandidates.userAgent, overviewFieldCandidates.user, overviewFieldCandidates.target, {c.ActionField, c.CorrelationField}} {
		for _, name := range list {
			names = append(names, name, name+".keyword")
		}
	}
	return append(names, c.TimestampField)
}

func overviewTerms(field string, size int) map[string]any {
	return map[string]any{"terms": map[string]any{"field": field, "size": size}}
}

// overviewClasses splits responses into 4xx and 5xx.
func overviewClasses(status string) map[string]any {
	return map[string]any{"range": map[string]any{"field": status, "ranges": []any{
		map[string]any{"key": "client", "from": 400, "to": 500}, map[string]any{"key": "server", "from": 500, "to": 600}}}}
}

func overviewLogBody(c Config, f OverviewFields, numericStatus bool, scope []any, out *Overview, tl overviewTimeline, m artexMarks) map[string]any {
	filter := append([]any{openSearchRange(c.TimestampField, out.Start, out.End)}, scope...)
	timeline := tl.histogram(c.TimestampField)
	aggs := map[string]any{"timeline": timeline}
	source := []string{c.TimestampField}
	if f.Status != "" {
		aggs["status"] = overviewTerms(f.Status, overviewTopN)
		auth := map[string]any{"filter": map[string]any{"terms": map[string]any{f.Status: []string{"401", "403"}}}}
		if f.SourceIP != "" {
			authAggs := map[string]any{"sources": m.withAggs(overviewTerms(f.SourceIP, overviewTopN))}
			overviewLoginAggs(authAggs, f, m)
			auth["aggs"] = authAggs
		}
		aggs["auth"] = auth
		if numericStatus {
			aggs["classes"] = overviewClasses(f.Status)
		}
	}
	// Per bar: the 4xx and 5xx split, and the requests that were ARTEX's.
	perBar := map[string]any{}
	if numericStatus {
		perBar["classes"] = m.withAggs(overviewClasses(f.Status))
	}
	m.addAggs(perBar)
	if len(perBar) > 0 {
		timeline["aggs"] = perBar
	}
	m.addAggs(aggs)
	for _, p := range []struct{ name, field string }{{"methods", f.Method}, {"paths", f.Path}, {"sources", f.SourceIP}, {"user_agents", f.UserAgent}} {
		if p.field != "" {
			aggs[p.name] = overviewTerms(p.field, overviewTopN)
		}
	}
	if f.SourceIP != "" {
		aggs["source_count"] = map[string]any{"cardinality": map[string]any{"field": f.SourceIP}}
	}
	if f.Action != "" {
		aggs["actions"] = overviewTerms(f.Action, 5)
	}
	if f.Run != "" {
		runAggs := map[string]any{"first": map[string]any{"min": map[string]any{"field": c.TimestampField}},
			"last": map[string]any{"max": map[string]any{"field": c.TimestampField}}}
		if f.Action != "" {
			runAggs["actions"] = overviewTerms(f.Action, 5)
		}
		aggs["runs"] = map[string]any{"terms": map[string]any{"field": f.Run, "size": overviewRuns, "order": map[string]any{"last": "desc"}}, "aggs": runAggs}
		aggs["run_count"] = map[string]any{"cardinality": map[string]any{"field": f.Run}}
	}
	overviewAnomalyAggs(aggs, f, numericStatus, m)
	for _, name := range []string{f.Method, f.Path, f.Query, f.Status, f.SourceIP, f.UserAgent, f.User, f.Action, f.Run} {
		if name = strings.TrimSuffix(name, ".keyword"); name != "" && !slices.Contains(source, name) {
			source = append(source, name)
		}
	}
	return map[string]any{
		"size":             overviewRecent,
		"track_total_hits": true,
		"timeout":          openSearchSearchTimeout,
		"sort":             []any{map[string]any{c.TimestampField: map[string]any{"order": "desc", "unmapped_type": "date"}}},
		"_source":          source,
		"docvalue_fields":  []any{map[string]any{"field": c.TimestampField, "format": openSearchTimeFormat}},
		"query":            map[string]any{"bool": map[string]any{"filter": filter}},
		"aggs":             aggs,
	}
}

type overviewBuckets struct {
	Buckets []overviewAggBucket `json:"buckets"`
}

type overviewValue struct {
	Value *float64 `json:"value"`
}

type overviewAggBucket struct {
	Key      json.RawMessage  `json:"key"`
	DocCount int              `json:"doc_count"`
	Classes  *overviewBuckets `json:"classes"`
	Actions  *overviewBuckets `json:"actions"`
	First    *overviewValue   `json:"first"`
	Last     *overviewValue   `json:"last"`
	Paths    *overviewValue   `json:"paths"`
	Sources  *overviewBuckets `json:"sources"`
	Client   *overviewCount   `json:"client"`
	// How many different accounts or sources (see opensearch_logins.go).
	Distinct   *overviewValue   `json:"distinct"`
	Users      *overviewBuckets `json:"users"`
	OK         *overviewCount   `json:"ok"`
	Failed     *overviewCount   `json:"failed"`
	Artex      *overviewCount   `json:"artex"`
	Unverified *overviewCount   `json:"unverified"`
}

type overviewAggs struct {
	Timeline    *overviewBuckets `json:"timeline"`
	Status      *overviewBuckets `json:"status"`
	Methods     *overviewBuckets `json:"methods"`
	Paths       *overviewBuckets `json:"paths"`
	Sources     *overviewBuckets `json:"sources"`
	UserAgents  *overviewBuckets `json:"user_agents"`
	Users       *overviewBuckets `json:"users"`
	Actions     *overviewBuckets `json:"actions"`
	Targets     *overviewBuckets `json:"targets"`
	Classes     *overviewBuckets `json:"classes"`
	Runs        *overviewBuckets `json:"runs"`
	Probes      *overviewBuckets `json:"probes"`
	Tools       *overviewBuckets `json:"tools"`
	SourceCount *overviewValue   `json:"source_count"`
	RunCount    *overviewValue   `json:"run_count"`
	Artex       *overviewCount   `json:"artex"`
	Unverified  *overviewCount   `json:"unverified"`
	Auth        *struct {
		DocCount int              `json:"doc_count"`
		Sources  *overviewBuckets `json:"sources"`
		Logins   *struct {
			Accounts *overviewBuckets `json:"accounts"`
			Sprays   *overviewBuckets `json:"sprays"`
		} `json:"logins"`
	} `json:"auth"`
}

// overviewKey turns a bucket key (a string, or a number for integer and date
// fields) into display text.
func overviewKey(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return string(raw)
}

// overviewTally merges top lists from several searches.
type overviewTally map[string]int

func (t overviewTally) add(b *overviewBuckets) {
	if b == nil {
		return
	}
	for _, bucket := range b.Buckets {
		t[overviewKey(bucket.Key)] += bucket.DocCount
	}
}

func (t overviewTally) top(n int) []OverviewTerm {
	out := make([]OverviewTerm, 0, len(t))
	for key, count := range t {
		out = append(out, OverviewTerm{Key: key, Count: count})
	}
	slices.SortFunc(out, func(a, b OverviewTerm) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Key, b.Key))
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func addCount(dst **int, n int) {
	if *dst == nil {
		*dst = new(int)
	}
	**dst += n
}

func overviewLogs(ctx context.Context, c Config, auth Credentials, groups []*overviewGroup, out *Overview, tl overviewTimeline,
	runs []VerificationRun, marking bool) (*OverviewLogs, error) {
	logs := &OverviewLogs{Timeline: tl.buckets(), Status: []OverviewTerm{}, Methods: []OverviewTerm{}, Paths: []OverviewTerm{},
		TopSources: []OverviewTerm{}, UserAgents: []OverviewTerm{}, Actions: []OverviewTerm{}, AuthSources: []OverviewTerm{},
		RunList: []OverviewRun{}, Recent: []OverviewEvent{}, AnomalyChecks: []string{}}
	anomalies := newAnomalyInput()
	tallies := map[string]overviewTally{}
	tally := func(name string) overviewTally {
		if tallies[name] == nil {
			tallies[name] = overviewTally{}
		}
		return tallies[name]
	}
	runList := map[string]*OverviewRun{}
	runActions := map[string]overviewTally{}
	passes, missingTime, err := planOverviewPasses(ctx, c, auth, groups)
	if err != nil {
		return nil, err
	}
	out.Approximate = len(passes) > 1
	for _, p := range passes {
		f, numericStatus := p.fields, p.numericStatus
		mergeOverviewFields(&out.Fields, f)
		for _, check := range overviewAnomalyChecks(f, numericStatus) {
			anomalies.checks[check] = true
		}
		marks := newArtexMarks(marking, c, f, runs)
		body, err := json.Marshal(overviewLogBody(c, f, numericStatus, p.scope(c), out, tl, marks))
		if err != nil {
			return nil, err
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, p.target(), body)
		if err != nil {
			return nil, fmt.Errorf("%w (감사 로그 인덱스 %s)", err, p.label())
		}
		if !resp.shardsComplete() {
			out.Warnings = append(out.Warnings, "일부 샤드가 제때 응답하지 않아 "+p.label()+" 집계가 실제보다 적을 수 있습니다")
		}
		var payload struct {
			Aggregations overviewAggs `json:"aggregations"`
		}
		if json.Unmarshal(raw, &payload) != nil {
			return nil, fmt.Errorf("%w: 집계 응답 형식이 올바르지 않습니다", ErrOpenSearchSearch)
		}
		a := payload.Aggregations
		anomalies.add(a)
		if resp.Hits.Total != nil {
			logs.Total += resp.Hits.Total.Value
		}
		if a.Timeline != nil {
			for _, bucket := range a.Timeline.Buckets {
				var ms int64
				if json.Unmarshal(bucket.Key, &ms) != nil {
					continue
				}
				slot := &logs.Timeline[tl.index(logs.Timeline, time.UnixMilli(ms))]
				slot.Total += bucket.DocCount
				slot.marks.add(bucket.Artex, bucket.Unverified)
				if bucket.Classes != nil {
					for _, class := range bucket.Classes.Buckets {
						switch overviewKey(class.Key) {
						case "client":
							slot.ClientErrors += class.DocCount
						case "server":
							slot.ServerErrors += class.DocCount
							slot.serverMarks.add(class.Artex, class.Unverified)
						}
					}
				}
			}
		}
		if marks.run != "" {
			addCount(&logs.Artex, a.Artex.count())
			addCount(&logs.Unverified, a.Unverified.count())
		}
		if a.Classes != nil {
			for _, class := range a.Classes.Buckets {
				switch overviewKey(class.Key) {
				case "client":
					addCount(&logs.ClientErrors, class.DocCount)
				case "server":
					addCount(&logs.ServerErrors, class.DocCount)
				}
			}
		}
		if a.Auth != nil {
			addCount(&logs.AuthFailures, a.Auth.DocCount)
			tally("auth").add(a.Auth.Sources)
		}
		if a.SourceCount != nil && a.SourceCount.Value != nil {
			addCount(&logs.Sources, int(*a.SourceCount.Value))
		}
		if a.RunCount != nil && a.RunCount.Value != nil {
			addCount(&logs.Runs, int(*a.RunCount.Value))
		}
		for name, b := range map[string]*overviewBuckets{"status": a.Status, "methods": a.Methods, "paths": a.Paths,
			"sources": a.Sources, "user_agents": a.UserAgents, "actions": a.Actions} {
			tally(name).add(b)
		}
		if a.Runs != nil {
			for _, bucket := range a.Runs.Buckets {
				id := overviewKey(bucket.Key)
				run := runList[id]
				if run == nil {
					run = &OverviewRun{ID: id}
					runList[id] = run
					runActions[id] = overviewTally{}
				}
				run.Events += bucket.DocCount
				if bucket.First != nil && bucket.First.Value != nil {
					if at := time.UnixMilli(int64(*bucket.First.Value)).UTC(); run.First.IsZero() || at.Before(run.First) {
						run.First = at
					}
				}
				if bucket.Last != nil && bucket.Last.Value != nil {
					if at := time.UnixMilli(int64(*bucket.Last.Value)).UTC(); at.After(run.Last) {
						run.Last = at
					}
				}
				runActions[id].add(bucket.Actions)
			}
		}
		for _, hit := range resp.Hits.Hits {
			if event, ok := overviewEvent(c, f, hit); ok {
				if marks.run != "" {
					event.Origin = requestOrigin(runs, event.Run, event.Time)
				}
				logs.Recent = append(logs.Recent, event)
			}
		}
	}
	if missingTime {
		out.Warnings = append(out.Warnings, "감사 로그 인덱스에 시각 필드 "+c.TimestampField+"가 없어 해당 인덱스는 비어 보입니다. 로그 연결의 시각 필드를 확인해 주세요")
	}
	logs.Status, logs.Methods, logs.Paths = tally("status").top(overviewTopN), tally("methods").top(overviewTopN), tally("paths").top(overviewTopN)
	logs.TopSources, logs.UserAgents = tally("sources").top(overviewTopN), tally("user_agents").top(overviewTopN)
	logs.Actions, logs.AuthSources = tally("actions").top(5), tally("auth").top(overviewTopN)
	for id, run := range runList {
		run.Actions = runActions[id].top(5)
		if marking {
			run.Origin = OriginUnverified
			if slices.ContainsFunc(runs, func(r VerificationRun) bool { return r.ID == id }) {
				run.Origin = OriginARTEX
			}
		}
		logs.RunList = append(logs.RunList, *run)
	}
	slices.SortFunc(logs.RunList, func(a, b OverviewRun) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.ID, b.ID)) })
	logs.RunList = logs.RunList[:min(len(logs.RunList), overviewRuns)]
	slices.SortStableFunc(logs.Recent, func(a, b OverviewEvent) int { return b.Time.Compare(a.Time) })
	logs.Recent = logs.Recent[:min(len(logs.Recent), overviewRecent)]
	for _, kind := range anomalyKinds {
		if anomalies.checks[kind] {
			logs.AnomalyChecks = append(logs.AnomalyChecks, kind)
		}
	}
	logs.Anomalies = overviewAnomalies(logs, anomalies)
	if err := overviewLoginSuccess(ctx, c, auth, passes, out, logs); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		out.Warnings = append(out.Warnings, "로그인 공격이 성공했는지 확인하지 못했습니다: "+err.Error())
	}
	if base, err := overviewBaseline(ctx, c, auth, passes, out, logs); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		out.Warnings = append(out.Warnings, "이전 기간과 비교하지 못했습니다: "+err.Error())
	} else {
		logs.Baseline = base
	}
	return logs, nil
}

// overviewLogFields picks, for one log index, the field each panel reads.
func overviewLogFields(c Config, caps map[string]overviewFieldCap) OverviewFields {
	return OverviewFields{
		Path: overviewPick(caps, overviewFieldCandidates.path...), Query: overviewPick(caps, overviewFieldCandidates.query...),
		Method: overviewPick(caps, overviewFieldCandidates.method...), Status: overviewPick(caps, overviewFieldCandidates.status...),
		SourceIP: overviewPick(caps, overviewFieldCandidates.sourceIP...), UserAgent: overviewPick(caps, overviewFieldCandidates.userAgent...),
		User:   overviewPick(caps, overviewFieldCandidates.user...),
		Action: overviewPick(caps, c.ActionField), Run: overviewPick(caps, c.CorrelationField),
		Target: overviewPick(caps, overviewFieldCandidates.target...),
	}
}

// mergeOverviewFields reports the first field name found for each panel.
func mergeOverviewFields(dst *OverviewFields, f OverviewFields) {
	for _, p := range []struct {
		dst *string
		v   string
	}{{&dst.Path, f.Path}, {&dst.Query, f.Query}, {&dst.Method, f.Method}, {&dst.Status, f.Status}, {&dst.SourceIP, f.SourceIP},
		{&dst.UserAgent, f.UserAgent}, {&dst.User, f.User}, {&dst.Action, f.Action}, {&dst.Run, f.Run}, {&dst.Target, f.Target}} {
		if *p.dst == "" {
			*p.dst = p.v
		}
	}
}

func overviewText(doc map[string]any, name string) string {
	if name == "" {
		return ""
	}
	value, _ := closedLoopScalarOK(field(doc, strings.TrimSuffix(name, ".keyword")))
	return value
}

// openSearchHitDocument reads a search hit's document and its time.
func openSearchHitDocument(c Config, hit openSearchHit) (doc map[string]any, at time.Time, ok bool) {
	decoder := json.NewDecoder(strings.NewReader(string(hit.Source)))
	decoder.UseNumber()
	if decoder.Decode(&doc) != nil || doc == nil {
		return nil, at, false
	}
	if values := hit.Fields[c.TimestampField]; len(values) > 0 {
		var s string
		if json.Unmarshal(values[0], &s) == nil {
			at, _ = openSearchDocumentTime(s)
		}
	}
	if at.IsZero() {
		if at, ok = openSearchDocumentTime(field(doc, c.TimestampField)); !ok {
			return nil, at, false
		}
	}
	return doc, at, true
}

func overviewEvent(c Config, f OverviewFields, hit openSearchHit) (OverviewEvent, bool) {
	doc, at, ok := openSearchHitDocument(c, hit)
	if !ok {
		return OverviewEvent{}, false
	}
	return OverviewEvent{Time: at, Index: hit.Index, Method: overviewText(doc, f.Method), Path: overviewText(doc, f.Path), Query: overviewText(doc, f.Query),
		Status: overviewText(doc, f.Status), SourceIP: overviewText(doc, f.SourceIP), UserAgent: overviewText(doc, f.UserAgent),
		User: overviewText(doc, f.User), Action: overviewText(doc, f.Action), Run: overviewText(doc, f.Run)}, true
}

// overviewAlertDocs counts alert documents. A failure only empties this part.
func overviewAlertDocs(ctx context.Context, c Config, auth Credentials, groups []*overviewGroup, out *Overview, tl overviewTimeline) *OverviewAlerts {
	alerts := &OverviewAlerts{Timeline: tl.buckets()}
	for _, g := range groups {
		filter := []any{openSearchRange(c.TimestampField, out.Start, out.End)}
		if datasets := g.filterDatasets(); len(datasets) > 0 {
			filter = append(filter, map[string]any{"terms": map[string]any{c.SourcetypeField: datasets}})
		}
		body, err := json.Marshal(map[string]any{"size": 0, "track_total_hits": true, "timeout": openSearchSearchTimeout,
			"query": map[string]any{"bool": map[string]any{"filter": filter}}, "aggs": map[string]any{"timeline": tl.histogram(c.TimestampField)}})
		if err != nil {
			return nil
		}
		raw, resp, err := openSearchSearch(ctx, c, auth, g.index, body)
		if err != nil {
			out.Warnings = append(out.Warnings, "경보 인덱스 "+g.index+"를 읽지 못했습니다: "+err.Error())
			return nil
		}
		var payload struct {
			Aggregations overviewAggs `json:"aggregations"`
		}
		if json.Unmarshal(raw, &payload) != nil {
			out.Warnings = append(out.Warnings, "경보 인덱스 "+g.index+" 집계 응답 형식이 올바르지 않습니다")
			return nil
		}
		if resp.Hits.Total != nil {
			alerts.Total += resp.Hits.Total.Value
		}
		if payload.Aggregations.Timeline != nil {
			for _, bucket := range payload.Aggregations.Timeline.Buckets {
				var ms int64
				if json.Unmarshal(bucket.Key, &ms) == nil {
					alerts.Timeline[tl.index(alerts.Timeline, time.UnixMilli(ms))].Total += bucket.DocCount
				}
			}
		}
	}
	return alerts
}

// overviewDetections reads Security Analytics findings and counts one entry
// per rule and matched document, at the document's time (the attack), within
// the window. A failure only empties this part: the plugin may be missing.
//
// Each rule also gets its latest match, its top sources and, with marking, how
// many of its matches ARTEX's own diagnosis sent (runs, as for the logs). With
// retro, its rules check the stored logs again.
func overviewDetections(ctx context.Context, c Config, auth Credentials, plans []openSearchFindingsPlan, out *Overview, tl overviewTimeline,
	runs []VerificationRun, marking bool, retro *ruleBook) *OverviewDetections {
	d := &OverviewDetections{Timeline: tl.buckets(), Rules: []OverviewRule{}, Levels: []OverviewTerm{}, Tactics: []OverviewTerm{},
		Techniques: []OverviewTerm{}, Sources: []OverviewTerm{}, Recent: []OverviewFinding{}, Groups: []OverviewDetectionGroup{},
		Attackers: []OverviewAttacker{}, Incidents: []OverviewIncident{}, records: &outcomeRecords{}, fired: map[string]*firedRule{}}
	read := map[string][]openSearchFinding{}
	budget := overviewFindingsBudget
	type ruleKey struct{ name, level string }
	type ruleStats struct {
		count, artex, unverified, retro int
		last                            time.Time
		sources                         overviewTally
		outcomes                        OverviewOutcomes
	}
	rules := map[ruleKey]*ruleStats{}
	groups := triageGroups{}
	levels, tactics, techniques, sources := overviewTally{}, overviewTally{}, overviewTally{}, overviewTally{}
	sourceFields := append([]string{out.Fields.SourceIP}, overviewFieldCandidates.sourceIP...)
	pathFields := append([]string{out.Fields.Path}, overviewFieldCandidates.path...)
	rows := make([][]findingAlert, len(plans))
	tags := map[string][]string{} // by rule id
	found := foundPairs{}
	for i, plan := range plans {
		findings, ok := read[plan.LogType]
		if !ok {
			raw, got, truncated, err := openSearchFindings(ctx, c, auth, plan.LogType, time.UnixMilli(plan.StartTime), time.UnixMilli(plan.EndTime), maxOpenSearchFindings, budget)
			if err != nil {
				out.Warnings = append(out.Warnings, "Security Analytics 탐지 결과를 읽지 못했습니다: "+err.Error())
				return nil
			}
			budget -= len(raw)
			d.Truncated = d.Truncated || truncated
			findings = got
			read[plan.LogType] = got
		}
		var missing int
		rows[i], missing = openSearchFindingAlerts(c, plan, "", "", findings, true)
		d.Missing += missing
		// After the call above, which names the aggregation rules.
		found.add(findings)
		for _, finding := range findings {
			for _, query := range finding.Queries {
				for _, tag := range query.Tags {
					if !slices.Contains(tags[query.ID], tag) {
						tags[query.ID] = append(tags[query.ID], tag)
					}
				}
			}
		}
	}
	if retro != nil {
		wait, cancel := ctx, context.CancelFunc(func() {})
		if retro.missedOnly {
			wait, cancel = context.WithTimeout(ctx, watchMissedWait)
		}
		again, retroOut, err := retroAgain(wait, c, auth, plans, retro, out.Start, out.End, retroFields(out.Fields), found, d.Truncated)
		cancel()
		d.Watch = retro.watch(out.Start, out.End)
		d.Watch.miss(again, out.Start, out.End)
		if retro.missedOnly {
			again, retroOut = make([][]findingAlert, len(plans)), nil
		}
		if d.Retro = retroOut; err != nil {
			out.Warnings = append(out.Warnings, "지난 로그를 다시 검사하지 못했습니다: "+err.Error())
		}
		for i := range plans {
			rows[i] = append(rows[i], again[i]...)
		}
		for id, def := range retro.defs {
			if tags[id] == nil {
				tags[id] = def.Tags
			}
		}
	}
	for _, matched := range rows {
		for _, alert := range matched {
			if alert.at.Before(out.Start) || !alert.at.Before(out.End) {
				continue
			}
			name, _ := alert.doc["rule_name"].(string)
			level, _ := alert.doc["severity"].(string)
			ruleID, _ := alert.doc["rule_id"].(string)
			d.Total++
			stats := rules[ruleKey{name, level}]
			if stats == nil {
				stats = &ruleStats{sources: overviewTally{}}
				rules[ruleKey{name, level}] = stats
			}
			stats.count++
			if alert.at.After(stats.last) {
				stats.last = alert.at
			}
			levels[level]++
			for _, tag := range tags[ruleID] {
				tag = strings.ToLower(tag)
				if m := overviewTechnique.FindStringSubmatch(tag); m != nil {
					techniques[strings.ToUpper(m[1])]++
				} else if tactic, ok := strings.CutPrefix(tag, "attack."); ok && slices.Contains(overviewTactics, tactic) {
					tactics[tactic]++
				}
			}
			slot := &d.Timeline[tl.index(d.Timeline, alert.at)]
			slot.Total++
			if slot.Levels == nil {
				slot.Levels = map[string]int{}
			}
			slot.Levels[level]++
			if alert.retro {
				d.Retro.Count++
				slot.Retro++
				stats.retro++
			}
			finding := OverviewFinding{Time: alert.at, Rule: name, Level: level, Index: alert.index, Run: overviewText(alert.doc, out.Fields.Run), Retro: alert.retro}
			for _, name := range sourceFields {
				if finding.SourceIP = overviewText(alert.doc, name); finding.SourceIP != "" {
					break
				}
			}
			for _, name := range pathFields {
				if finding.Path = overviewText(alert.doc, name); finding.Path != "" {
					break
				}
			}
			if finding.SourceIP != "" {
				sources[finding.SourceIP]++
				stats.sources[finding.SourceIP]++
			}
			origin := ""
			if marking {
				origin = requestOrigin(runs, finding.Run, alert.at)
			}
			switch origin {
			case OriginARTEX:
				stats.artex++
			case OriginUnverified:
				stats.unverified++
			}
			groups.add(name, level, finding.SourceIP, finding.Path, alert.at, origin, alert.retro)
			// The coverage says what the detectors are seen to catch.
			if !alert.retro {
				coverageFired(d.fired, ruleID, name, level, tags[ruleID], origin == OriginARTEX)
			}
			recon := slices.ContainsFunc(tags[ruleID], func(tag string) bool { return strings.EqualFold(tag, "attack.reconnaissance") })
			record := d.records.add(alert.doc, out.Fields, name, level, finding.SourceIP, finding.Path, origin, alert.at, recon)
			record.retro, record.docID = alert.retro, alert.docID
			d.Recent = append(d.Recent, finding)
		}
	}
	// With the requests classed, the successes are compared with their
	// paths' usual answers, then counted per rule and group.
	if paths := d.records.successPaths(); len(paths) > 0 && out.Fields.Path != "" && d.records.statusField != "" {
		medians, err := overviewPathSizes(ctx, c, auth, plans, out, out.Fields.Path, d.records.statusField, d.records.sizeField, paths)
		if err != nil {
			out.Warnings = append(out.Warnings, "탐지된 요청의 응답 크기를 경로의 평소 크기와 비교하지 못했습니다: "+err.Error())
		} else {
			d.records.markLarge(medians)
			d.SizeField = d.records.sizeField
		}
	}
	for _, r := range d.records.list {
		rules[ruleKey{r.rule, r.level}].outcomes.add(r)
		groups[[2]string{r.rule, r.sourceIP}].Outcomes.add(r)
	}
	for key, stats := range rules {
		d.Rules = append(d.Rules, OverviewRule{Name: key.name, Level: key.level, Count: stats.count, Last: stats.last,
			Artex: stats.artex, Unverified: stats.unverified, Retro: stats.retro, Sources: stats.sources.top(overviewRuleSources), Outcomes: stats.outcomes})
	}
	slices.SortFunc(d.Rules, func(a, b OverviewRule) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Level, b.Level))
	})
	// Every rule that matched is kept: the notices go through this list, and
	// one cut from it would never be told of. The page shows it a part at a time.
	d.Levels = levels.top(len(levels))
	d.Tactics, d.Techniques, d.Sources = tactics.top(len(tactics)), techniques.top(overviewTopN), sources.top(overviewTopN)
	slices.SortStableFunc(d.Recent, func(a, b OverviewFinding) int { return b.Time.Compare(a.Time) })
	d.Recent = d.Recent[:min(len(d.Recent), overviewRecent)]
	d.Groups, d.GroupsTruncated = groups.list()
	if d.Truncated {
		out.Warnings = append(out.Warnings, fmt.Sprintf("탐지 결과가 조회 한도(%d건)를 넘어 일부만 셌습니다. 기간을 좁혀 보세요", maxOpenSearchFindings))
	}
	return d
}
