package db

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

// OpenFinding is an open finding with what tells its requests apart in a log.
type OpenFinding struct {
	ID        int64  `json:"finding_id,string"`
	TaskID    int64  `json:"task_id,string"`
	Name      string `json:"name"`
	VulnClass string `json:"vulnclass"`
	Severity  string `json:"severity"`
	// Setting: the finding is about how the site is set up (missing headers, CORS), so
	// no request attacks it. Hard: the attack is an ordinary looking request, so a rule
	// that reads one request at a time cannot tell it from normal use.
	// Input: the attack travels in the query or the body, so a log without them cannot
	// show it.
	Setting  bool                           `json:"-"`
	Hard     bool                           `json:"hard"`
	Input    bool                           `json:"-"`
	Requests securitysource.FindingRequests `json:"-"`
}

const (
	gapRetests = 5 // latest retests of a finding whose time is searched
	// gapSlack covers the clocks of the target and of ARTEX.
	gapSlack = time.Minute
	// gapNoTask is searched before a finding whose task has no start time.
	gapNoTask = time.Hour
)

// settingKinds, hardKinds and inputKinds are kindRules' kinds; see OpenFinding. A finding that also
// is of another kind, which a request does show, is neither.
var (
	settingKinds = map[string]bool{"cors": true, "security-headers": true}
	hardKinds    = map[string]bool{"jwt-none": true, "captcha": true, "idor": true, "csrf": true, "weak-credentials": true}
	vagueKinds   = map[string]bool{"exposure": true, "access-control": true}
	inputKinds   = map[string]bool{"sql-injection": true, "nosql-injection": true, "xss": true, "ssrf": true, "xxe": true, "ssti": true,
		"command-injection": true, "open-redirect": true, "file-upload": true, "deserialization": true}
)

// requestRe finds the request lines in a finding's evidence.
var requestRe = regexp.MustCompile(`\b(?:GET|POST|PUT|PATCH|DELETE)\s+(?:https?://[^/\s]+|\.\.\.)?(/[^\s?#"'` + "`" + `<>)]+)`)

// requestSigns says whether requests that attack the finding exist and can be told apart.
func (s findingShape) requestSigns() (setting, hard bool) {
	settings := 0
	for kind := range s.kinds {
		switch {
		case settingKinds[kind]:
			settings++
		case hardKinds[kind]:
			hard = true
		case !vagueKinds[kind]:
			return false, false
		}
	}
	return settings > 0 && settings == len(s.kinds), hard
}

// inInput says whether the attack travels in the query or the body.
func (s findingShape) inInput() bool {
	for kind := range s.kinds {
		if inputKinds[kind] {
			return true
		}
	}
	return false
}

// requestPaths are the endpoints the finding is about; the evidence only counts when
// neither the name nor the summary has one.
func (s findingShape) requestPaths(evidence string) []string {
	if len(s.paths) > 0 {
		return s.paths
	}
	var requests strings.Builder
	for _, m := range requestRe.FindAllStringSubmatch(evidence, -1) {
		requests.WriteString(" " + m[1])
	}
	return pathsIn(requests.String())
}

// OpenFindings lists the findings neither closed nor dismissed, the latest first. Their
// requests reached the endpoints they name between the start of the diagnosis and the
// report, or during a retest.
func (d *DB) OpenFindings(ctx context.Context) ([]*OpenFinding, error) {
	rows, err := d.QueryContext(ctx, `SELECT f.id,COALESCE(f.task_id,0),f.name,f.vulnclass,f.summary,left(f.evidence,65536),f.severity,f.created_at,t.first_run_at,
 COALESCE((SELECT json_agg(json_build_object('Start',r.started_at,'End',r.finished_at)) FROM
  (SELECT started_at,finished_at FROM finding_retests WHERE finding_id=f.id AND started_at IS NOT NULL AND finished_at IS NOT NULL ORDER BY id DESC LIMIT $1) r),'[]')
 FROM findings f LEFT JOIN tasks t ON t.id=f.task_id
 WHERE f.status IN ('pending','in_progress','confirmed') ORDER BY f.id DESC`, gapRetests)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*OpenFinding{}
	for rows.Next() {
		var f OpenFinding
		var summary, evidence string
		var reported time.Time
		var started *time.Time
		var retests []byte
		if err := rows.Scan(&f.ID, &f.TaskID, &f.Name, &f.VulnClass, &summary, &evidence, &f.Severity, &reported, &started, &retests); err != nil {
			return nil, err
		}
		if started == nil || started.After(reported) {
			before := reported.Add(-gapNoTask)
			started = &before
		}
		shape := shapeOf(f.VulnClass, f.Name, summary)
		f.Setting, f.Hard = shape.requestSigns()
		f.Input = shape.inInput()
		f.Requests = securitysource.FindingRequests{ID: f.ID, Paths: shape.requestPaths(evidence)}
		if err := json.Unmarshal(retests, &f.Requests.Windows); err != nil {
			return nil, err
		}
		f.Requests.Windows = append(f.Requests.Windows, securitysource.TimeWindow{Start: *started, End: reported})
		for i, w := range f.Requests.Windows {
			f.Requests.Windows[i] = securitysource.TimeWindow{Start: w.Start.Add(-gapSlack), End: w.End.Add(gapSlack)}
		}
		out = append(out, &f)
	}
	return out, rows.Err()
}
