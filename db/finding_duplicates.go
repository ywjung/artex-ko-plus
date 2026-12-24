package db

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Duplicate candidates: findings of one task that look like the same vulnerability.
// Workers explore side by side and do not know what the others reported, so the same
// hole is registered under several names. The rule compares what a finding is about,
// not how it is worded, and only ever suggests; a person decides.

// kindRule recognises one kind of vulnerability in the class and the name of a finding.
// sitewide kinds are one setting of the whole site, so they need no common path.
type kindRule struct {
	kind     string
	sitewide bool
	re       *regexp.Regexp
}

var kindRules = []kindRule{
	{"jwt-none", true, regexp.MustCompile(`alg\s*[=:]\s*["']?none|none\s*알고리즘`)},
	{"cors", true, regexp.MustCompile(`\bcors|access-control-allow-origin`)},
	{"captcha", true, regexp.MustCompile(`captcha|캡차`)},
	{"security-headers", true, regexp.MustCompile(`security headers?|보안 헤더|content-security-policy|strict-transport-security|\bhsts\b|\bcsp\b`)},
	{"sql-injection", false, regexp.MustCompile(`sql\s*(injection|인젝션|주입)|\bsqli\b`)},
	{"nosql-injection", false, regexp.MustCompile(`nosql`)},
	{"xss", false, regexp.MustCompile(`\bxss\b|cross[- ]site scripting|크로스 사이트 스크립팅`)},
	{"csrf", false, regexp.MustCompile(`\bcsrf\b|cross[- ]site request`)},
	{"ssrf", false, regexp.MustCompile(`\bssrf\b|server[- ]side request`)},
	{"xxe", false, regexp.MustCompile(`\bxxe\b|xml external`)},
	{"ssti", false, regexp.MustCompile(`\bssti\b|template injection|템플릿 (인젝션|주입)`)},
	{"command-injection", false, regexp.MustCompile(`command injection|(명령어?|커맨드) (인젝션|주입|실행)|\brce\b|remote code`)},
	{"path-traversal", false, regexp.MustCompile(`traversal|\blfi\b|경로 (조작|탐색|순회)`)},
	{"open-redirect", false, regexp.MustCompile(`open redirect|오픈 리다이렉트`)},
	{"file-upload", false, regexp.MustCompile(`(file|unrestricted) upload|파일 업로드`)},
	{"deserialization", false, regexp.MustCompile(`deserializ|역직렬화`)},
	{"idor", false, regexp.MustCompile(`\bidor\b|\bbola\b|insecure direct object`)},
	{"exposure", false, regexp.MustCompile(`exposure|disclosure|directory listing|노출|유출|디렉터리 (리스트|리스팅|목록)`)},
	{"access-control", false, regexp.MustCompile(`access control|접근\s*제어|authorization|인가|미인증|무인증`)},
	{"weak-credentials", false, regexp.MustCompile(`(default|weak) (credential|password)|(기본|약한) (계정|비밀번호)`)},
}

var (
	cveRe  = regexp.MustCompile(`cve-\d{4}-\d{4,}`)
	urlRe  = regexp.MustCompile(`https?://[^/\s"'<>)]+`)
	pathRe = regexp.MustCompile(`(?:^|[\s"'(\[=,:` + "`" + `])/([a-z0-9_.~%{}:-]+(?:/[a-z0-9_.~%{}:-]+)*)`)
	wordRe = regexp.MustCompile(`[^\p{L}\p{N}]+`)
	idRe   = regexp.MustCompile(`^(\d+|\{[^}]*\}|:[a-z_]+|[0-9a-f]{8}-[0-9a-f-]{27})$`)
)

// sharedPrefixes say nothing about which endpoint is meant.
var sharedPrefixes = map[string]bool{"api": true, "rest": true, "v1": true, "v2": true, "v3": true}

// findingShape is what the comparison looks at.
type findingShape struct {
	kinds    map[string]bool // kind → sitewide
	paths    []string
	fallback string
}

func shapeOf(vulnclass, name, summary string) findingShape {
	title := strings.ToLower(vulnclass + " " + name)
	s := findingShape{kinds: map[string]bool{}}
	for _, r := range kindRules {
		if r.re.MatchString(title) {
			s.kinds[r.kind] = r.sitewide
		}
	}
	for _, cve := range cveRe.FindAllString(title, -1) {
		s.kinds[cve] = false
	}
	if len(s.kinds) == 0 {
		s.fallback = wordRe.ReplaceAllString(strings.ToLower(vulnclass), "")
	}
	// The name says which endpoint the finding is about. The summary often mentions
	// neighbours as well, so it only counts when the name has no path.
	if s.paths = pathsIn(name); len(s.paths) == 0 {
		s.paths = pathsIn(summary)
	}
	return s
}

func pathsIn(text string) []string {
	text = urlRe.ReplaceAllString(strings.ToLower(text), " ")
	var out []string
	for _, m := range pathRe.FindAllStringSubmatch(text, -1) {
		var parts []string
		for _, part := range strings.Split(strings.TrimRight(m[1], ".:"), "/") {
			if idRe.MatchString(part) {
				part = "{id}"
			}
			parts = append(parts, part)
		}
		if len(parts) == 1 && sharedPrefixes[parts[0]] {
			continue
		}
		if p := "/" + strings.Join(parts, "/"); p != "/" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// sameSpot returns the path both lists point at. A folder covers what is below it.
func sameSpot(a, b []string) string {
	for _, x := range a {
		for _, y := range b {
			if x == y || strings.HasPrefix(y, x+"/") {
				return x
			}
			if strings.HasPrefix(x, y+"/") {
				return y
			}
		}
	}
	return ""
}

// similar reports whether two findings look like the same vulnerability, and at which
// path. The path is empty for a problem of the whole site.
func (s findingShape) similar(o findingShape) (path string, ok bool) {
	path = sameSpot(s.paths, o.paths)
	for kind, sitewide := range s.kinds {
		if _, both := o.kinds[kind]; !both {
			continue
		}
		if path != "" || sitewide {
			return path, true
		}
		// The same CVE without any path is the same component.
		if strings.HasPrefix(kind, "cve-") && len(s.paths)+len(o.paths) == 0 {
			return "", true
		}
	}
	return path, path != "" && s.fallback != "" && s.fallback == o.fallback
}

// SimilarFinding is one finding of a duplicate suggestion.
type SimilarFinding struct {
	ID        int64     `json:"id"`
	TaskID    int64     `json:"task_id"`
	NodeID    int64     `json:"node_id,omitempty"`
	VulnClass string    `json:"vulnclass"`
	Name      string    `json:"name"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`

	summary string
}

func (f SimilarFinding) shape() findingShape { return shapeOf(f.VulnClass, f.Name, f.summary) }

func (d *DB) similarRows(ctx context.Context, where string, args ...any) ([]SimilarFinding, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, COALESCE(node_id,0), vulnclass, COALESCE(NULLIF(name,''),vulnclass), severity, status, created_at, summary
		FROM findings WHERE task_id IS NOT NULL AND `+where+` ORDER BY id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SimilarFinding
	for rows.Next() {
		var f SimilarFinding
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity, &f.Status, &f.CreatedAt, &f.summary); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// FindSimilarFindings returns the findings of the task that a new one may repeat. A
// finding that was fixed does not count: seeing it again is news.
func (d *DB) FindSimilarFindings(ctx context.Context, taskID int64, vulnclass, name, summary string) ([]SimilarFinding, error) {
	known, err := d.similarRows(ctx, `task_id=$1 AND status NOT IN ('duplicate','fixed','resolved')`, taskID)
	if err != nil {
		return nil, err
	}
	shape := shapeOf(vulnclass, name, summary)
	return slices.DeleteFunc(known, func(f SimilarFinding) bool {
		_, ok := shape.similar(f.shape())
		return !ok
	}), nil
}

// SimilarFindings is FindSimilarFindings for the task of this exploration.
func (s *ExplorationStore) SimilarFindings(ctx context.Context, vulnclass, name, summary string) ([]SimilarFinding, error) {
	taskID, err := s.TaskID()
	if err != nil || taskID <= 0 {
		return nil, err
	}
	return s.db.FindSimilarFindings(ctx, taskID, vulnclass, name, summary)
}

// DuplicateGroup is a set of findings of one task that look like one vulnerability.
type DuplicateGroup struct {
	TaskID int64  `json:"task_id"`
	Path   string `json:"path,omitempty"` // where they meet; empty for the whole site
	KeepID int64  `json:"keep_id"`        // suggestion: the most severe one, then the oldest
	// Findings in the order they were registered.
	Findings []SimilarFinding `json:"findings"`
}

// DuplicateGroups suggests duplicates among the open findings, of one task or of all
// (taskID 0). Pairs that a person declared different are left alone.
func (d *DB) DuplicateGroups(ctx context.Context, taskID int64) ([]DuplicateGroup, error) {
	all, err := d.similarRows(ctx, `($1=0 OR task_id=$1) AND status NOT IN ('duplicate','false_positive')`, taskID)
	if err != nil {
		return nil, err
	}
	distinct, err := d.distinctPairs(ctx)
	if err != nil {
		return nil, err
	}
	return groupDuplicates(all, distinct), nil
}

// distinctPairs are the findings a person declared different, as (lower id, higher id).
func (d *DB) distinctPairs(ctx context.Context) (map[[2]int64]bool, error) {
	rows, err := d.QueryContext(ctx, `SELECT low_id, high_id FROM finding_distinct_pairs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	distinct := map[[2]int64]bool{}
	for rows.Next() {
		var p [2]int64
		if err := rows.Scan(&p[0], &p[1]); err != nil {
			return nil, err
		}
		distinct[p] = true
	}
	return distinct, rows.Err()
}

// groupDuplicates joins each finding (in id order) to the first group in which it is
// similar to one member and declared different from none.
func groupDuplicates(all []SimilarFinding, distinct map[[2]int64]bool) []DuplicateGroup {
	type open struct {
		DuplicateGroup
		shapes []findingShape
	}
	var groups []*open
next:
	for _, f := range all {
		shape := f.shape()
	group:
		for _, g := range groups {
			if g.TaskID != f.TaskID {
				continue
			}
			path, found := "", false
			for i, member := range g.Findings {
				if distinct[[2]int64{member.ID, f.ID}] {
					continue group
				}
				if p, ok := g.shapes[i].similar(shape); ok && !found {
					path, found = p, true
				}
			}
			if !found {
				continue
			}
			if len(g.Findings) == 1 || len(path) < len(g.Path) {
				g.Path = path
			}
			g.Findings, g.shapes = append(g.Findings, f), append(g.shapes, shape)
			continue next
		}
		groups = append(groups, &open{DuplicateGroup{TaskID: f.TaskID, Findings: []SimilarFinding{f}}, []findingShape{shape}})
	}
	rank := []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow}
	out := []DuplicateGroup{}
	for _, g := range groups {
		if len(g.Findings) < 2 {
			continue
		}
		g.KeepID = slices.MinFunc(g.Findings, func(a, b SimilarFinding) int {
			return slices.Index(rank, a.Severity) - slices.Index(rank, b.Severity)
		}).ID
		out = append(out, g.DuplicateGroup)
	}
	return out
}

// MarkFindingsDistinct records that the given findings are different vulnerabilities, so
// that they are not suggested as duplicates of each other again.
func (d *DB) MarkFindingsDistinct(ctx context.Context, ids []int64) error {
	_, err := d.ExecContext(ctx, `INSERT INTO finding_distinct_pairs (low_id, high_id)
		SELECT a.id, b.id FROM findings a JOIN findings b ON a.id < b.id
		WHERE a.id = ANY($1::bigint[]) AND b.id = ANY($1::bigint[]) ON CONFLICT DO NOTHING`, ids)
	return err
}
