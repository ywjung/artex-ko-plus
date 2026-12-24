// Package report renders what ARTEX hands over: a task's report, findings
// exports and the SIEM period report.
package report

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/cvecheck"
	"github.com/Autumn-27/artex/db"
)

// Task is a task's report. The screen shows it as is (GET
// /api/tasks/{id}/report); Markdown writes it as a document.
type Task struct {
	ID          int64      `json:"id"`
	Title       string     `json:"title"`
	Goal        string     `json:"goal"`
	Status      string     `json:"status"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	GeneratedAt time.Time  `json:"generated_at"`
	// Findings that stand, the worst first; Excluded are those found to be
	// wrong or to repeat another.
	Findings []Finding `json:"findings"`
	Excluded []Finding `json:"excluded"`
	Assets   int       `json:"assets"` // in the task's scope
	CVE      []CVE     `json:"cve"`
	Scope    Scope     `json:"scope"`
	// ForSharing: the evidence and the steps to reproduce were left out (Shared).
	ForSharing bool `json:"for_sharing,omitempty"`
}

// Finding is a finding in a task's report.
type Finding struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	VulnClass string    `json:"vulnclass"`
	CWE       string    `json:"cwe"`
	CVSS      string    `json:"cvss,omitempty"` // a CVSS 3.1 base vector, with its score
	CVSSScore *float64  `json:"cvss_score,omitempty"`
	Severity  string    `json:"severity"`
	Status    string    `json:"status"`
	Summary   string    `json:"summary"`
	Evidence  string    `json:"evidence"`
	Report    string    `json:"report"` // Markdown the report agent wrote; may be empty
	FoundAt   time.Time `json:"found_at"`
	// Confidence says how it was found: observed, inferred, or "" when that
	// was not recorded.
	Confidence string `json:"confidence"`
	// ReportStale: the evidence changed after Report was written.
	ReportStale bool `json:"report_stale"`
	// ReportUnversioned: it is not known from which evidence Report was written.
	ReportUnversioned bool `json:"report_unversioned"`
	// Retest is the last one that came to a verdict, and RetestFlag what it
	// says of Status (db.RetestRecurred).
	Retest     *Retest `json:"retest,omitempty"`
	RetestFlag string  `json:"retest_flag,omitempty"`
	// Of an accepted risk, why and until when; of an open finding, its deadline.
	AcceptedReason string     `json:"accepted_reason,omitempty"`
	AcceptedUntil  *time.Time `json:"accepted_until,omitempty"`
	DueAt          *time.Time `json:"due_at,omitempty"`
}

type Retest struct {
	Verdict string    `json:"verdict"` // reproduced, fixed or inconclusive
	At      time.Time `json:"at"`
}

// CVE is where a scanned program stands (see cvecheck).
type CVE struct {
	Target    string    `json:"target"`
	Version   string    `json:"version"`
	Rounds    int       `json:"rounds"`
	First     int       `json:"first"` // known vulnerabilities in the first round
	Now       int       `json:"now"`
	ScannedAt time.Time `json:"scanned_at"`
}

// SetFindings puts a task's findings where they belong in the report, with the
// last verdict a retest of each came to.
func (t *Task) SetFindings(found []*db.DBFinding, retests map[int64]*db.LastFindingRetest) {
	t.Findings, t.Excluded, t.Scope.Areas = []Finding{}, []Finding{}, []ScopeArea{}
	found = append([]*db.DBFinding(nil), found...)
	sortFindingsForExport(found)
	for _, f := range found {
		item := Finding{ID: f.ID, Name: findingTitle(f), VulnClass: f.VulnClass, CWE: f.CWE, Severity: f.Severity, Status: nz(f.Status, db.FindingPending),
			Summary: strings.TrimSpace(f.Summary), Evidence: strings.TrimSpace(f.Evidence), Report: koreanSections(strings.TrimSpace(f.Report)), FoundAt: f.CreatedAt,
			Confidence: f.Confidence, ReportStale: f.ReportStale(), ReportUnversioned: f.ReportUnversioned(), RetestFlag: f.RetestFlag,
			AcceptedReason: f.AcceptedReason, AcceptedUntil: f.AcceptedUntil, DueAt: f.DueAt}
		if score, ok := db.CVSSScore(f.CVSS); ok {
			item.CVSS, item.CVSSScore = f.CVSS, &score
		}
		if r := retests[f.ID]; r != nil {
			item.Retest = &Retest{Verdict: r.Verdict, At: r.FinishedAt}
		}
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingDuplicate {
			t.Excluded = append(t.Excluded, item)
		} else {
			t.Findings = append(t.Findings, item)
		}
	}
}

// SetCVE puts the task's CVE checks in the report, one line for each target.
func (t *Task) SetCVE(targets []cvecheck.Progress) {
	t.CVE = []CVE{}
	for _, p := range targets {
		if len(p.Rounds) == 0 {
			continue
		}
		last := p.Rounds[len(p.Rounds)-1]
		t.CVE = append(t.CVE, CVE{Target: p.Target, Version: last.Version, Rounds: len(p.Rounds), First: p.Rounds[0].Total, Now: last.Total, ScannedAt: last.ScannedAt})
	}
}

func handled(status string) bool { return status == db.FindingResolved || status == db.FindingFixed }

// severityLevels are the levels from the worst; "" stands for any other.
var severityLevels = []string{"critical", "high", "medium", "low", ""}

func severityName(level string) string {
	switch level {
	case "critical":
		return "심각"
	case "high":
		return "높음"
	case "medium":
		return "중간"
	case "low":
		return "낮음"
	}
	return "미평가"
}

var statusNames = map[string]string{
	db.FindingPending: "처리 대기", db.FindingInProgress: "처리 중", db.FindingConfirmed: "확인됨", db.FindingResolved: "처리됨",
	db.FindingFixed: "수정됨", db.FindingFalsePositive: "오탐", db.FindingIgnored: "무시", db.FindingDuplicate: "중복", db.FindingRiskAccepted: "위험 수용",
}

func statusName(key string) string { return nz(statusNames[key], key) }

var verdictNames = map[string]string{"reproduced": "재현됨", "fixed": "수정됨", "inconclusive": "확인 불가"}

// proofName is confidenceLabel for a report that tells of a missing value too.
func proofName(confidence string) string { return nz(confidenceLabel(confidence), "표시 없음") }

// statusText is the finding's state, with what a later retest says against it.
func (f *Finding) statusText() string {
	switch f.RetestFlag {
	case db.RetestRecurred:
		return statusName(f.Status) + " (수정 후 재현)"
	case db.RetestConflict:
		return statusName(f.Status) + " (재검증에서는 재현됨)"
	}
	return statusName(f.Status)
}

// proof says in lines how sure the findings are: what was reproduced, what
// retests found, and whose detail is out of date or may be.
func proof(findings []Finding) string {
	seen, verdicts, retested, stale, unversioned := map[string]int{}, map[string]int{}, 0, 0, 0
	for _, f := range findings {
		seen[proofName(f.Confidence)]++
		if f.Retest != nil {
			verdicts[f.Retest.Verdict]++
			retested++
		}
		if f.ReportStale {
			stale++
		}
		if f.ReportUnversioned {
			unversioned++
		}
	}
	out := fmt.Sprintf("- **재현 여부**: 재현 확인 %d건 · 추정 %d건 · 표시 없음 %d건\n", seen["재현 확인"], seen["추정"], seen["표시 없음"])
	if retested == 0 {
		out += "- **재검증**: 결론이 난 재검증 없음\n"
	} else {
		out += fmt.Sprintf("- **재검증**: %d건 (재현됨 %d건 · 수정됨 %d건 · 확인 불가 %d건)\n", retested, verdicts["reproduced"], verdicts["fixed"], verdicts["inconclusive"])
	}
	if stale > 0 {
		out += fmt.Sprintf("- **갱신 필요**: 상세 보고서 %d건은 쓴 뒤에 증거가 바뀌었습니다\n", stale)
	}
	if unversioned > 0 {
		out += fmt.Sprintf("- **확인 필요**: 상세 보고서 %d건은 어느 증거로 썼는지 기록이 없습니다\n", unversioned)
	}
	return out
}

// Markdown writes the report with its times in zone. What the findings hold is
// shown as written; only their detail reports are Markdown, made part of this
// one.
func (t *Task) Markdown(zone *time.Location) string {
	var b strings.Builder
	at := func(v time.Time) string { return v.In(zone).Format("2006-01-02 15:04") }
	fmt.Fprintf(&b, "# 침투 테스트 보고서: %s\n\n", markdownText(nz(t.Title, "이름 없는 작업")))
	fmt.Fprintf(&b, "- **작업 목표**: %s\n", markdownText(nz(t.Goal, "(지정되지 않음)")))
	if t.Assets > 0 {
		fmt.Fprintf(&b, "- **테스트 범위**: 자산 %d개\n", t.Assets)
	}
	end := "진행 중"
	if t.FinishedAt != nil {
		end = at(*t.FinishedAt)
	}
	fmt.Fprintf(&b, "- **진단 기간**: %s ~ %s\n", at(t.StartedAt), end)
	fmt.Fprintf(&b, "- **작성 시각**: %s (%s)\n", at(t.GeneratedAt), zone)
	if t.ForSharing {
		b.WriteString("- **공유용**: 원본 요청·응답과 증거, 재현 절차를 뺐습니다. 필요하면 작성한 곳에 요청하세요\n")
	}
	b.WriteString("\n")

	b.WriteString("## 요약\n\n")
	if len(t.Findings) == 0 {
		b.WriteString("등록된 취약점이 없습니다.\n\n")
	} else {
		total, done, all := map[string]int{}, map[string]int{}, 0
		for _, f := range t.Findings {
			total[severityName(f.Severity)]++
			if handled(f.Status) {
				done[severityName(f.Severity)]++
				all++
			}
		}
		fmt.Fprintf(&b, "등록된 취약점은 **%d건**이고, 이 가운데 **%d건**을 처리했습니다.\n\n%s\n", len(t.Findings), all, proof(t.Findings))
		b.WriteString("| 심각도 | 취약점 | 처리함 |\n| --- | ---: | ---: |\n")
		for _, level := range severityLevels {
			if name := severityName(level); level != "" || total[name] > 0 {
				fmt.Fprintf(&b, "| %s | %d | %d |\n", name, total[name], done[name])
			}
		}
		b.WriteString("\n")
	}

	if len(t.Findings) > 0 {
		headings := make([]string, len(t.Findings))
		b.WriteString("## 취약점 목록\n\n| 번호 | 심각도 | 취약점 | 재현 여부 | 상태 |\n| ---: | --- | --- | --- | --- |\n")
		for i, f := range t.Findings {
			headings[i] = fmt.Sprintf("%d. [%s] %s", i+1, severityName(f.Severity), oneLine(f.Name))
			fmt.Fprintf(&b, "| %d | %s | [%s](#%s) | %s | %s |\n", i+1, severityName(f.Severity), markdownText(f.Name), headingSlug(headings[i]), proofName(f.Confidence), markdownText(f.statusText()))
		}
		b.WriteString("\n## 취약점 상세\n\n")
		for i, f := range t.Findings {
			fmt.Fprintf(&b, "### %s\n\n", markdownText(headings[i]))
			if f.VulnClass != "" {
				fmt.Fprintf(&b, "- **유형**: %s\n", markdownText(f.VulnClass))
			}
			if f.CWE != "" {
				fmt.Fprintf(&b, "- **CWE**: %s\n", markdownText(f.CWE))
			}
			b.WriteString(cvssLine(f.CVSS))
			fmt.Fprintf(&b, "- **상태**: %s\n- **재현 여부**: %s\n", markdownText(f.statusText()), proofName(f.Confidence))
			if f.Retest != nil {
				fmt.Fprintf(&b, "- **마지막 재검증**: %s (%s)\n", nz(verdictNames[f.Retest.Verdict], f.Retest.Verdict), at(f.Retest.At))
			}
			b.WriteString(decisionLines(f.AcceptedReason, f.AcceptedUntil, f.DueAt, t.GeneratedAt, func(v time.Time) string { return v.In(zone).Format("2006-01-02") }))
			fmt.Fprintf(&b, "- **발견 시각**: %s\n- **취약점 번호**: %d\n\n", at(f.FoundAt), f.ID)
			if f.Summary != "" {
				b.WriteString(plainLines(f.Summary) + "\n\n")
			}
			if f.Report != "" {
				b.WriteString(reportNote(f.ReportStale, f.ReportUnversioned))
				b.WriteString(embedMarkdown(f.Report, 4) + "\n\n")
			}
			if f.Evidence != "" {
				b.WriteString("#### 발견 당시 증거\n\n" + codeBlock(f.Evidence) + "\n\n")
			}
		}
	}

	b.WriteString(t.Scope.markdown())
	if len(t.CVE) > 0 {
		b.WriteString("## 알려진 취약점(CVE) 점검\n\n프로그램에 든 라이브러리와 OS 패키지를 버전으로 확인한 결과입니다.\n\n")
		b.WriteString("| 대상 | 버전 | 점검 | 처음 | 지금 | 마지막 점검 |\n| --- | --- | ---: | ---: | ---: | --- |\n")
		for _, c := range t.CVE {
			fmt.Fprintf(&b, "| %s | %s | %d회 | %d건 | %d건 | %s |\n", markdownText(c.Target), markdownText(c.Version), c.Rounds, c.First, c.Now, at(c.ScannedAt))
		}
		b.WriteString("\n")
	}
	if len(t.Excluded) > 0 {
		b.WriteString("## 제외한 취약점\n\n오탐이나 중복으로 정해 위의 건수에 넣지 않은 것입니다.\n\n")
		for _, f := range t.Excluded {
			fmt.Fprintf(&b, "- %s (%s, 취약점 번호 %d)\n", markdownText(f.Name), f.statusText(), f.ID)
		}
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func oneLine(text string) string { return strings.Join(strings.Fields(text), " ") }

// headingSlug is the anchor Markdown viewers give a heading, the screen's own
// among them (headingSlug in web/src/lib/help-docs.ts).
func headingSlug(heading string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == ' ':
			return '-'
		case r == '_', r == '-', unicode.In(r, unicode.L, unicode.N, unicode.M):
			return unicode.ToLower(r)
		}
		return -1
	}, oneLine(heading))
}

// plainLines writes text as a paragraph that keeps its line breaks.
func plainLines(text string) string {
	var lines []string
	for _, line := range strings.Split(text, "\n") {
		if line = markdownLine(line); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\\\n")
}

var backticks = regexp.MustCompile("`+")

// codeBlock shows text as written, whatever fences it holds.
func codeBlock(text string) string {
	fence := "```"
	for _, run := range backticks.FindAllString(text, -1) {
		if len(run) >= len(fence) {
			fence = run + "`"
		}
	}
	return fence + "text\n" + text + "\n" + fence
}

var (
	mdHeading = regexp.MustCompile(`^ {0,3}(#{1,6})[ \t]+(.*)$`)
	mdFence   = regexp.MustCompile("^[ \t]*(?:[-*+>][ \t]+|[0-9]+[.)][ \t]+)*(`{3,}|~{3,})(.*)$")
)

// fencedLines says which lines are code blocks, their fences included, and
// gives the fence of a block that is left open.
func fencedLines(lines []string) (code []bool, open string) {
	code = make([]bool, len(lines))
	for i, line := range lines {
		m := mdFence.FindStringSubmatch(line)
		switch {
		case open != "":
			code[i] = true
			if m != nil && m[1][0] == open[0] && len(m[1]) >= len(open) && strings.TrimSpace(m[2]) == "" {
				open = ""
			}
		case m != nil && (m[1][0] != '`' || !strings.Contains(m[2], "`")):
			code[i], open = true, m[1]
		}
	}
	return code, open
}

// The report agent's prompt (agent/promptcatalog.go) names the sections in
// Chinese, and the agent keeps some of the names, whole or in part, at times
// with no space after the #.
var (
	hanHeading  = regexp.MustCompile(`^(#{2,6})[ \t]*(.*\p{Han}.*)$`)
	hanSections = []struct{ part, name string }{
		{"概述", "개요"}, {"受影响", "영향 범위"}, {"危害", "영향과 위험"}, {"复现", "재현 단계"}, {"证据", "증거"}, {"根因", "근본 원인 분석"}, {"修复", "수정 권고"},
	}
	hanLabels = strings.NewReplacer("严重等级", "심각도", "严重度", "심각도")
)

// koreanSections gives a detail report's sections their Korean names.
func koreanSections(text string) string {
	lines := strings.Split(text, "\n")
	code, _ := fencedLines(lines)
	for i, line := range lines {
		if code[i] {
			continue
		}
		if h := hanHeading.FindStringSubmatch(line); h != nil {
			for _, section := range hanSections {
				if strings.Contains(h[2], section.part) {
					line = h[1] + " " + section.name
					break
				}
			}
		}
		lines[i] = hanLabels.Replace(line)
	}
	return strings.Join(lines, "\n")
}

// embedMarkdown makes a Markdown document part of another: its own title goes,
// its headings start at level, a code block it leaves open is closed, and HTML
// in it is shown and not read.
func embedMarkdown(text string, level int) string {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(text), "\r\n", "\n"), "\n")
	if m := mdHeading.FindStringSubmatch(lines[0]); m != nil && len(m[1]) == 1 {
		lines = lines[1:]
	}
	code, open := fencedLines(lines)
	top := 6
	for i, line := range lines {
		if h := mdHeading.FindStringSubmatch(line); h != nil && !code[i] {
			top = min(top, len(h[1]))
		}
	}
	for i, line := range lines {
		if code[i] {
			continue
		}
		line = showHTML(line)
		if h := mdHeading.FindStringSubmatch(line); h != nil {
			line = strings.Repeat("#", min(6, level+len(h[1])-top)) + " " + h[2]
		}
		lines[i] = line
	}
	out := strings.TrimSpace(strings.Join(lines, "\n"))
	if open != "" {
		out += "\n" + open
	}
	return out
}

var (
	mdCode = regexp.MustCompile("`+")
	mdLink = regexp.MustCompile(`^<(https?://|mailto:)[^\s<>]*>`)
	mdTag  = regexp.MustCompile(`^<[A-Za-z/!?]`)
)

// showHTML keeps a line's HTML from being read as such, outside its `code`.
func showHTML(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		rest := line[i:]
		switch {
		case rest[0] == '\\' && len(rest) > 1:
			b.WriteString(rest[:2])
			i += 2
		case rest[0] == '`':
			run := mdCode.FindString(rest)
			size := len(run)
			for _, at := range mdCode.FindAllStringIndex(rest[size:], -1) {
				if at[1]-at[0] == len(run) {
					size += at[1]
					break
				}
			}
			b.WriteString(rest[:size])
			i += size
		case rest[0] == '<' && mdLink.MatchString(rest):
			link := mdLink.FindString(rest)
			b.WriteString(link)
			i += len(link)
		case rest[0] == '<' && mdTag.MatchString(rest):
			b.WriteString("&lt;")
			i++
		default:
			b.WriteByte(rest[0])
			i++
		}
	}
	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
