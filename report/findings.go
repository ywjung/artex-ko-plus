package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 취약점 페이지의 「내보내기」용 렌더링: 여러 건의 findings 테이블 행을 요약 Markdown,
// 개별 Markdown, 또는 CSV 로 렌더링한다. JSON 은 server 계층이 DTO 로 직접 직렬화하므로
// 여기서는 다루지 않는다.

// sortFindingsForExport 는 심각도 내림차순, 그다음 시각 역순으로 정렬한다. 요약 보고서의 그룹화와 동일하다.
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(fs[i].Severity), severityRank(fs[j].Severity)
		if ri != rj {
			return ri < rj // 값이 작을수록 심각하다
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// severityRank places a level, the worst first and any it does not know last.
func severityRank(level string) int {
	if i := slices.Index(severityLevels, level); i >= 0 {
		return i
	}
	return len(severityLevels)
}

// findingTitle 은 취약점의 사람이 읽을 수 있는 제목을 고른다: 이름 → 유형 → 「미분류」.
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "미분류"))
}

// 상세 보고서 앞에 붙이는 안내: 쓴 뒤에 증거가 바뀐 것과, 어느 증거로 썼는지 모르는 것.
const (
	staleReport       = "**갱신 필요**: 아래 내용을 쓴 뒤에 트래픽 증거가 바뀌었습니다. 지금 증거와 다를 수 있습니다.\n\n"
	unversionedReport = "**확인 필요**: 아래 내용을 어느 트래픽 증거로 썼는지 기록이 없습니다. 지금 증거와 맞는지 확인하세요.\n\n"
)

func reportNote(stale, unversioned bool) string {
	switch {
	case stale:
		return staleReport
	case unversioned:
		return unversionedReport
	}
	return ""
}

// confidenceLabel 은 저장된 재현 여부 값을 보고서에 쓸 한국어로 바꾼다.
// 빈 값(표시 없음)은 빈 문자열을 돌려주어 호출부에서 생략하게 한다.
func confidenceLabel(c string) string {
	switch c {
	case "observed":
		return "재현 확인"
	case "inferred":
		return "추정"
	default:
		return ""
	}
}

// decisionLines are the lines on what was decided about a finding: why its risk is
// accepted and until when, or by when it is to be handled. day writes a date.
func decisionLines(reason string, until, due *time.Time, now time.Time, day func(time.Time) string) string {
	var out string
	if reason != "" {
		end := "기한 없음"
		if until != nil {
			end = day(*until) + "까지"
		}
		out += fmt.Sprintf("- **위험 수용 이유**: %s (%s)\n", markdownText(oneLine(reason)), end)
	}
	if due != nil {
		out += "- **조치 기한**: " + day(*due)
		if due.Before(now) {
			out += " (지남)"
		}
		out += "\n"
	}
	return out
}

// cvssLine is the line on a finding's score, "" when it has none.
func cvssLine(vector string) string {
	score, ok := db.CVSSScore(vector)
	if !ok {
		return ""
	}
	name := "없음"
	if level := db.CVSSSeverity(score); level != "" {
		name = severityName(level)
	}
	return fmt.Sprintf("- **CVSS 3.1**: %.1f (%s) `%s`\n", score, name, vector)
}

func localDay(t time.Time) string { return t.Local().Format("2006-01-02") }

// dayCell is a date in a CSV cell, empty when there is none.
func dayCell(t *time.Time) string {
	if t == nil {
		return ""
	}
	return localDay(*t)
}

// FindingsMarkdown 은 여러 건의 findings 를 하나의 요약 보고서로 통합한다(요약 + 심각도별
// 그룹화, 각 건은 유형/상태/소속 작업/증거/상세 보고서를 포함).
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# 취약점 요약 보고서\n\n")
	fmt.Fprintf(&b, "- **생성 시각**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **취약점 총계**: %d건\n\n", len(items))

	// 요약: 심각도별 집계.
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString("## 요약\n\n")
	b.WriteString("| 심각도 | 개수 |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "심각"}, {"high", "높음"}, {"medium", "중간"}, {"low", "낮음"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	b.WriteString("\n")

	// 재현 여부 집계: 직접 재현한 건과 추정한 건을 나눠, 재검증 범위를 가늠하게 한다.
	var observed, inferred int
	for _, f := range items {
		switch f.Confidence {
		case "observed":
			observed++
		case "inferred":
			inferred++
		}
	}
	if observed > 0 || inferred > 0 {
		fmt.Fprintf(&b, "- **재현 여부**: 재현 확인 %d건 · 추정 %d건 · 표시 없음 %d건\n\n",
			observed, inferred, len(items)-observed-inferred)
	}

	if len(items) == 0 {
		b.WriteString("_일치하는 취약점이 없습니다._\n")
		return b.String()
	}

	b.WriteString("## 취약점 상세\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **유형**: %s\n", f.VulnClass)
		}
		if f.CWE != "" {
			fmt.Fprintf(&b, "- **CWE**: %s\n", f.CWE)
		}
		b.WriteString(cvssLine(f.CVSS))
		fmt.Fprintf(&b, "- **상태**: %s\n", nz(f.Status, "pending"))
		if c := confidenceLabel(f.Confidence); c != "" {
			fmt.Fprintf(&b, "- **재현 여부**: %s\n", c)
		}
		b.WriteString(decisionLines(f.AcceptedReason, f.AcceptedUntil, f.DueAt, generatedAt, localDay))
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **소속 작업**: %s\n", desc)
		}
		fmt.Fprintf(&b, "- **발견 시각**: %s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**증거:**\n\n```\n%s\n```\n\n", e)
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			b.WriteString("**상세 보고서:**\n\n")
			b.WriteString(reportNote(f.ReportStale(), f.ReportUnversioned()))
			b.WriteString(rep)
			b.WriteString("\n\n")
		}
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	return b.String()
}

// SingleFindingMarkdown 은 개별 취약점을 독립된 Markdown 한 건으로 렌더링한다(「취약점 하나당 파일 하나」 묶음에 사용).
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **유형**: %s\n", f.VulnClass)
	}
	if f.CWE != "" {
		fmt.Fprintf(&b, "- **CWE**: %s\n", f.CWE)
	}
	b.WriteString(cvssLine(f.CVSS))
	fmt.Fprintf(&b, "- **심각도**: %s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **상태**: %s\n", nz(f.Status, "pending"))
	if c := confidenceLabel(f.Confidence); c != "" {
		fmt.Fprintf(&b, "- **재현 여부**: %s\n", c)
	}
	b.WriteString(decisionLines(f.AcceptedReason, f.AcceptedUntil, f.DueAt, generatedAt, localDay))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **소속 작업**: %s\n", desc)
	}
	fmt.Fprintf(&b, "- **발견 시각**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **생성 시각**: %s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## 개요\n\n%s\n\n", s)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## 증거\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## 상세 보고서\n\n")
		b.WriteString(reportNote(f.ReportStale(), f.ReportUnversioned()))
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 은 「취약점 하나당 파일 하나」를 위해 안전한 .md 파일 이름을 생성한다.
// 예: `critical_SQL주입_#123.md`. 경로 구분자와 제어 문자를 제거하여 zip 내 비정상 경로를 막는다.
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 방어적 처리: 경로를 한 번 더 벗겨 zip slip 을 차단한다.
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	return name + ".md"
}

// FindingsCSV 는 여러 건의 findings 를 CSV 로 렌더링한다(UTF-8 BOM 포함, Excel 이 한글을
// 올바르게 인식하도록). 긴 report/evidence 전문은 담지 않고 요약 성격의 필드만 넣는다.
// 전문이 필요하면 Markdown/JSON 으로 내보낸다.
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "이름", "유형", "CWE", "심각도", "상태", "재현 여부", "소속 작업", "발견 시각", "개요", "트래픽 증거 개수", "트래픽 증거 ID", "조치 기한", "위험 수용 이유", "위험 수용 기한", "CVSS 점수", "CVSS 벡터"})
	for _, f := range items {
		score := ""
		if v, ok := db.CVSSScore(f.CVSS); ok {
			score = fmt.Sprintf("%.1f", v)
		}
		_ = w.Write([]string{
			fmt.Sprintf("%d", f.ID),
			findingTitle(f),
			f.VulnClass,
			f.CWE,
			nz(f.Severity, "info"),
			nz(f.Status, "pending"),
			confidenceLabel(f.Confidence),
			f.TaskDescription,
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			strings.TrimSpace(f.Summary),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
			dayCell(f.DueAt), f.AcceptedReason, dayCell(f.AcceptedUntil), score, f.CVSS,
		})
	}
	w.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.ReportStale()
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## 관련 트래픽 증거\n\n")
	fmt.Fprintf(&out, "증거 버전: %d, 바인딩 개수: %d.\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("증거가 변경되어 상세 보고서를 갱신해야 합니다.\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **증거 #%d · %s**: `%s %s`, 상태 코드 %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [요청 메시지](evidence/%d/%d/request.http) · [응답 메시지](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}
