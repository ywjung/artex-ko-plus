package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/cvecheck"
	"github.com/Autumn-27/artex/db"
)

func sampleTask() *Task {
	day := func(h, m int) time.Time { return time.Date(2026, 12, 21, h, m, 0, 0, time.UTC) }
	done := day(4, 21)
	t := &Task{ID: 1, Title: "쇼핑몰 *진단*", Goal: "주요 취약점을\n찾는다", Status: "done", StartedAt: day(3, 30), FinishedAt: &done,
		GeneratedAt: time.Date(2026, 12, 23, 15, 30, 0, 0, time.UTC), Assets: 40}
	t.SetFindings([]*db.DBFinding{
		{ID: 7, Name: "상세 오류 노출", Severity: "medium", Status: db.FindingConfirmed, Confidence: "observed", RetestFlag: db.RetestRecurred, CreatedAt: day(3, 40), Evidence: "a\n```\nb"},
		{ID: 9, Name: "로그인 [우회] | SQL_Injection", VulnClass: "SQL Injection", CWE: "CWE-89", Severity: "critical", Status: db.FindingFixed, Confidence: "inferred", EvidenceVersion: 2, ReportEvidenceVersion: 1, CreatedAt: day(3, 50),
			Summary: "# 첫 줄\n<b>둘째</b> 줄", Report: "# 로그인 우회\n\n## 개요\n본문\n\n### 재현\n```bash\n# 주석\n<x>\n"},
		{ID: 11, Name: "중복된 것", Severity: "high", Status: db.FindingDuplicate, CreatedAt: day(4, 0)},
		{ID: 12, VulnClass: "XSS", Severity: "info", CreatedAt: day(4, 10)},
		{ID: 13, Name: "오탐이라 한 것", Severity: "low", Status: db.FindingFalsePositive, RetestFlag: db.RetestConflict, CreatedAt: day(4, 20)},
	}, map[int64]*db.LastFindingRetest{7: {Status: "completed", Verdict: "reproduced", FinishedAt: day(6, 0)}, 9: {Status: "completed", Verdict: "fixed", FinishedAt: day(5, 0)}})
	t.SetCVE([]cvecheck.Progress{{Target: "빈 것"}, {Target: "app", Rounds: []cvecheck.Round{
		{Total: 53}, {Check: cvecheck.Check{Version: "4", ScannedAt: day(9, 0)}, Total: 0}}}})
	return t
}

func TestTaskMarkdown(t *testing.T) {
	want := `# 침투 테스트 보고서: 쇼핑몰 \*진단\*

- **작업 목표**: 주요 취약점을 찾는다
- **테스트 범위**: 자산 40개
- **진단 기간**: 2026-12-21 12:30 ~ 2026-12-21 13:21
- **작성 시각**: 2026-12-24 00:30 (UTC+09:00)

## 요약

등록된 취약점은 **3건**이고, 이 가운데 **1건**을 처리했습니다.

- **재현 여부**: 재현 확인 1건 · 추정 1건 · 표시 없음 1건
- **재검증**: 2건 (재현됨 1건 · 수정됨 1건 · 확인 불가 0건)
- **갱신 필요**: 상세 보고서 1건은 쓴 뒤에 증거가 바뀌었습니다

| 심각도 | 취약점 | 처리함 |
| --- | ---: | ---: |
| 심각 | 1 | 1 |
| 높음 | 0 | 0 |
| 중간 | 1 | 0 |
| 낮음 | 0 | 0 |
| 미평가 | 1 | 0 |

## 취약점 목록

| 번호 | 심각도 | 취약점 | 재현 여부 | 상태 |
| ---: | --- | --- | --- | --- |
| 1 | 심각 | [로그인 \[우회\] \| SQL\_Injection](#1-심각-로그인-우회--sql_injection) | 추정 | 수정됨 |
| 2 | 중간 | [상세 오류 노출](#2-중간-상세-오류-노출) | 재현 확인 | 확인됨 (수정 후 재현) |
| 3 | 미평가 | [XSS](#3-미평가-xss) | 표시 없음 | 처리 대기 |

## 취약점 상세

### 1. \[심각\] 로그인 \[우회\] \| SQL\_Injection

- **유형**: SQL Injection
- **CWE**: CWE-89
- **상태**: 수정됨
- **재현 여부**: 추정
- **마지막 재검증**: 수정됨 (2026-12-21 14:00)
- **발견 시각**: 2026-12-21 12:50
- **취약점 번호**: 9

\# 첫 줄\
\<b\>둘째\</b\> 줄

**갱신 필요**: 아래 내용을 쓴 뒤에 트래픽 증거가 바뀌었습니다. 지금 증거와 다를 수 있습니다.

#### 개요
본문

##### 재현
~~~bash
# 주석
<x>
~~~

### 2. \[중간\] 상세 오류 노출

- **상태**: 확인됨 (수정 후 재현)
- **재현 여부**: 재현 확인
- **마지막 재검증**: 재현됨 (2026-12-21 15:00)
- **발견 시각**: 2026-12-21 12:40
- **취약점 번호**: 7

#### 발견 당시 증거

~~~~text
a
~~~
b
~~~~

### 3. \[미평가\] XSS

- **유형**: XSS
- **상태**: 처리 대기
- **재현 여부**: 표시 없음
- **발견 시각**: 2026-12-21 13:10
- **취약점 번호**: 12

## 알려진 취약점(CVE) 점검

프로그램에 든 라이브러리와 OS 패키지를 버전으로 확인한 결과입니다.

| 대상 | 버전 | 점검 | 처음 | 지금 | 마지막 점검 |
| --- | --- | ---: | ---: | ---: | --- |
| app | 4 | 2회 | 53건 | 0건 | 2026-12-21 18:00 |

## 제외한 취약점

오탐이나 중복으로 정해 위의 건수에 넣지 않은 것입니다.

- 중복된 것 (중복, 취약점 번호 11)
- 오탐이라 한 것 (오탐 (재검증에서는 재현됨), 취약점 번호 13)
`
	want = strings.ReplaceAll(want, "~~~", "```")
	want = strings.ReplaceAll(want, "```~", "````")
	if got := sampleTask().Markdown(time.FixedZone("UTC+09:00", 9*3600)); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// TestTaskMarkdownInferredOnly: a report of findings nobody reproduced, or whose
// record says nothing of it, calls none of them reproduced.
func TestTaskMarkdownInferredOnly(t *testing.T) {
	r := &Task{}
	r.SetFindings([]*db.DBFinding{{ID: 1, Name: "a", Confidence: "inferred"}, {ID: 2, Name: "b"}}, nil)
	got := r.Markdown(time.UTC)
	for _, want := range []string{"등록된 취약점은 **2건**", "재현 확인 0건 · 추정 1건 · 표시 없음 1건", "결론이 난 재검증 없음"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "확인된 취약점") || strings.Contains(got, "갱신 필요") || strings.Contains(got, "확인 필요") {
		t.Errorf("claims too much:\n%s", got)
	}
}

// TestStaleFindingMarkdown: every document that holds a detail report older than
// its evidence says so.
func TestStaleFindingMarkdown(t *testing.T) {
	f := &db.DBFinding{ID: 1, Name: "a", Report: "본문", EvidenceVersion: 2, ReportEvidenceVersion: 1}
	fresh := *f
	fresh.ReportEvidenceVersion = 2
	for name, doc := range map[string]func(*db.DBFinding) string{
		"many": func(f *db.DBFinding) string { return FindingsMarkdown([]*db.DBFinding{f}, time.Now()) },
		"one":  func(f *db.DBFinding) string { return SingleFindingMarkdown(f, time.Now()) },
	} {
		if !strings.Contains(doc(f), staleReport+"본문") || strings.Contains(doc(&fresh), "갱신 필요") {
			t.Errorf("%s: stale\n%s\nfresh\n%s", name, doc(f), doc(&fresh))
		}
	}
}

// TestUnversionedFindingMarkdown: a detail report that was saved without saying from
// which evidence is not said to be older than it.
func TestUnversionedFindingMarkdown(t *testing.T) {
	f := &db.DBFinding{ID: 1, Name: "a", Report: "본문", EvidenceVersion: 1, ReportEvidenceVersion: -1,
		TrafficBindings: []db.FindingTrafficBinding{{ID: 3}}}
	task := &Task{}
	task.SetFindings([]*db.DBFinding{f}, nil)
	for name, doc := range map[string]string{
		"many": FindingsMarkdown([]*db.DBFinding{f}, time.Now()),
		"one":  SingleFindingMarkdown(f, time.Now()),
		"task": task.Markdown(time.UTC),
	} {
		if !strings.Contains(doc, unversionedReport+"본문") || strings.Contains(doc, "갱신") || strings.Contains(doc, "변경되어") {
			t.Errorf("%s:\n%s", name, doc)
		}
	}
	if got := task.Markdown(time.UTC); !strings.Contains(got, "- **확인 필요**: 상세 보고서 1건은 어느 증거로 썼는지 기록이 없습니다\n") {
		t.Errorf("not counted:\n%s", got)
	}
}

func TestTaskMarkdownEmpty(t *testing.T) {
	r := &Task{}
	r.SetFindings(nil, nil)
	r.SetCVE(nil)
	got := r.Markdown(time.UTC)
	for _, want := range []string{"보고서: 이름 없는 작업", "(지정되지 않음)", "~ 진행 중", "등록된 취약점이 없습니다."} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "취약점 상세") || strings.Contains(got, "CVE") || strings.Contains(got, "자산") {
		t.Errorf("empty sections in\n%s", got)
	}
	// The screen reads lists, not null.
	raw, err := json.Marshal(r)
	if err != nil || strings.Contains(string(raw), "null") {
		t.Errorf("%s, %v", raw, err)
	}
}

func TestEmbedMarkdown(t *testing.T) {
	for name, tc := range map[string][2]string{
		"no title":            {"## 개요\n본문", "#### 개요\n본문"},
		"title and top level": {"# 제목\r\n# 하나\r\n###### 깊이", "#### 하나\n###### 깊이"},
		"only a title":        {"# 제목", ""},
		"not a heading":       {"##영향\n#태그", "##영향\n#태그"},
		"list fence":          {"1. 보낸다\n   ```bash\n   # 주석\n   ```\n## 끝", "1. 보낸다\n   ```bash\n   # 주석\n   ```\n#### 끝"},
		"fence in an item":    {"- ```\n  # 주석\n  ```\n## 끝", "- ```\n  # 주석\n  ```\n#### 끝"},
		"inner fence":         {"````\n```\n# x\n````\n# 끝", "````\n```\n# x\n````\n#### 끝"},
		"left open":           {"~~~\n# x", "~~~\n# x\n~~~"},
		"html":                {"a <img src=x> `<b>` <!-- c --> 1 < 2 \\<i>", "a &lt;img src=x> `<b>` &lt;!-- c --> 1 < 2 \\<i>"},
		"code with ticks":     {"``a ` <b>`` <b> ` <i>", "``a ` <b>`` &lt;b> ` &lt;i>"},
		"address":             {"<https://a.b/?x=1> <a@b>", "<https://a.b/?x=1> &lt;a@b>"},
	} {
		if got := embedMarkdown(tc[0], 4); got != tc[1] {
			t.Errorf("%s: %q, want %q", name, got, tc[1])
		}
	}
}

func TestKoreanSections(t *testing.T) {
	in := "# 证据 제목\n##受影响 범위 → 영향 범위\n## 영향과危害\n## 재현 단계 (复现步骤)\n## PoC\n## 其他\n- **严重等级: Critical**\n```\n## 证据\n严重等级\n```\n### 修复建议"
	want := "# 证据 제목\n## 영향 범위\n## 영향과 위험\n## 재현 단계\n## PoC\n## 其他\n- **심각도: Critical**\n```\n## 证据\n严重等级\n```\n### 수정 권고"
	if got := koreanSections(in); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

// The report agent copies section names and stock phrases from its prompt, so
// the prompt holds the names this package gives the older, Chinese ones.
func TestReporterPromptSections(t *testing.T) {
	prompt := agent.ReporterDefaultPrompt
	for _, section := range hanSections {
		if !strings.Contains(prompt, "- `## "+section.name+"`：") {
			t.Errorf("the prompt does not name the section %q", section.name)
		}
	}
	for _, line := range strings.Split(prompt, "\n") {
		if name, ok := strings.CutPrefix(line, "- `## "); ok {
			name, _, _ = strings.Cut(name, "`")
			if koreanSections("## "+name) != "## "+name || hanHeading.MatchString("## "+name) {
				t.Errorf("section %q is not Korean", name)
			}
		}
	}
	for _, chinese := range []string{"全程**中文**", "即为", "未验证/需进一步确认", "严重等级"} {
		if strings.Contains(prompt, chinese) {
			t.Errorf("the prompt still offers %q to the report", chinese)
		}
	}
	if !strings.Contains(prompt, "报告全文用韩语（한국어）") {
		t.Error("the prompt does not ask for a Korean report")
	}
}
