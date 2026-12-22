package report

import (
	"strings"
	"testing"
)

func testDocument() *Document {
	d := &Document{Title: "SIEM 기간 보고서"}
	d.List("로그 연결: 실습", "인덱스: practice-*")
	d.List() // nothing to list
	d.Section("탐지 규칙")
	d.Subsection("분류 기록")
	d.Para("# 제목이 아님")
	d.Table([]Column{{Name: "경로"}, {Name: "탐지", Right: true}}, [][]string{
		{"/a|b\n<script>alert(1)</script>", "1,234"}, {"[link](http://x) `code` &lt; R&D 1~2 ~ 3", "-"}})
	return d
}

func TestDocumentMarkdown(t *testing.T) {
	want := strings.Join([]string{
		"# SIEM 기간 보고서", "",
		"- 로그 연결: 실습", `- 인덱스: practice-\*`, "",
		"## 탐지 규칙", "",
		"### 분류 기록", "",
		`\# 제목이 아님`, "",
		"| 경로 | 탐지 |", "| --- | ---: |",
		`| /a\|b \<script\>alert(1)\</script\> | 1,234 |`,
		"| \\[link\\](http://x) \\`code\\` \\&lt; R&D 1\\~2 ~ 3 | - |", "",
	}, "\n")
	if got := testDocument().Markdown(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestDocumentHTML(t *testing.T) {
	got := testDocument().HTML()
	for _, want := range []string{
		`<title>SIEM 기간 보고서</title>`, `default-src 'none'`, `<h2>탐지 규칙</h2>`, `<h3>분류 기록</h3>`,
		`<li>인덱스: practice-*</li>`, `<th class="n">탐지</th>`, `<td class="n">1,234</td>`,
		"<td>/a|b\n&lt;script&gt;alert(1)&lt;/script&gt;</td>", "&amp;lt;",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "<script") {
		t.Error("a logged value became markup")
	}
}
