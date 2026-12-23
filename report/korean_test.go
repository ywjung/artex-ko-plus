package report

import (
	"strings"
	"testing"
)

func TestInKorean(t *testing.T) {
	in := strings.Join([]string{
		"# JWT 노출",
		"## 证据",
		"- **취약한 해시算法**: MD5 대비 `算法` 값은 https://a.test/x?y=1를 참고",
		"  2. 本案 계정 `admin@a.test`",
		"응답은 \"登录失败\" 이다.",
		"```bash",
		"# 本案 확인",
		"```",
		"깨끗한 줄",
	}, "\n")
	var asked []string
	got, fixed, left := InKorean(in, func(line string) string {
		asked = append(asked, line)
		return strings.NewReplacer("해시算法", "해시 알고리즘", "本案", "이번").Replace(line)
	})
	want := strings.NewReplacer("## 证据", "## 증거", "해시算法", "해시 알고리즘", "2. 本案", "2. 이번").Replace(in)
	if got != want || fixed != 2 || left != 0 {
		t.Fatalf("fixed %d left %d\n%s", fixed, left, got)
	}
	if len(asked) != 2 || asked[1] != "本案 계정 `admin@a.test`" {
		t.Fatalf("handed over %q", asked)
	}
}

// An answer that changes more than the words is not taken.
func TestInKoreanKeepsLine(t *testing.T) {
	line := "**위험**: 计정 `id=1` 의 등급은 7.5, 경로는 /rest/admin, 응답은 \"错误\" 이고 https://a.test/x 를 본다"
	good := strings.Replace(line, "计정", "계정", 1)
	for name, answer := range map[string]string{
		"nothing":        "",
		"as it was":      line,
		"other code":     strings.Replace(good, "id=1", "id=2", 1),
		"other number":   strings.Replace(good, "7.5", "9.5", 1),
		"other path":     strings.Replace(good, "/rest/admin", "/rest/관리자", 1),
		"other address":  strings.Replace(good, "a.test", "b.test", 1),
		"lost bold":      strings.ReplaceAll(good, "**", ""),
		"other quote":    strings.Replace(good, "错误", "오류", 1),
		"a second line":  good + "\n고친 줄입니다.",
		"a long preface": strings.Repeat("고친 문장은 다음과 같습니다. ", 12) + good,
		"cut short":      "계정",
	} {
		calls := 0
		got, fixed, left := InKorean(line, func(string) string { calls++; return answer })
		if got != line || fixed != 0 || left != 1 || calls != 2 {
			t.Errorf("%s: fixed %d left %d calls %d: %s", name, fixed, left, calls, got)
		}
	}
	calls := 0
	got, fixed, left := InKorean(line, func(string) string {
		if calls++; calls == 1 {
			return line
		}
		return good
	})
	if got != good || fixed != 1 || left != 0 {
		t.Errorf("second answer: fixed %d left %d: %s", fixed, left, got)
	}
}
