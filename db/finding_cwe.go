package db

import "regexp"

var (
	// 모델은 번호를 이름이나 링크와 함께 적기도 한다: "SQL Injection (CWE-89)", "[CWE-79](https://…)".
	// 줄표도 여러 가지를 쓴다. CWE 라는 말 바로 뒤의 번호만 읽으므로 "2021-A03" 같은 다른 분류의
	// 번호는 걸리지 않는다. 다섯 자리는 없는 번호다.
	cweNamed = regexp.MustCompile(`(?i)\bcwe(?:[\s\p{Z}]*id)?[\s\p{Z}\p{Pd}\x{2212}_:#]*0*([1-9]\d{0,3})(?:\D|$)`)
	cweLink  = regexp.MustCompile(`(?i)cwe\.mitre\.org/data/definitions/([1-9]\d{0,3})(?:\D|$)`)
	// 숫자만이면 전체가 숫자일 때만 받는다.
	cweBare = regexp.MustCompile(`^\s*0*([1-9]\d{0,3})\s*$`)
)

// NormalizeCWE writes the first weakness number in s the one way findings store it
// ("CWE-89"), or returns "" when s holds none.
func NormalizeCWE(s string) string {
	for _, re := range []*regexp.Regexp{cweNamed, cweLink, cweBare} {
		if m := re.FindStringSubmatch(s); m != nil {
			return "CWE-" + m[1]
		}
	}
	return ""
}
