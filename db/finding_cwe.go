package db

import "regexp"

// 앞에 CWE 가 붙어 있으면 뒤에 이름이 이어져도 받고("CWE-89: SQL Injection"), 숫자만이면
// 전체가 숫자일 때만 받는다. "2021-A03" 같은 다른 분류의 번호를 CWE 로 읽지 않기 위해서다.
var cweNumber = regexp.MustCompile(`(?i)^\s*(?:cwe[-_:\s]*0*([1-9]\d{0,3})(?:\D.*)?|0*([1-9]\d{0,3})\s*)$`)

// NormalizeCWE writes a weakness number the one way findings store it ("CWE-89"),
// or returns "" when s holds none.
func NormalizeCWE(s string) string {
	m := cweNumber.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return "CWE-" + m[1] + m[2]
}
