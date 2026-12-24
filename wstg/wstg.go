// Package wstg names the areas of the OWASP Web Security Testing Guide, by which a
// task's report tells what was tested and what was not.
package wstg

import "strings"

// Area is a chapter of the guide.
type Area struct {
	Code string // as in its test ids, WSTG-ATHN-03
	Name string
	cwes string
}

// Areas are the twelve of version 4.2, in its order. Each lists the weakness classes
// whose test is in that chapter; a class that several chapters test is in none.
var Areas = []Area{
	{"INFO", "정보 수집", "200 497 538"},
	{"CONF", "설정·배포 관리", "16 548 552 530 531 650 693 1395 1104 937"},
	{"IDNT", "계정 관리", "203 204"},
	{"ATHN", "인증", "259 287 288 304 305 306 307 308 521 522 620 640 798 804 1390 1391 1392"},
	{"ATHZ", "권한 확인", "22 23 35 36 73 250 266 269 284 285 425 566 639 732 862 863"},
	{"SESS", "세션 관리", "345 347 352 384 539 565 613 614 1004 1275"},
	{"INPV", "입력값 검증", "20 74 77 78 79 80 88 89 90 91 93 94 95 96 98 113 116 134 444 470 502 564 601 611 643 776 915 917 918 943 1236 1336"},
	{"ERRH", "오류 처리", "209 210 211 390 391 755 756"},
	{"CRYP", "암호화", "256 257 261 295 296 297 310 311 312 319 321 323 326 327 328 329 330 331 338 340 523 759 760 916"},
	{"BUSL", "업무 논리", "362 367 434 646 770 799 837 840 841 1284"},
	{"CLNT", "브라우저 쪽", "346 749 829 830 922 942 1021 1022 1321 1385"},
	{"APIT", "API", ""},
}

var byCWE = func() map[string]string {
	out := map[string]string{}
	for _, area := range Areas {
		for _, cwe := range strings.Fields(area.cwes) {
			out["CWE-"+cwe] = area.Code
		}
	}
	return out
}()

// OfCWE is the area whose tests find the class ("CWE-89"), or "".
func OfCWE(cwe string) string { return byCWE[cwe] }

// Code reads an area the way models write it: INPV, WSTG-INPV, WSTG-INPV-05. Injection
// is the name the guide's next version gives input validation.
func Code(s string) string {
	s = strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(s)), "WSTG-")
	s, _, _ = strings.Cut(s, "-")
	if s == "INJT" {
		s = "INPV"
	}
	for _, area := range Areas {
		if area.Code == s {
			return s
		}
	}
	return ""
}
