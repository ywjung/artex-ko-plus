package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cvecheck"
)

func TestCVECheckSummary(t *testing.T) {
	check := cliCVECheck{Target: "app", Number: 1, Round: cvecheck.Round{Total: 2, Packages: 3, Severity: map[string]int{"high": 1, "unknown": 1}}}
	if got := check.summary(); got != "app 1회차: 알려진 취약점 2건 · 패키지 3개 확인\n  높음 1 · 미평가 1\n" {
		t.Errorf("첫 회차 = %q", got)
	}
	previous := 2
	check.Number, check.Previous = 2, &previous
	check.Round = cvecheck.Round{Check: cvecheck.Check{Version: "1.1"}, Packages: 3,
		Gone: []cvecheck.Gone{{ID: "CVE-1", Reason: cvecheck.GoneFixed}, {ID: "CVE-2", Reason: cvecheck.GoneWithdrawn}}}
	want := "app 2회차 (1.1): 알려진 취약점 0건, 지난 점검 2건 · 패키지 3개 확인\n" +
		"  고쳐서 없어짐 1 · 고치면서 새로 들어옴 0\n  프로그램은 그대로인데 권고가 바뀜: 빠짐 1 · 새로 나옴 0\n"
	if got := check.summary(); got != want {
		t.Errorf("다음 회차 = %q", got)
	}
}

func TestCVEIsACommand(t *testing.T) {
	if !isCLICommand("cve") {
		t.Fatal("cve 는 서버를 띄우지 않고 명령으로 처리해야 합니다")
	}
	var out bytes.Buffer
	if code := runCLI([]string{"cve"}, strings.NewReader(""), &out, &out); code != 2 || !strings.Contains(out.String(), "artex cve add") {
		t.Errorf("사용법: %d %q", code, out.String())
	}
}
