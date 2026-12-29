package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestShared: the copy for others has what the problem is and how to fix it, and none of
// what shows the attack, wherever the detail report has it.
func TestShared(t *testing.T) {
	task := &Task{}
	task.SetFindings([]*db.DBFinding{
		{ID: 1, Name: "로그인 우회", Severity: "high", Summary: "로그인을 건너뛴다", Evidence: "SECRET-evidence", Report: strings.Join([]string{
			"# 로그인 우회 개요", "SECRET-title-text", "## 1. 개요", "무엇인지", "```http", "SECRET-code", "```", "### 세부", "세부 설명", "### 응답 예시", "SECRET-response", "### 정리", "정리 글",
			"## 2. 재현 단계", "SECRET-steps", "### 영향 확인", "SECRET-nested", "## 증거 (Evidence)", "SECRET-proof", "## 기타", "SECRET-other", "## 수정 권고", "이렇게 고친다", "## PoC", "SECRET-poc"}, "\n")},
		{ID: 2, Name: "중복", Status: db.FindingDuplicate},
	}, nil)
	shared := task.Shared()
	text := shared.Markdown(time.UTC)
	raw, _ := json.Marshal(shared)
	for _, out := range []string{text, string(raw)} {
		if strings.Contains(out, "SECRET") || strings.Contains(out, "중복") {
			t.Fatalf("kept:\n%s", out)
		}
		for _, want := range []string{"로그인을 건너뛴다", "무엇인지", "세부 설명", "정리 글", "이렇게 고친다"} {
			if !strings.Contains(out, want) {
				t.Errorf("no %q in\n%s", want, out)
			}
		}
	}
	if !strings.Contains(text, "**공유용**") {
		t.Errorf("it does not say what was left out:\n%s", text)
	}
	if task.Findings[0].Evidence == "" || len(task.Excluded) != 1 || task.ForSharing {
		t.Fatal("the report itself was changed")
	}
}

// TestScope: an area is tested when the task's records say so; a person's word fills in
// what they do not tell, and never outweighs a finding.
func TestScope(t *testing.T) {
	task := &Task{}
	task.SetFindings([]*db.DBFinding{{ID: 1, Name: "a", CWE: "CWE-89"}, {ID: 2, Name: "b"}, {ID: 3, Name: "c", CWE: "CWE-352", Status: db.FindingFalsePositive}}, nil)
	task.SetScope(&db.TaskTestRecords{Unmarked: 4, Facts: map[string]int{"ATHN": 2}, Tests: map[string]bool{"ATHN-02": true, "ATHN-03": true}, Notes: map[string]db.TestAreaNote{
		"INPV": {State: db.TestAreaExcluded, Note: "틀린 말"}, "BUSL": {State: db.TestAreaTested, Note: "손으로 | 확인"}, "APIT": {State: db.TestAreaExcluded, Note: "API 없음"}}})
	want := map[string]string{"INPV": ScopeFound, "ATHN": ScopeTested, "BUSL": ScopeTested, "APIT": ScopeExcluded, "SESS": ScopeNone, "INFO": ScopeNone}
	for _, a := range task.Scope.Areas {
		if state, ok := want[a.Code]; ok && a.State != state {
			t.Errorf("%s is %s, want %s", a.Code, a.State, state)
		}
	}
	if len(task.Scope.Areas) != 12 || task.Scope.Unmarked != 4 || task.Scope.Unplaced != 1 {
		t.Fatalf("scope %+v", task.Scope)
	}
	text := task.Markdown(time.UTC)
	for _, line := range []string{"| 입력값 검증 (INPV) | 취약점 있음 | 1 | 0/13 | 0 | 틀린 말 |", "| 인증 (ATHN) | 시험함 | 0 | 2/8 | 2 |  |", `| 업무 논리 (BUSL) | 시험함 | 0 | 0/8 | 0 | 손으로 \| 확인 |`, "| API (APIT) | 해당 없음 | 0 | 0/1 | 0 | API 없음 |", "인증(인증 우회, 로그인 유지와 캐시, 비밀번호 규칙, 보안 질문,", "**시험 기록이 없는 영역**: 정보 수집, 설정·배포 관리", "**영역을 적지 않은 사실**: 4건"} {
		if !strings.Contains(text, line) {
			t.Errorf("no %q in\n%s", line, text)
		}
	}
}

func TestFindingsSARIF(t *testing.T) {
	due := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	raw, err := FindingsSARIF([]*db.DBFinding{
		{ID: 1, Name: "주입", CWE: "CWE-89", Severity: "critical", CVSS: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Summary: "요약", Evidence: "SECRET", AssetIDs: []int64{5, 6, 7}, DueAt: &due},
		{ID: 2, Name: "주입 2", CWE: "CWE-89", Severity: "medium", CVSS: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"},
		{ID: 3, VulnClass: "기타", Severity: "low", Status: db.FindingRiskAccepted, AcceptedReason: "낡은 장비"},
	}, map[int64]string{5: "POST http://shop.example/login", 6: "shop.example:8080"}, "20261224")
	if err != nil || strings.Contains(string(raw), "SECRET") {
		t.Fatal(err, string(raw))
	}
	var log sarifLog
	if err := json.Unmarshal(raw, &log); err != nil || log.Version != "2.1.0" || log.Schema == "" || len(log.Runs) != 1 {
		t.Fatalf("%+v, %v", log, err)
	}
	run := log.Runs[0]
	rules := run.Tool.Driver.Rules
	if len(rules) != 2 || rules[0].ID != "CWE-89" || rules[0].Properties["security-severity"] != "9.8" || rules[1].ID != "unclassified" || rules[1].Properties["security-severity"] != nil {
		t.Fatalf("rules %+v", rules)
	}
	first, second, last := run.Results[0], run.Results[1], run.Results[2]
	if first.Level != "error" || first.Message.Text != "주입\n\n요약" || first.Properties["cvssScore"] != 9.8 || first.Properties["dueAt"] != "2027-01-02T03:04:05Z" ||
		len(first.Locations) != 2 || first.Locations[0].Physical.Artifact.URI != "http://shop.example/login" || first.Locations[1].Physical != nil || first.Locations[1].Logical[0].Name != "shop.example:8080" {
		t.Fatalf("first %+v", first)
	}
	if second.RuleIndex != 0 || second.Level != "warning" || len(second.Suppressions) != 0 || second.Fingerprints["primaryLocationLineHash"] == first.Fingerprints["primaryLocationLineHash"] {
		t.Fatalf("second %+v", second)
	}
	if last.RuleIndex != 1 || len(last.Suppressions) != 1 || last.Suppressions[0].Justification != "위험 수용: 낡은 장비" {
		t.Fatalf("last %+v", last)
	}
	if n := strings.Count(string(raw), `"suppressions"`); n != 3 {
		t.Fatalf("%d of 3 results say whether they are suppressed", n)
	}
	if n := strings.Count(string(raw), `"locations"`); n != 3 {
		t.Fatalf("%d of 3 results have locations", n)
	}
}

// The schema of SARIF 2.1.0 has artifactLocation.uri as a uri-reference (RFC 3986).
func TestSARIFAddresses(t *testing.T) {
	for asset, want := range map[string]string{
		"GET http://h.test/a b?q=<x> y&z=100%&a[]=1|2": "http://h.test/a%20b?q=%3Cx%3E%20y&z=100%25&a%5B%5D=1%7C2",
		"http://h.test/s?q=a+b%20c&d=e/f?g":            "http://h.test/s?q=a+b%20c&d=e/f?g",
		"http://h.test/가?이름=값":                         "http://h.test/%EA%B0%80?%EC%9D%B4%EB%A6%84=%EA%B0%92",
		"http://[::1]:80/#/s?q=<i>":                    "http://[::1]:80/#/s?q=%3Ci%3E",
	} {
		location := newSARIFLocation(asset)
		if location.Physical == nil || location.Physical.Artifact.URI != want || location.Logical[0].Name != asset {
			t.Errorf("%s: %+v", asset, location.Physical)
		}
	}
}
