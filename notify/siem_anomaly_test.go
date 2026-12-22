package notify

import (
	"strings"
	"testing"
)

func TestMatchSIEMAnomaly(t *testing.T) {
	anomaly := Snapshot{Kind: EventSIEMAnomaly, Severity: "medium", Name: "공격 도구 User-Agent"}
	// Off by default: a channel set up for vulnerabilities gets none.
	if Match(Filter{}, anomaly) {
		t.Fatal("anomaly matched a channel that did not opt in")
	}
	on := Filter{OnSIEMAnomaly: true}
	if !Match(on, anomaly) {
		t.Fatal("opted-in channel missed the anomaly")
	}
	// Only the severity threshold applies; finding scopes do not hold it back.
	scoped := Filter{OnSIEMAnomaly: true, TaskIDs: []int64{7}, AssetIDs: []int64{3}, VulnClassInclude: []string{"xss"}}
	if !Match(scoped, anomaly) {
		t.Fatal("finding-only conditions held back an opted-in anomaly")
	}
	if Match(Filter{OnSIEMAnomaly: true, MinSeverity: "high"}, anomaly) {
		t.Fatal("severity threshold ignored")
	}
	// Opting in to anomalies changes nothing for findings.
	if !Match(on, Snapshot{Kind: EventFindingCreated, Severity: "low"}) {
		t.Fatal("finding filtered by the anomaly flag")
	}
}

func TestMatchSIEMDetection(t *testing.T) {
	detection := Snapshot{Kind: EventSIEMDetection, Severity: "high", Name: "탐지 규칙 · SQL injection attempt"}
	if Match(Filter{}, detection) || Match(Filter{OnSIEMAnomaly: true}, detection) {
		t.Fatal("detection matched a channel that did not opt in to detections")
	}
	if !Match(Filter{OnSIEMDetection: true, TaskIDs: []int64{7}, VulnClassInclude: []string{"rce"}}, detection) {
		t.Fatal("opted-in channel missed the detection")
	}
	if Match(Filter{OnSIEMDetection: true, MinSeverity: "critical"}, detection) {
		t.Fatal("severity threshold ignored")
	}
	if Match(Filter{OnSIEMDetection: true}, Snapshot{Kind: EventSIEMAnomaly, Severity: "high"}) {
		t.Fatal("an anomaly matched a channel that only takes detections")
	}
	if !IsSIEMEvent(EventSIEMDetection) || !IsSIEMEvent(EventSIEMAnomaly) || !IsSIEMEvent(EventSIEMIncident) || IsSIEMEvent(EventFindingCreated) {
		t.Fatal("IsSIEMEvent")
	}
}

func TestMatchSIEMIncident(t *testing.T) {
	chain := Snapshot{Kind: EventSIEMIncident, Severity: "high", Name: "공격 연쇄 · 10.0.0.7"}
	if Match(Filter{}, chain) || Match(Filter{OnSIEMAnomaly: true, OnSIEMDetection: true}, chain) {
		t.Fatal("incident matched a channel that did not opt in to incidents")
	}
	if !Match(Filter{OnSIEMIncident: true, TaskIDs: []int64{7}, VulnClassInclude: []string{"rce"}}, chain) {
		t.Fatal("opted-in channel missed the incident")
	}
	if Match(Filter{OnSIEMIncident: true, MinSeverity: "critical"}, chain) {
		t.Fatal("severity threshold ignored")
	}
	if Match(Filter{OnSIEMIncident: true}, Snapshot{Kind: EventSIEMDetection, Severity: "high"}) {
		t.Fatal("a detection matched a channel that only takes incidents")
	}
	if !Match(ParseFilter([]byte(`{"on_siem_incident":true}`)), chain) {
		t.Fatal("on_siem_incident not read")
	}
}

func TestMatchSIEMReport(t *testing.T) {
	report := Snapshot{Kind: EventSIEMReport, Severity: "info", Name: "주간 보고서"}
	if Match(Filter{}, report) || Match(Filter{OnSIEMAnomaly: true, OnSIEMDetection: true, OnSIEMIncident: true}, report) {
		t.Fatal("a channel that did not ask for reports takes them")
	}
	// A report has no severity to hold it back by.
	if !Match(Filter{OnSIEMReport: true, MinSeverity: "critical", TaskIDs: []int64{7}}, report) || !IsSIEMEvent(EventSIEMReport) {
		t.Fatal("a channel that asked for reports misses them")
	}
	if Match(Filter{OnSIEMReport: true}, Snapshot{Kind: EventSIEMIncident, Severity: "high"}) {
		t.Fatal("asking for reports brings incidents")
	}
	if got := SeverityLabel("info"); got != "📄 안내" {
		t.Fatalf("label = %q", got)
	}
}

func TestSIEMAnomalyWording(t *testing.T) {
	anomaly := Item{Kind: EventSIEMAnomaly, Name: "인증 실패 반복", Severity: "high", Summary: "10.0.0.7에 401·403 응답 151회"}
	finding := Item{Kind: EventFindingCreated, Name: "SQL Injection", Severity: "critical"}
	detection := Item{Kind: EventSIEMDetection, Name: "탐지 규칙 · SQL injection attempt", Severity: "high"}
	incident := Item{Kind: EventSIEMIncident, Name: "공격 연쇄 · 10.0.0.7", Severity: "high"}
	for _, tc := range []struct {
		items      []Item
		noun, want string
	}{
		{[]Item{anomaly, anomaly}, "SIEM 이상 징후", "SIEM 이상 징후 요약 · 총 2건"},
		{[]Item{finding}, "취약점", "취약점 요약 · 총 1건"},
		{[]Item{finding, anomaly}, "보안 이벤트", "보안 이벤트 요약 · 총 2건"},
		{[]Item{detection}, "SIEM 탐지", "SIEM 탐지 요약 · 총 1건"},
		{[]Item{detection, anomaly}, "SIEM 이벤트", "SIEM 이벤트 요약 · 총 2건"},
		{[]Item{detection, finding}, "보안 이벤트", "보안 이벤트 요약 · 총 2건"},
		{[]Item{incident, incident}, "SIEM 사건", "SIEM 사건 요약 · 총 2건"},
		{[]Item{incident, detection}, "SIEM 이벤트", "SIEM 이벤트 요약 · 총 2건"},
	} {
		m := Message{Items: tc.items, Batch: true, WindowMinutes: 30}
		if got := markdownTitle(m); got != tc.want {
			t.Errorf("markdownTitle = %q, want %q", got, tc.want)
		}
		body, _ := markdownBody(m, 0)
		if !strings.Contains(body, "최근 30분간 신규 "+tc.noun) {
			t.Errorf("markdown intro = %q, want noun %q", body, tc.noun)
		}
		if html := htmlBody(m, 0); !strings.Contains(html, "신규 "+tc.noun) {
			t.Errorf("html intro lacks %q", tc.noun)
		}
	}
	single := Message{Items: []Item{anomaly}}
	if got := markdownTitle(single); got != "[🟠 높음] 인증 실패 반복" {
		t.Errorf("single title = %q", got)
	}
}
