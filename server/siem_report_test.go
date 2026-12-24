package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMReportRequest(t *testing.T) {
	for query, want := range map[string]string{
		"":                             "형식",
		"format=pdf":                   "형식",
		"format=md&range=1h":           "기간",
		"format=md&until=yesterday":    "끝나는 시각",
		"format=md&range=7d&tz=seoul":  "시간대",
		"format=html&until=2026-12-22": "끝나는 시각",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/purple/sources/1/report?"+query, nil)
		req.SetPathValue("sourceID", "1")
		(&Server{}).securitySourceReport(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%q = %d %s, want 400 naming %q", query, rec.Code, rec.Body.String(), want)
		}
	}
}

func TestSIEMZone(t *testing.T) {
	for offset, want := range map[int]string{540: "UTC+09:00", 0: "UTC+00:00", -210: "UTC-03:30"} {
		if got := siemZone(offset).String(); got != want {
			t.Errorf("siemZone(%d) = %s, want %s", offset, got, want)
		}
	}
}

// siemReportFixture is a week, Monday to Sunday in Seoul, with an open attack
// chain, a closed group and a block that held for all but one request.
func siemReportFixture() siemReport {
	start := time.Date(2026, 12, 13, 15, 0, 0, 0, time.UTC)
	at := func(hours float64) time.Time { return start.Add(time.Duration(hours * float64(time.Hour))) }
	ptr := func(t time.Time) *time.Time { return &t }
	n := func(n int) *int { return &n }
	sql := "ARTEX practice - SQL injection attempt"
	outcomes := securitysource.OverviewOutcomes{OK: 2, Rejected: 1, Success: 2, Large: 1}
	closed := &securitysource.DetectionTriage{Status: "closed", Verdict: "false_positive", Note: "검색어에 | 가 들어감", UpdatedAt: at(50)}
	return siemReport{source: "실습 OpenSearch", generatedAt: at(170), zone: siemZone(540), overview: &securitysource.Overview{
		Range: "7d", Start: start, End: at(168), Interval: "3h",
		Logs: &securitysource.OverviewLogs{Total: 1200, Sources: n(4), ClientErrors: n(30), AuthFailures: n(0),
			Timeline: []securitysource.OverviewBucket{{Time: at(0), Total: 100, ClientErrors: 10}, {Time: at(21), Total: 50}, {Time: at(24), Total: 7}},
			Baseline: &securitysource.OverviewBaseline{Previous: securitysource.OverviewPeriod{Total: 1000, Sources: n(4), ClientErrors: n(45)}},
			Anomalies: []securitysource.OverviewAnomaly{{Kind: securitysource.AnomalyAuthFailures, Severity: "high", Subject: "10.0.0.7",
				Count: 150, Artex: 150},
				{Kind: securitysource.AnomalyAccountAttack, Severity: "high", Subject: "admin@lab.test", Count: 36, SourceCount: 12, Artex: 6,
					Succeeded: 1, SucceededBy: []securitysource.OverviewTerm{{Key: "10.0.0.9", Count: 1}}},
				{Kind: securitysource.AnomalyPasswordSpray, Severity: "medium", Subject: "10.0.0.8", Count: 24, Accounts: 24}},
			AnomalyChecks: []string{securitysource.AnomalyAuthFailures}},
		Detections: &securitysource.OverviewDetections{Total: 6, Truncated: true,
			Timeline: []securitysource.OverviewBucket{{Time: at(3), Total: 6, Levels: map[string]int{"high": 4, "medium": 2}}},
			Rules: []securitysource.OverviewRule{{Name: sql, Level: "high", Count: 3, Artex: 1, Last: at(4), Outcomes: outcomes,
				Sources: []securitysource.OverviewTerm{{Key: "10.0.0.7", Count: 3}}}},
			Groups: []securitysource.OverviewDetectionGroup{
				{Rule: sql, SourceIP: "10.0.0.7", Count: 3, State: securitysource.TriageStateNew},
				{Rule: "Scanner", SourceIP: "10.0.0.8", Count: 2, State: securitysource.TriageStateClosed, Triage: closed},
				{Rule: "Scanner", SourceIP: "10.0.0.9", Count: 1, State: securitysource.TriageStateARTEX}},
			Attackers: []securitysource.OverviewAttacker{{SourceIP: "10.0.0.7", Stage: securitysource.StageSuccess, Recon: ptr(at(3)),
				Success: ptr(at(4)), Detections: 3, Outcomes: outcomes, Risk: securitysource.OverviewRisk{Score: 98},
				Anomalies: []string{securitysource.AnomalyAuthFailures}}},
			AttackerTotal: 30,
			Incidents: []securitysource.OverviewIncident{{SourceIP: "10.0.0.7", Start: at(3), End: at(4), Count: 3,
				Stage: securitysource.StageSuccess, Outcomes: outcomes, Risk: securitysource.OverviewRisk{Score: 98},
				Chain: &securitysource.IncidentChain{}, State: securitysource.TriageStateNew,
				SignIns: []securitysource.SignIn{{Account: "admin@lab.test", At: at(4), Failures: 24}},
				Rules:   []securitysource.IncidentRule{{Rule: sql, Count: 3}}}},
			IncidentTotal: 1,
			Watch:         &securitysource.OverviewWatch{Detectors: 1, Since: ptr(at(-24))},
			Coverage: &securitysource.OverviewCoverage{Detectors: 1, Rules: 8, Read: true, Techniques: []securitysource.CoverageTechnique{
				{ID: "T1190", Tactics: []string{"initial_access"}, Status: securitysource.CoverageValidated,
					Rules: []securitysource.CoverageRule{{ID: "1", Name: sql, Count: 1}, {ID: "2", Name: sql, Count: 2, Artex: 1}}}}}},
		Ingest:   []securitysource.OverviewIngest{{Stream: "practice-* · web-audit", Label: "웹 감사", Status: securitysource.IngestStopped, Last: ptr(at(100))}},
		Warnings: []string{"경보 스트림 하나를 읽지 못했습니다"},
	}, blocks: []siemReportBlock{
		{PracticeBlock: &db.PracticeBlock{IP: "10.0.0.7", Reason: "SQL 인젝션", ApprovedFrom: "remote 192.0.2.9", CreatedAt: at(5), AppliedAt: ptr(at(5)),
			Until: at(200), RevokedAt: ptr(at(29))}, effect: &practiceBlockEffect{Total: 4, Blocked: 3, Passed: 1}},
		{PracticeBlock: &db.PracticeBlock{IP: "10.0.0.8", ApprovedFrom: "local", CreatedAt: at(6), Until: at(30)}},
	}, blockTotal: 2}
}

func TestSIEMReport(t *testing.T) {
	r := siemReportFixture()
	got := r.document().Markdown()
	for _, want := range []string{
		"- 기간: 2026-12-14 00:00 ~ 2026-12-21 00:00 (7일, UTC+09:00)\n",
		"- 로그 연결: 실습 OpenSearch\n",
		// What is still open, and nothing that is not.
		"- 비밀번호 대입 뒤 로그인에 성공한 사건 1건\n- 종료하지 않은 공격 연쇄 1건\n- 종료하지 않은 사건 1건\n- 닫지 않은 탐지 묶음 1개\n- 위험도가 높은 출발지 1곳\n" +
			"- 로그 수집이 멈춘 스트림: 웹 감사\n- 10.0.0.7: 차단한 뒤에도 막히지 않은 요청 1건\n",
		"| 요청 | 1,200 | 1,000 | +200 |\n",
		"| 출발지 IP | 4 | 4 | 0 |\n",
		"| 4xx 응답 | 30 | 45 | -15 |\n",
		"| 5xx 응답 | 필드 없음 | - | - |\n",
		"| 인증 실패(401·403) | 0 | - | - |\n",
		// Days are the viewer's, each listed even with nothing in it.
		// One without logs has no detections to speak of, not zero.
		"| 2026-12-14 | 150 | 10 | 0 | 6 | 4 | 실시간 |\n| 2026-12-15 | 7 | 0 | 0 | 0 | 0 | 실시간 |\n| 2026-12-16 | 0 |",
		"| 2026-12-20 | 0 | 0 | 0 | - | - | 로그 없음 |\n\n검사 범위: 기간 내내 탐지기가 켜져 있었습니다.\n\n## 사건\n",
		"| 2026-12-14 03:00 ~ 2026-12-14 04:00 | 10.0.0.7 | 성공 응답 · 공격 연쇄 · admin@lab.test 계정에 24번 실패한 뒤 2026-12-14 04:00에 로그인 | 98 | 3 | 2 (큰 응답 1) | ARTEX practice - SQL injection attempt (3) | 새 사건 | - | - |\n",
		"처리를 시작하거나 종료한 사건이 없어 계산하지 않았습니다.\n\n종료하지 않은 사건 1건 중 가장 오래된 것은 첫 탐지 뒤 6일 지났습니다.",
		"| ARTEX practice - SQL injection attempt | 높음 | 3 | 0 | 1 | 2xx 2 · 4xx 1 | 2 (큰 응답 1) | 10.0.0.7 (3) | 2026-12-14 04:00 |\n",
		"| 새 탐지 | 1 | 3 |\n| 닫힘 · 오탐 | 1 | 2 |\n| ARTEX 진단 | 1 | 1 |\n",
		"| 2026-12-16 02:00 | Scanner | 10.0.0.8 | 2 | 닫힘 · 오탐 | 검색어에 \\| 가 들어감 |\n",
		"| 10.0.0.7 | 98 | 성공 응답 | 2026-12-14 03:00 | - | 2026-12-14 04:00 | 3 | 2 (큰 응답 1) | 인증 실패 반복 |\n",
		"출발지 30곳 중 위험도가 높은 1곳만 적었습니다.",
		"| 인증 실패 반복 | 높음 | 10.0.0.7 | - | 150 | 모두 ARTEX 진단 |\n",
		"| 한 계정에 여러 출발지 | 높음 | admin@lab.test | - | 36 | 출발지 12곳 · 실패하고 2xx도 받은 출발지 1곳: 10.0.0.9 · 일부 ARTEX 진단 6 |\n",
		"| 한 출발지가 여러 계정 | 중간 | 10.0.0.8 | - | 24 | 계정 24개 |\n",
		"| 10.0.0.7 | 2026-12-14 05:00 | 192.0.2.9 | 2026-12-14 05:00 | 2026-12-15 05:00 (해제) | 막힘 3 · 통과 1 | SQL 인젝션 |\n",
		"| 10.0.0.8 | 2026-12-14 06:00 | 이 기기 | - | 2026-12-15 06:00 | 적용을 확인하지 못함 | - |\n",
		"| 초기 침투 | T1190 | ARTEX 검증 | 3 | ARTEX practice - SQL injection attempt |\n",
		"| practice-\\* · web-audit | 웹 감사 | 멈춤 | 2026-12-18 04:00 |",
		"탐지 결과가 조회 한도를 넘어 일부만 셌습니다.",
		"- 조회 경고: 경보 스트림 하나를 읽지 못했습니다\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q", want)
		}
	}
	r.overview.Logs.Baseline.Previous = securitysource.OverviewPeriod{}
	if none := r.document().Markdown(); !strings.Contains(none, "| 요청 | 1,200 | - | - |\n") ||
		!strings.Contains(none, "직전 기간에는 남아 있는 로그가 없어") {
		t.Error("compared with a period that has no logs")
	}
	if strings.Contains(got, "첫날과 마지막 날") {
		t.Error("whole days are called partial")
	}
	if t.Failed() {
		t.Log(got)
	}
}

func TestSIEMReportHandling(t *testing.T) {
	r := siemReportFixture()
	d := r.overview.Detections
	base := d.Incidents[0]
	add := func(state string, chain bool, started, closed time.Duration) {
		i := base
		i.State, i.Handling = state, &securitysource.IncidentHandling{Detected: i.Start}
		if !chain {
			i.Chain = nil
		}
		at := func(d time.Duration) *time.Time { t := i.Start.Add(d); return &t }
		if started > 0 {
			i.Handling.Started = at(started)
		}
		if closed > 0 {
			i.Handling.Closed = at(closed)
		}
		d.Incidents = append(d.Incidents, i)
	}
	const minute = time.Minute
	add(securitysource.TriageStateClosed, true, 12*minute, 65*minute)
	add(securitysource.TriageStateClosed, false, 30*time.Second, 30*time.Second)
	add(securitysource.TriageStateClosed, false, 0, 73*time.Hour) // by its triage groups
	add(securitysource.TriageStateInProgress, false, 30*minute, 0)
	got := r.document().Markdown()
	for _, want := range []string{
		"| 새 사건 | - | - |\n", "| 종료 | 처리 시작 12분 · 종료 1시간 5분 | - |\n", "| 종료 | 종료 1분 미만 | - |\n",
		"| 종료 | 종료 3일 | - |\n", "| 조사 중 | 처리 시작 30분 | - |\n",
		"| 첫 탐지 → 처리 시작 | 3 | 12분 | 30분 |\n| 첫 탐지 → 종료 | 3 | 1시간 5분 | 3일 |\n| 그중 공격 연쇄 → 종료 | 1 | 1시간 5분 | 1시간 5분 |\n",
		"종료하지 않은 사건 2건 중 가장 오래된 것은 첫 탐지 뒤 6일 지났습니다.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	d.Incidents = d.Incidents[1:3]
	if got := r.document().Markdown(); !strings.Contains(got, "| 첫 탐지 → 종료 | 2 | 32분 | 1시간 5분 |") || strings.Contains(got, "종료하지 않은 사건 0건") {
		t.Errorf("an even number, none open:\n%s", got)
	}
}

// Data that could not be read is said to be missing, not reported as none.
func TestSIEMReportGaps(t *testing.T) {
	start := time.Date(2026, 12, 21, 5, 10, 0, 0, time.UTC)
	r := siemReport{source: "x", generatedAt: start, zone: siemZone(540), blocksErr: errors.New("down"),
		overview: &securitysource.Overview{Range: "7d", Start: start, End: start.Add(7 * 24 * time.Hour)}}
	got := r.document().Markdown()
	for _, want := range []string{"탐지 결과를 읽지 못해", "차단 기록을 읽지 못했습니다", "감사 로그 스트림이 없거나 읽지 못해",
		"규칙을 읽지 못해 채우지 못했습니다", "| 2026-12-21 | - | - | - | - | - |", "| 2026-12-28 |", "첫날과 마지막 날은"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	for _, wrong := range []string{"사건이 없습니다", "이상 징후가 없습니다", "먼저 확인할 것이 남아 있지 않습니다"} {
		if strings.Contains(got, wrong) {
			t.Errorf("a gap is reported as %q", wrong)
		}
	}
}

// What the detectors missed and checking the stored logs again found is
// counted, marked, and left out of the response times.
func TestSIEMReportRetro(t *testing.T) {
	r := siemReportFixture()
	if got := r.document().Markdown(); strings.Contains(got, "소급 탐지") {
		t.Errorf("not checked again, but the report says so:\n%s", got)
	}
	d := r.overview.Detections
	d.Retro = &securitysource.OverviewRetro{Rules: 8, Count: 1234}
	d.Rules[0].Retro = 2
	late := d.Incidents[0]
	late.Late, late.State = true, securitysource.TriageStateClosed
	late.Handling = &securitysource.IncidentHandling{Detected: late.Start, Closed: &r.generatedAt}
	d.Incidents = append(d.Incidents, late)
	got := r.document().Markdown()
	for _, want := range []string{"| 탐지 결과 | 6 | - | - |\n| 그중 소급 탐지 | 1,234 | - | - |\n", "| 높음 | 3 | 2 | 1 | 2xx 2",
		"| 종료 | 소급 탐지 | - |\n", "처리를 시작하거나 종료한 사건이 없어", "소급 탐지로 시작한 사건 1건은", "지금 규칙 8개로 저장된 로그를 다시 검사해"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	d.Retro = &securitysource.OverviewRetro{Note: "권한이 없습니다"}
	if got := r.document().Markdown(); !strings.Contains(got, "다시 검사하지 못해, 남아 있는 탐지 결과만 셌습니다: 권한이 없습니다") || strings.Contains(got, "그중 소급 탐지") {
		t.Errorf("a check that failed:\n%s", got)
	}
}

// A day the detectors were not on is not a day without attacks: the report
// says how each day's logs were checked, and never 0 for "not checked".
func TestSIEMReportScope(t *testing.T) {
	r := siemReportFixture()
	o, d := r.overview, r.overview.Detections
	at := func(hours int) *time.Time { t := o.Start.Add(time.Duration(hours) * time.Hour); return &t }
	again, failed := &securitysource.OverviewRetro{Rules: 8}, &securitysource.OverviewRetro{Note: "권한이 없습니다"}
	quiet := []securitysource.OverviewBucket{}
	seen := []securitysource.OverviewBucket{{Time: *at(3), Total: 6, Retro: 2, Levels: map[string]int{"high": 4}}}
	watch := func(since *time.Time) *securitysource.OverviewWatch {
		return &securitysource.OverviewWatch{Detectors: 1, Since: since}
	}
	for name, c := range map[string]struct {
		watch    *securitysource.OverviewWatch
		retro    *securitysource.OverviewRetro
		timeline []securitysource.OverviewBucket
		want     []string
	}{
		"enabled on the second day, checked again": {watch(at(30)), again, quiet, []string{
			"| 10 | 0 | 0 | 0 | 소급 |", "| 7 | 0 | 0 | 0 | 0 | 소급 + 실시간 |", "지금 탐지기는 2026-12-15 06:00부터", "다시 검사했습니다(소급)", "| 탐지 결과 | 0 |"}},
		"enabled on the second day only": {watch(at(30)), failed, quiet, []string{
			"| 10 | 0 | - | - | 검사 안 함 |", "| 0 | 0 | 0 | 0 | 실시간 일부 |", "| 탐지 결과 | 0 |",
			"- 탐지 규칙으로 검사하지 못한 로그: 2026-12-14 00:00 ~ 2026-12-15 06:00\n"}},
		"an earlier detector's findings": {watch(at(30)), failed, seen, []string{"| 10 | 0 | 6 | 4 | 이전 탐지기 |"}},
		"enabled after the period": {watch(at(200)), failed, quiet, []string{
			"| 10 | 0 | - | - | 검사 안 함 |", "이 기간이 끝난 뒤(2026-12-22 08:00)", "| 탐지 결과 | 검사 안 함 |", "| 사건 | 검사 안 함 |",
			"이 기간의 로그를 탐지 규칙으로 검사하지 못해 알 수 없습니다.", "검사하지 못한 로그: 2026-12-14 00:00 ~ 2026-12-21 00:00"}},
		"none enabled": {&securitysource.OverviewWatch{}, &securitysource.OverviewRetro{}, quiet, []string{
			"검사 안 함 |", "켜진 탐지기가 없어 지금 들어오는", "| 탐지 결과 | 검사 안 함 |"}},
		"missed while enabled": {&securitysource.OverviewWatch{Detectors: 1, Since: at(-1), Missed: 2}, again, seen, []string{
			"| 6 | 4 | 실시간 · 빠진 것 있음 |", "- 탐지기가 켜져 있는데도 탐지 결과에서 빠진 요청 2건\n"}},
		"one of them turned off": {&securitysource.OverviewWatch{Detectors: 1, Since: at(-1), Stopped: []securitysource.StoppedDetector{
			{ID: "d2", Name: "web-2", At: *at(30), Rules: 4}}}, again, quiet, []string{
			"- 이 기간에 꺼져 지금도 꺼져 있는 탐지기 1개\n", "꺼진 뒤의 로그는 그 탐지기의 규칙으로 검사하지 않았습니다.", "- web-2: 2026-12-15 06:00부터, 규칙 4개\n"}},
		"one of them deleted": {&securitysource.OverviewWatch{Detectors: 1, Since: at(-1), Deleted: []securitysource.DeletedDetector{
			{ID: "d2", Name: "web-2", SeenAt: *at(29), At: *at(30), Rules: 4}}}, again, quiet, []string{
			"- 이 기간에 지워진 탐지기 1개\n", "그 뒤의 로그는 그 탐지기의 규칙으로 검사하지 않았습니다.", "- web-2: 마지막 확인 2026-12-15 05:00, 없어진 것을 확인 2026-12-15 06:00, 규칙 4개\n"}},
		"detectors not listed":       {nil, failed, quiet, []string{"| 0 | 0 | 알 수 없음 |", "탐지기 목록을 읽지 못해", "| 탐지 결과 | 0 |"}},
		"enabled at an unknown time": {watch(nil), failed, quiet, []string{"| 0 | 0 | 알 수 없음 |", "켜진 시각을 읽지 못해"}},
	} {
		d.Watch, d.Retro, d.Timeline = c.watch, c.retro, c.timeline
		d.Total, d.IncidentTotal, d.Rules, d.Incidents, d.Groups, d.Attackers = 0, 0, nil, nil, nil, nil
		got := r.document().Markdown()
		for _, want := range c.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q in\n%s", name, want, got)
			}
		}
	}

	// A week before the first log: nothing to say of attacks either way.
	o.Logs = &securitysource.OverviewLogs{Baseline: &securitysource.OverviewBaseline{}}
	d.Watch, d.Retro, d.Timeline = watch(at(200)), again, quiet
	got := r.document().Markdown()
	for _, want := range []string{"| 탐지 결과 | 로그 없음 |", "| 사건 | 로그 없음 |", "| 0 | - | - | 로그 없음 |", "남아 있는 로그가 없어 알 수 없습니다."} {
		if !strings.Contains(got, want) {
			t.Errorf("no logs: no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "이 기간에 사건이 없습니다.") || strings.Contains(got, "검사하지 못한 로그") {
		t.Errorf("no logs, but the report says there was nothing:\n%s", got)
	}
}

func TestSIEMRules(t *testing.T) {
	t.Setenv(practiceRulesEnv, "")
	if got, err := siemRules(); got != nil || err != nil {
		t.Fatalf("not set: %v, %v", got, err)
	}
	path := filepath.Join(t.TempDir(), "rules.json")
	t.Setenv(practiceRulesEnv, path)
	if _, err := siemRules(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"rules":[{"id":"r1","title":"SQL","level":"high","tags":["attack.t1190"],"query":"a: b","aggregation":false}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := siemRules()
	if want := []securitysource.RuleDefinition{{ID: "r1", Title: "SQL", Level: "high", Tags: []string{"attack.t1190"}, Query: "a: b"}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("rules = %+v, %v", got, err)
	}
}
