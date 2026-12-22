package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

func riskyAttacker(ip string, score int) securitysource.OverviewAttacker {
	last := time.Date(2026, 12, 22, 6, 10, 0, 0, time.UTC)
	return securitysource.OverviewAttacker{SourceIP: ip, Stage: securitysource.StageSuccess, Level: "high", Last: &last, Detections: 32,
		Outcomes: securitysource.OverviewOutcomes{OK: 16, Rejected: 16, Success: 12, Large: 1},
		Rules: []securitysource.OverviewTerm{{Key: "SQL injection attempt", Count: 8}, {Key: "Cross-site scripting attempt", Count: 6},
			{Key: "Login failure", Count: 5}, {Key: "FTP directory access", Count: 4}},
		Anomalies: []string{securitysource.AnomalyAuthFailures, securitysource.AnomalyAttackTool},
		Risk:      securitysource.OverviewRisk{Score: score, Level: securitysource.RiskLevelHigh, Detections: 128, Anomalies: 45, Success: 50}}
}

func TestSIEMRiskNotice(t *testing.T) {
	key, snap := siemRiskNotice(7, "실습 OpenSearch", riskyAttacker("10.210.1.1", 100))
	if key != "risk:10.210.1.1" {
		t.Fatalf("key = %q", key)
	}
	if snap.Kind != notify.EventSIEMDetection || snap.Name != "위험 출발지 · 10.210.1.1" || snap.Severity != "critical" ||
		snap.VulnClass != "SIEM 위험 출발지" || snap.Link != "/defensive/siem/?range=24h&source=7&source_ip=10.210.1.1&trace=1" {
		t.Fatalf("snapshot = %+v", snap)
	}
	want := "실습 OpenSearch: 최근 24시간 위험도 100/100 (탐지 128 · 이상 징후 45 · 성공 응답 50) · 진행 성공 응답" +
		" · 성공 응답(2xx) 12건, 그중 평소보다 큰 응답 1건 · 이상 징후 인증 실패 반복, 공격 도구 User-Agent" +
		" · 탐지 32건: SQL injection attempt (8), Cross-site scripting attempt (6), Login failure (5) 외 1개 규칙"
	if snap.Summary != want {
		t.Fatalf("summary = %q\nwant %q", snap.Summary, want)
	}
	// Below the critical score it is high; an address known only from
	// anomalies names no rules.
	quiet := securitysource.OverviewAttacker{SourceIP: "192.0.2.5", Stage: securitysource.StageAttempt, Rules: []securitysource.OverviewTerm{},
		Anomalies: []string{securitysource.AnomalyAuthFailures},
		Risk:      securitysource.OverviewRisk{Score: 60, Level: securitysource.RiskLevelHigh, Anomalies: 60}}
	if _, snap := siemRiskNotice(7, "s", quiet); snap.Severity != "high" ||
		snap.Summary != "s: 최근 24시간 위험도 60/100 (탐지 0 · 이상 징후 60 · 성공 응답 0) · 진행 공격 시도 · 이상 징후 인증 실패 반복" {
		t.Fatalf("anomalies only = %+v", snap)
	}
}

func TestSIEMRiskMuted(t *testing.T) {
	at := time.Now()
	mutes := []*db.SIEMAnomalyMute{{Kind: siemMuteRisk, Subject: "10.0.0.7", Until: at.Add(time.Hour)},
		{Kind: siemMuteRisk, Subject: "10.0.0.8", Until: at.Add(-time.Second)},
		{Kind: securitysource.AnomalyAuthFailures, Subject: "10.0.0.9", Until: at.Add(time.Hour)}}
	for ip, want := range map[string]bool{"10.0.0.7": true, "10.0.0.8": false, "10.0.0.9": false} {
		if got := siemRiskMuted(mutes, ip); got != want {
			t.Errorf("siemRiskMuted(%q) = %v, want %v", ip, got, want)
		}
	}
}

// TestSIEMRiskWatchQueuesOnce: an address whose risk turns high is notified
// once a cooldown, again on turning critical; a medium one and a muted one
// are not.
func TestSIEMRiskWatchQueuesOnce(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "실습 OpenSearch", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "alert", Findings: "artex_web"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	if _, err := f.pg.MuteSIEMAnomaly(t.Context(), source.ID, siemMuteRisk, "10.0.0.9", "사내 점검 스캐너", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	medium := riskyAttacker("10.0.0.8", 59)
	medium.Risk.Level = securitysource.RiskLevelMedium
	attackers := []securitysource.OverviewAttacker{riskyAttacker("10.210.1.1", 75), medium, riskyAttacker("10.0.0.9", 100)}
	w := newSIEMAnomalyWatch(f.s)
	w.overview = func(_ context.Context, s *db.SecuritySource, _ bool) (*securitysource.Overview, error) {
		if s.ID != source.ID {
			return &securitysource.Overview{Interval: "30m"}, nil
		}
		return &securitysource.Overview{Interval: "30m", Detections: &securitysource.OverviewDetections{Attackers: attackers}}, nil
	}
	// A channel that takes only anomalies hears nothing of risk.
	f.createChannel(t, map[string]any{"name": "이상 징후", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_anomaly": true}})
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("anomalies only: queued %d", n)
	}
	ch := f.createChannel(t, map[string]any{"name": "탐지", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_detection": true}})
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("first step queued %d, want 1", n)
	}
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("the same address was queued again (%d)", n)
	}
	// Rising within high is no news; turning critical is.
	attackers[0].Risk.Score = 85
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("a higher high score queued %d", n)
	}
	attackers[0].Risk.Score = 95
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("turning critical queued %d, want 1", n)
	}

	f.deliver(t, ch, "https://artex.example.com")
	if hook.count() != 2 {
		t.Fatalf("channel got %d messages, want 2", hook.count())
	}
	text := markdownText(t, hook.body(t, 0))
	for _, want := range []string{"위험 출발지 · 10.210.1.1", "실습 OpenSearch: 최근 24시간 위험도 75/100", "12건, 그중 평소보다 큰 응답 1건"} { // markdown escapes "(2xx)"
		if !strings.Contains(text, want) {
			t.Fatalf("message lacks %q:\n%s", want, text)
		}
	}
	if all := markdownText(t, hook.body(t, 0)) + markdownText(t, hook.body(t, 1)); strings.Contains(all, "10.0.0.8") ||
		strings.Contains(all, "10.0.0.9") {
		t.Fatalf("a medium or muted address was sent:\n%s", all)
	}
	want := fmt.Sprintf("https://artex.example.com/defensive/siem/?range=24h&source=%d&source_ip=10.210.1.1&trace=1", source.ID)
	if card, _ := hook.body(t, 0)["actionCard"].(map[string]any); card == nil || card["singleURL"] != want {
		t.Fatalf("link = %v, want %s", hook.body(t, 0), want)
	}
}
