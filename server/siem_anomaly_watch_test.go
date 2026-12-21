package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMAnomalyNotice(t *testing.T) {
	at := time.Date(2026, 12, 21, 4, 30, 0, 0, time.UTC)
	spike := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyRequestSpike, Severity: "high", Time: &at,
		Count: 1234, Baseline: 12.46}
	key, snap := siemAnomalyNotice("실습 OpenSearch", spike, "30m")
	if key != "request_spike:2026-12-21T04:30:00Z" {
		t.Fatalf("spike key = %q", key)
	}
	if snap.Kind != notify.EventSIEMAnomaly || snap.Name != "요청 급증" || snap.Severity != "high" ||
		snap.Link != "/defensive/siem/" || snap.FindingID != 0 {
		t.Fatalf("spike snapshot = %+v", snap)
	}
	if !strings.HasPrefix(snap.Summary, "실습 OpenSearch: ") || !strings.Contains(snap.Summary, "부터 30분 동안 1,234건 · 평소(중앙값) 12.5건") {
		t.Fatalf("spike summary = %q", snap.Summary)
	}

	auth := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyAuthFailures, Severity: "medium",
		Subject: "10.0.0.7", Count: 151, Artex: 20, Unverified: 3, New: true}
	key, snap = siemAnomalyNotice("실습 OpenSearch", auth, "30m")
	if key != "auth_failures:10.0.0.7" || snap.Name != "인증 실패 반복 · 10.0.0.7" {
		t.Fatalf("auth key %q, name %q", key, snap.Name)
	}
	if want := "실습 OpenSearch: 최근 24시간 동안 401·403 응답 151회 · 처음 보는 출발지 · 그중 ARTEX 진단 20건 · 확인 안 된 검증 ID 3건"; snap.Summary != want {
		t.Fatalf("auth summary = %q\nwant %q", snap.Summary, want)
	}

	scan := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyPathScan, Severity: "high", Subject: "10.0.0.9",
		Count: 900, Paths: 310, Ratio: 0.873}
	if _, snap = siemAnomalyNotice("s", scan, "30m"); !strings.Contains(snap.Summary, "경로 310개에 900건 요청, 그중 4xx 87.3%") {
		t.Fatalf("scan summary = %q", snap.Summary)
	}

	// A long user agent is hashed in the key and cut in the title, but given
	// whole in the summary; NUL, which PostgreSQL text cannot hold, is dropped.
	agent := "sqlmap/1.8\x00 " + strings.Repeat("x", 300)
	tool := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyAttackTool, Severity: "medium", Subject: agent,
		Count: 25, Sources: []securitysource.OverviewTerm{{Key: "10.210.1.1", Count: 25}}}
	key, snap = siemAnomalyNotice("s", tool, "30m")
	if !strings.HasPrefix(key, "attack_tool:sha256:") || len(key) != len("attack_tool:sha256:")+64 {
		t.Fatalf("long subject key = %q", key)
	}
	if strings.ContainsRune(snap.Name+snap.Summary, 0) || !strings.HasSuffix(snap.Name, "…") ||
		!strings.Contains(snap.Summary, "User-Agent sqlmap/1.8 xxx") || !strings.Contains(snap.Summary, "출발지 10.210.1.1 (25)") {
		t.Fatalf("tool snapshot = %+v", snap)
	}
	if again, _ := siemAnomalyNotice("other", tool, "1h"); again != key {
		t.Fatal("the key depends on more than the anomaly")
	}
	// A user agent the title holds whole is not repeated in the summary.
	tool.Subject = "sqlmap/1.8#stable (https://sqlmap.org)"
	if _, snap = siemAnomalyNotice("s", tool, "30m"); snap.Name != "공격 도구 User-Agent · sqlmap/1.8#stable (https://sqlmap.org)" ||
		snap.Summary != "s: 최근 24시간 동안 25건 · 출발지 10.210.1.1 (25)" {
		t.Fatalf("short tool notice = %q / %q", snap.Name, snap.Summary)
	}
}

func TestSIEMAnomalyFormatting(t *testing.T) {
	for in, want := range map[string]string{"30m": "30분", "1h": "1시간", "12h": "12시간", "1d": "1일", "odd": "odd"} {
		if got := siemDuration(in); got != want {
			t.Errorf("siemDuration(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[int]string{0: "0", 12: "12", 999: "999", 1000: "1,000", 1234567: "1,234,567", -1234: "-1,234"} {
		if got := siemCount(in); got != want {
			t.Errorf("siemCount(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestSIEMWatchWanted(t *testing.T) {
	enabled, disabled := true, false
	ch := func(on *bool, filter string) *db.NotificationChannel {
		return &db.NotificationChannel{Enabled: on, Filter: []byte(filter)}
	}
	if siemWatchWanted([]*db.NotificationChannel{ch(&enabled, `{"min_severity":"high"}`), ch(&disabled, `{"on_siem_anomaly":true}`)}) {
		t.Fatal("watching with no enabled channel opted in")
	}
	if !siemWatchWanted([]*db.NotificationChannel{ch(&enabled, `{}`), ch(&enabled, `{"on_siem_anomaly":true}`)}) {
		t.Fatal("not watching though a channel opted in")
	}
}

// TestSIEMAnomalyWatchQueuesNewAnomaliesOnce runs the watch against a saved
// OpenSearch connection, its anomalies fixed in place of the query, through
// the real notifier to a fake webhook.
func TestSIEMAnomalyWatchQueuesNewAnomaliesOnce(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	plain := f.createChannel(t, map[string]any{"name": "취약점만", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}})

	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "실습 OpenSearch", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "audit"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })

	at := time.Now().Add(-time.Hour).Truncate(30 * time.Minute)
	calls := 0
	w := newSIEMAnomalyWatch(f.s)
	w.anomalies = func(_ context.Context, s *db.SecuritySource) ([]securitysource.OverviewAnomaly, string, error) {
		if s.ID != source.ID {
			return nil, "30m", nil // another test's connection
		}
		calls++
		return []securitysource.OverviewAnomaly{
			{Kind: securitysource.AnomalyAuthFailures, Severity: "high", Subject: "10.0.0.7", Count: 151},
			{Kind: securitysource.AnomalyRequestSpike, Severity: "medium", Time: &at, Count: 400, Baseline: 20},
			// ARTEX's own diagnosis explains this one: no notice.
			{Kind: securitysource.AnomalyAttackTool, Severity: "medium", Subject: "sqlmap/1.8", Count: 25, Artex: 25},
		}, "30m", nil
	}

	// No channel takes anomalies yet: OpenSearch is not asked.
	if n := w.step(t.Context()); n != 0 || calls != 0 {
		t.Fatalf("watched with no channel opted in: queued %d, asked %d times", n, calls)
	}
	siem := f.createChannel(t, map[string]any{"name": "이상 징후", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_anomaly": true}})
	if n := w.step(t.Context()); n != 2 || calls != 1 {
		t.Fatalf("first step queued %d (want 2), asked %d times", n, calls)
	}
	// The same anomalies again are not news.
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("second step queued %d again", n)
	}

	f.deliver(t, plain, "https://artex.example.com")
	if hook.count() != 0 {
		t.Fatalf("a channel that did not opt in got %d messages", hook.count())
	}
	f.deliver(t, siem, "https://artex.example.com")
	if hook.count() != 2 {
		t.Fatalf("opted-in channel got %d messages, want 2", hook.count())
	}
	var texts []string
	for i := range hook.count() {
		body := hook.body(t, i)
		texts = append(texts, markdownText(t, body))
		card, _ := body["actionCard"].(map[string]any)
		if card == nil || card["singleURL"] != "https://artex.example.com/defensive/siem/" {
			t.Fatalf("anomaly link = %v", body)
		}
	}
	all := strings.Join(texts, "\n")
	for _, want := range []string{"인증 실패 반복 · 10.0.0.7", "요청 급증", "실습 OpenSearch: 최근 24시간 동안 401·403 응답 151회", "SIEM 이상 징후"} {
		if !strings.Contains(all, want) {
			t.Fatalf("messages lack %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "sqlmap") {
		t.Fatalf("an anomaly ARTEX's own diagnosis explains was sent:\n%s", all)
	}
}
