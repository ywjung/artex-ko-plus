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

func TestSIEMAnomalyNotice(t *testing.T) {
	at := time.Date(2026, 12, 21, 4, 30, 0, 0, time.UTC)
	spike := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyRequestSpike, Severity: "high", Time: &at,
		Count: 1234, Baseline: 12.46}
	key, snap := siemAnomalyNotice(7, "실습 OpenSearch", spike, "30m")
	if key != "request_spike:2026-12-21T04:30:00Z" {
		t.Fatalf("spike key = %q", key)
	}
	if snap.Kind != notify.EventSIEMAnomaly || snap.Name != "요청 급증" || snap.Severity != "high" ||
		snap.Link != "/defensive/siem/?range=24h&source=7" || snap.FindingID != 0 {
		t.Fatalf("spike snapshot = %+v", snap)
	}
	if !strings.HasPrefix(snap.Summary, "실습 OpenSearch: ") || !strings.Contains(snap.Summary, "부터 30분 동안 1,234건 · 평소(중앙값) 12.5건") {
		t.Fatalf("spike summary = %q", snap.Summary)
	}

	auth := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyAuthFailures, Severity: "medium",
		Subject: "10.0.0.7", Count: 151, Artex: 20, Unverified: 3, New: true}
	key, snap = siemAnomalyNotice(7, "실습 OpenSearch", auth, "30m")
	if key != "auth_failures:10.0.0.7" || snap.Name != "인증 실패 반복 · 10.0.0.7" {
		t.Fatalf("auth key %q, name %q", key, snap.Name)
	}
	if want := "실습 OpenSearch: 최근 24시간 동안 401·403 응답 151회 · 처음 보는 출발지 · 그중 ARTEX 진단 20건 · 확인 안 된 검증 ID 3건"; snap.Summary != want {
		t.Fatalf("auth summary = %q\nwant %q", snap.Summary, want)
	}

	// A sign-in attack says how far it spread, and who got in.
	account := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyAccountAttack, Severity: "high", Subject: "admin@lab.test", Count: 60,
		SourceCount: 12, Sources: []securitysource.OverviewTerm{{Key: "10.0.0.7", Count: 9}, {Key: "10.0.0.8", Count: 5}},
		Succeeded: 1, SucceededBy: []securitysource.OverviewTerm{{Key: "10.0.0.8", Count: 1}}}
	key, snap = siemAnomalyNotice(7, "s", account, "30m")
	if key != "account_attack:admin@lab.test" || snap.Name != "한 계정에 여러 출발지 · admin@lab.test" ||
		snap.Summary != "s: 최근 24시간 동안 출발지 12곳에서 이 계정으로 401·403 응답 60회 · 많은 곳 10.0.0.7 (9), 10.0.0.8 (5)"+
			" · 실패한 출발지 중 1곳은 이 계정으로 2xx 응답도 받음: 10.0.0.8" {
		t.Fatalf("account notice %q = %q / %q", key, snap.Name, snap.Summary)
	}
	spray := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyPasswordSpray, Severity: "medium", Subject: "10.0.0.7", Count: 24, Accounts: 24, New: true}
	key, snap = siemAnomalyNotice(7, "s", spray, "30m")
	if key != "password_spray:10.0.0.7" || snap.Name != "한 출발지가 여러 계정 · 10.0.0.7" ||
		snap.Summary != "s: 최근 24시간 동안 계정 24개로 401·403 응답 24회 · 처음 보는 출발지" {
		t.Fatalf("spray notice %q = %q / %q", key, snap.Name, snap.Summary)
	}

	scan := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyPathScan, Severity: "high", Subject: "10.0.0.9",
		Count: 900, Paths: 310, Ratio: 0.873}
	if _, snap = siemAnomalyNotice(7, "s", scan, "30m"); !strings.Contains(snap.Summary, "경로 310개에 900건 요청, 그중 4xx 87.3%") {
		t.Fatalf("scan summary = %q", snap.Summary)
	}

	// A long user agent is hashed in the key and cut in the title, but given
	// whole in the summary; NUL, which PostgreSQL text cannot hold, is dropped.
	agent := "sqlmap/1.8\x00 " + strings.Repeat("x", 300)
	tool := securitysource.OverviewAnomaly{Kind: securitysource.AnomalyAttackTool, Severity: "medium", Subject: agent,
		Count: 25, Sources: []securitysource.OverviewTerm{{Key: "10.210.1.1", Count: 25}}}
	key, snap = siemAnomalyNotice(7, "s", tool, "30m")
	if !strings.HasPrefix(key, "attack_tool:sha256:") || len(key) != len("attack_tool:sha256:")+64 {
		t.Fatalf("long subject key = %q", key)
	}
	if strings.ContainsRune(snap.Name+snap.Summary, 0) || !strings.HasSuffix(snap.Name, "…") ||
		!strings.Contains(snap.Summary, "User-Agent sqlmap/1.8 xxx") || !strings.Contains(snap.Summary, "출발지 10.210.1.1 (25)") {
		t.Fatalf("tool snapshot = %+v", snap)
	}
	if again, _ := siemAnomalyNotice(7, "other", tool, "1h"); again != key {
		t.Fatal("the key depends on more than the anomaly")
	}
	// A user agent the title holds whole is not repeated in the summary.
	tool.Subject = "sqlmap/1.8#stable (https://sqlmap.org)"
	if _, snap = siemAnomalyNotice(7, "s", tool, "30m"); snap.Name != "공격 도구 User-Agent · sqlmap/1.8#stable (https://sqlmap.org)" ||
		snap.Summary != "s: 최근 24시간 동안 25건 · 출발지 10.210.1.1 (25)" {
		t.Fatalf("short tool notice = %q / %q", snap.Name, snap.Summary)
	}
}

// siemFixedOverview stands in for the overview query: the given anomalies and
// detection rules for one connection, nothing for another test's. calls, when
// given, counts the queries for that connection.
func siemFixedOverview(sourceID int64, calls *int, anomalies []securitysource.OverviewAnomaly, rules []securitysource.OverviewRule) siemSourceOverview {
	return func(_ context.Context, s *db.SecuritySource, _ bool) (*securitysource.Overview, error) {
		if s.ID != sourceID {
			return &securitysource.Overview{Interval: "30m"}, nil
		}
		if calls != nil {
			*calls++
		}
		return &securitysource.Overview{Interval: "30m", Logs: &securitysource.OverviewLogs{Anomalies: anomalies},
			Detections: &securitysource.OverviewDetections{Rules: rules}}, nil
	}
}

func TestSIEMDetectionNotice(t *testing.T) {
	last := time.Date(2026, 12, 22, 6, 10, 0, 0, time.UTC)
	rule := securitysource.OverviewRule{Name: "ARTEX practice - SQL injection attempt", Level: "high", Count: 1234, Last: last,
		Artex: 2, Unverified: 1, Sources: []securitysource.OverviewTerm{{Key: "10.210.1.1", Count: 1200}, {Key: "10.0.0.7", Count: 34}},
		Outcomes: securitysource.OverviewOutcomes{OK: 1100, Rejected: 134, Success: 1100, Large: 3}}
	key, snap := siemDetectionNotice(7, "실습 OpenSearch", rule)
	if key != "detection:ARTEX practice - SQL injection attempt" {
		t.Fatalf("key = %q", key)
	}
	if snap.Kind != notify.EventSIEMDetection || snap.Name != "탐지 규칙 · ARTEX practice - SQL injection attempt" ||
		snap.Severity != "high" || snap.VulnClass != "SIEM 탐지" || snap.FindingID != 0 ||
		snap.Link != "/defensive/siem/?range=24h&rule=ARTEX+practice+-+SQL+injection+attempt&source=7&trace=1" {
		t.Fatalf("snapshot = %+v", snap)
	}
	at := last.In(time.Local).Format("01/02 15:04 MST")
	if want := "실습 OpenSearch: 최근 24시간 동안 1,234건 · 마지막 " + at +
		" · 출발지 10.210.1.1 (1,200), 10.0.0.7 (34) · 그중 ARTEX 진단 2건 · 확인 안 된 검증 ID 1건" +
		" · 성공 응답(2xx) 1,100건, 그중 평소보다 큰 응답 3건"; snap.Summary != want {
		t.Fatalf("summary = %q\nwant %q", snap.Summary, want)
	}
	// Without a suspected success the summary says nothing of responses.
	if _, plain := siemDetectionNotice(7, "s", securitysource.OverviewRule{Name: "r", Count: 2,
		Outcomes: securitysource.OverviewOutcomes{Rejected: 2}}); strings.Contains(plain.Summary, "응답") {
		t.Fatalf("summary = %q", plain.Summary)
	}
	// The key is the rule alone, so a later count or source is the same rule.
	if again, _ := siemDetectionNotice(7, "other", securitysource.OverviewRule{Name: rule.Name, Level: "high", Count: 1}); again != key {
		t.Fatal("the key depends on more than the rule")
	}
	long := securitysource.OverviewRule{Name: strings.Repeat("r", 300) + "\x00", Level: "informational", Count: 1}
	key, snap = siemDetectionNotice(7, "s", long)
	if !strings.HasPrefix(key, "detection:sha256:") || strings.ContainsRune(snap.Name, 0) || !strings.HasSuffix(snap.Name, "…") {
		t.Fatalf("long rule: key %q, name %q", key, snap.Name)
	}
	// A name a link cannot carry whole opens the connection, not a trace of
	// everything.
	for _, name := range []string{"bad\x00name", strings.Repeat("r", siemLinkValueMax+1), "bad\xffname"} {
		if _, snap = siemDetectionNotice(7, "s", securitysource.OverviewRule{Name: name, Count: 1}); snap.Link != "/defensive/siem/?range=24h&source=7" {
			t.Errorf("rule %.20q: link %q", name, snap.Link)
		}
	}
	for level, want := range map[string]string{"critical": "critical", "High": "high", "medium": "medium", "low": "low", "informational": "info", "": "info"} {
		if got := siemDetectionSeverity(level); got != want {
			t.Errorf("siemDetectionSeverity(%q) = %q, want %q", level, got, want)
		}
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
	for _, tc := range []struct {
		channels []*db.NotificationChannel
		want     [3]bool // anomalies, detections, incidents
	}{
		{[]*db.NotificationChannel{ch(&enabled, `{"min_severity":"high"}`),
			ch(&disabled, `{"on_siem_anomaly":true,"on_siem_detection":true,"on_siem_incident":true}`)}, [3]bool{}},
		{[]*db.NotificationChannel{ch(&enabled, `{}`), ch(&enabled, `{"on_siem_anomaly":true}`)}, [3]bool{true, false, false}},
		{[]*db.NotificationChannel{ch(&enabled, `{"on_siem_detection":true}`)}, [3]bool{false, true, false}},
		{[]*db.NotificationChannel{ch(&enabled, `{"on_siem_incident":true}`)}, [3]bool{false, false, true}},
	} {
		if a, d, i := siemWatchWanted(tc.channels); [3]bool{a, d, i} != tc.want {
			t.Errorf("%s: wanted %v, want %v", tc.channels[len(tc.channels)-1].Filter, [3]bool{a, d, i}, tc.want)
		}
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
	w.overview = siemFixedOverview(source.ID, &calls, []securitysource.OverviewAnomaly{
		{Kind: securitysource.AnomalyAuthFailures, Severity: "high", Subject: "10.0.0.7", Count: 151},
		{Kind: securitysource.AnomalyRequestSpike, Severity: "medium", Time: &at, Count: 400, Baseline: 20},
		// ARTEX's own diagnosis explains this one: no notice.
		{Kind: securitysource.AnomalyAttackTool, Severity: "medium", Subject: "sqlmap/1.8", Count: 25, Artex: 25},
	}, []securitysource.OverviewRule{
		// No channel takes detections: no notice, though the rule matched.
		{Name: "SQL injection attempt", Level: "high", Count: 3},
	})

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
		// The link opens the connection's overview over the range counted.
		if want := fmt.Sprintf("https://artex.example.com/defensive/siem/?range=24h&source=%d", source.ID); card == nil || card["singleURL"] != want {
			t.Fatalf("anomaly link = %v, want %s", body, want)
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

// TestSIEMDetectionWatchQueuesRulesOnce: a channel that takes detections gets
// one notice per rule that matched, ARTEX-only rules left out, and the same
// rule is not news again within the cooldown.
func TestSIEMDetectionWatchQueuesRulesOnce(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "실습 SIEM", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop", Kind: "alert", Findings: "artex_web"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })

	last := time.Now().Add(-10 * time.Minute)
	rules := []securitysource.OverviewRule{
		{Name: "SQL injection attempt", Level: "high", Count: 3, Last: last, Artex: 1,
			Sources: []securitysource.OverviewTerm{{Key: "10.210.1.1", Count: 3}}},
		{Name: "FTP directory access", Level: "low", Count: 5, Last: last},
		// Every match came from ARTEX's own diagnosis: no notice.
		{Name: "Scanner user agent", Level: "medium", Count: 4, Artex: 4},
		// An analyst muted it: no notice.
		{Name: "Path traversal attempt", Level: "high", Count: 2, Last: last},
	}
	if _, err := f.pg.MuteSIEMAnomaly(t.Context(), source.ID, siemMuteDetection, "Path traversal attempt", "", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	w := newSIEMAnomalyWatch(f.s)
	w.overview = siemFixedOverview(source.ID, nil, []securitysource.OverviewAnomaly{
		// No channel takes anomalies: no notice.
		{Kind: securitysource.AnomalyAuthFailures, Severity: "high", Subject: "10.0.0.7", Count: 151},
	}, rules)
	ch := f.createChannel(t, map[string]any{"name": "탐지", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_detection": true, "min_severity": "medium"}})
	if n := w.step(t.Context()); n != 2 {
		t.Fatalf("first step queued %d, want 2 (the two rules not ARTEX-only)", n)
	}
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("second step queued %d again", n)
	}
	// More matches of the same rule later in the day are not news either.
	rules[0].Count, rules[0].Last = 9, time.Now()
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("a rule that matched again was queued again within the cooldown (%d)", n)
	}

	f.deliver(t, ch, "https://artex.example.com")
	// The channel's minimum severity (medium) holds back the low rule.
	if hook.count() != 1 {
		t.Fatalf("channel got %d messages, want 1", hook.count())
	}
	body := hook.body(t, 0)
	text := markdownText(t, body)
	for _, want := range []string{"탐지 규칙 · SQL injection attempt", "실습 SIEM: 최근 24시간 동안 3건", "출발지 10.210.1.1", "그중 ARTEX 진단 1건"} {
		if !strings.Contains(text, want) {
			t.Fatalf("message lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "인증 실패") || strings.Contains(text, "Scanner") {
		t.Fatalf("message holds what the channel did not take:\n%s", text)
	}
	// The link opens the trace of the rule's requests on that connection.
	want := fmt.Sprintf("https://artex.example.com/defensive/siem/?range=24h&rule=SQL+injection+attempt&source=%d&trace=1", source.ID)
	if card, _ := body["actionCard"].(map[string]any); card == nil || card["singleURL"] != want {
		t.Fatalf("detection link = %v, want %s", body, want)
	}

	// Ten times the count last notified is news within the cooldown, once.
	rules[0].Count = 30
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("a surge queued %d, want 1", n)
	}
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("the surge queued again (%d)", n)
	}
	f.deliver(t, ch, "https://artex.example.com")
	if hook.count() != 2 {
		t.Fatalf("channel got %d messages, want 2", hook.count())
	}
	text = markdownText(t, hook.body(t, 1))
	for _, want := range []string{"탐지 규칙 급증 · SQL injection attempt", "최근 24시간 동안 30건", "마지막 알림 때 3건에서 10배 넘게 늘어 다시 알립니다"} {
		if !strings.Contains(text, want) {
			t.Fatalf("surge message lacks %q:\n%s", want, text)
		}
	}
}

// A notice keeps its in-app path whether or not a link base is set, and its
// link is that path on the base; an access alert says what it is.
func TestNotifyItemPaths(t *testing.T) {
	n := &Notifier{}
	snap := notify.Snapshot{Kind: notify.EventSIEMDetection, Name: "탐지 규칙 · x", Link: "/defensive/siem/?range=24h&source=7"}
	item, err := n.itemFor(t.Context(), snap, "")
	if err != nil || item.Kind != notify.EventSIEMDetection || item.DetailPath != snap.Link || item.DetailURL != "" {
		t.Fatalf("without a base: %+v, %v", item, err)
	}
	if item, _ = n.itemFor(t.Context(), snap, "https://artex.example"); item.DetailURL != "https://artex.example"+snap.Link {
		t.Fatalf("with a base: %+v", item)
	}
	msg := accessAlertMessage(accessAlertLocked, "10.0.0.7", "15분", "")
	if it := msg.Items[0]; it.Kind != notify.EventAccessAlert || it.DetailPath != "/system/access/" || it.DetailURL != "" {
		t.Fatalf("access alert: %+v", it)
	}
	if it := notifyTestMessage("").Items[0]; it.Kind != notify.EventTest || it.DetailPath != "/" {
		t.Fatalf("test message: %+v", it)
	}
}
