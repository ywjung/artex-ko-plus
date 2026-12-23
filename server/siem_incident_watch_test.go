package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

// chainIncident is an address's incident from start that became an attack
// chain eight minutes in and ended at fifteen.
func chainIncident(ip string, start time.Time) securitysource.OverviewIncident {
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	success := at(8)
	return securitysource.OverviewIncident{SourceIP: ip, Start: start, End: at(15), Count: 32, Stage: securitysource.StageSuccess, Level: "high",
		State:    securitysource.TriageStateNew,
		Outcomes: securitysource.OverviewOutcomes{OK: 16, Rejected: 16, Success: 12, Large: 1},
		Risk:     securitysource.OverviewRisk{Score: 85, Level: securitysource.RiskLevelHigh},
		Chain:    &securitysource.IncidentChain{Recon: start, Attempt: at(3), Success: success},
		Rules: []securitysource.IncidentRule{{Rule: "FTP directory access", Level: "low", Count: 20, First: start, Last: at(10)},
			{Rule: "Login failure", Level: "medium", Count: 5, First: at(2), Last: at(9)},
			{Rule: "Cross-site scripting attempt", Level: "high", Count: 4, First: at(3), Last: at(12)},
			{Rule: "SQL injection attempt", Level: "high", Count: 3, First: at(4), Last: at(15), Success: &success}}}
}

func TestSIEMIncidentNotices(t *testing.T) {
	zone := time.Local
	time.Local = time.FixedZone("KST", 9*3600)
	t.Cleanup(func() { time.Local = zone })
	start := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	i := chainIncident("10.210.1.1", start)
	key, snap := siemChainNotice(7, "실습 OpenSearch", i)
	link := "/defensive/siem/?from=2026-12-22T06%3A00%3A00Z&range=24h&source=7&source_ip=10.210.1.1&trace=1"
	if key != "chain:10.210.1.1" || snap.Kind != notify.EventSIEMIncident || snap.Name != "공격 연쇄 · 10.210.1.1" || snap.Severity != "high" ||
		snap.VulnClass != "SIEM 공격 연쇄" || snap.Link != link {
		t.Fatalf("chain = %q %+v", key, snap)
	}
	held := " · 위험도 85/100 · 탐지 32건, 마지막 12/22 15:15 KST · 성공 응답(2xx) 12건, 그중 평소보다 큰 응답 1건" +
		" · 규칙 SQL injection attempt (3), FTP directory access (20), Login failure (5) 외 1개"
	if want := "실습 OpenSearch: 정찰 12/22 15:00 KST → 공격 시도 15:03 → 성공 응답 15:08, 8분" + held; snap.Summary != want {
		t.Fatalf("chain summary = %q\nwant %q", snap.Summary, want)
	}
	i.Chain.Success = start.Add(20 * time.Second)
	if _, snap := siemChainNotice(7, "s", i); !strings.Contains(snap.Summary, ", 1분 안 ·") {
		t.Fatalf("a chain within a minute = %q", snap.Summary)
	}

	i.State, i.New = securitysource.TriageStateReopened, 3
	i.Review = &securitysource.IncidentReview{StartedAt: start, DetectionTriage: securitysource.DetectionTriage{
		Status: securitysource.TriageClosed, Verdict: "test", UpdatedAt: start.Add(12 * time.Minute)}}
	key, snap = siemReopenedNotice(7, "실습 OpenSearch", i)
	if key != "reopened:10.210.1.1" || snap.Name != "종료한 사건 다시 이어짐 · 10.210.1.1" || snap.Severity != "high" ||
		snap.VulnClass != "SIEM 사건" || snap.Link != link {
		t.Fatalf("reopened = %q %+v", key, snap)
	}
	if want := "실습 OpenSearch: 12/22 15:12 KST에 종료(검증 트래픽)한 사건에 새 탐지 3건 · 진행 성공 응답" + held; snap.Summary != want {
		t.Fatalf("reopened summary = %q\nwant %q", snap.Summary, want)
	}
	i.Review.Verdict = "" // closed by its groups with differing verdicts
	if _, snap := siemReopenedNotice(7, "s", i); !strings.Contains(snap.Summary, "에 종료한 사건에") {
		t.Fatalf("no verdict = %q", snap.Summary)
	}
	// An IPv6 address of any length and a malformed one still make a key.
	if key, _ := siemChainNotice(7, "s", chainIncident(strings.Repeat("a", 300)+"\x00\xff", start)); !strings.HasPrefix(key, "chain:sha256:") {
		t.Fatalf("long address key = %q", key)
	}
}

// signInIncident is an address's incident without a chain whose guessing got
// it into the accounts, a minute apart from ten minutes in.
func signInIncident(ip string, start time.Time, accounts ...string) securitysource.OverviewIncident {
	i := chainIncident(ip, start)
	i.Chain = nil
	for n, account := range accounts {
		i.SignIns = append(i.SignIns, securitysource.SignIn{Account: account, At: start.Add(time.Duration(10+n) * time.Minute), Failures: 24})
	}
	return i
}

func TestSIEMSignInNotice(t *testing.T) {
	zone := time.Local
	time.Local = time.FixedZone("KST", 9*3600)
	t.Cleanup(func() { time.Local = zone })
	start := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	key, snap := siemSignInNotice(7, "실습 OpenSearch", signInIncident("10.210.1.1", start, "admin@lab.test"))
	if key != "signin:10.210.1.1" || snap.Kind != notify.EventSIEMIncident || snap.Name != "비밀번호 대입 뒤 로그인 성공 · 10.210.1.1" || snap.Severity != "high" ||
		!strings.HasPrefix(snap.Summary, "실습 OpenSearch: admin@lab.test 계정에 24번 실패한 뒤 12/22 15:10 KST에 로그인 · 위험도 85/100") {
		t.Fatalf("notice = %q %+v", key, snap)
	}
	// The sign-in completed the chain: one notice tells both.
	i := signInIncident("10.210.1.1", start, "admin@lab.test")
	i.Chain = &securitysource.IncidentChain{Recon: start, Attempt: start.Add(3 * time.Minute), Success: i.SignIns[0].At}
	if _, snap := siemSignInNotice(7, "s", i); !signInChain(i) || !strings.Contains(snap.Summary, "에 로그인 · 공격 연쇄: 정찰 12/22 15:00 KST → 공격 시도 15:03 → 성공 응답 15:10, 10분 ·") {
		t.Fatalf("with a chain = %q", snap.Summary)
	}
	// The latest first, and no more than three.
	list := signInIncident("ip", start, "a", "b", "c", "d").SignIns
	list[3].Accounts = 13
	want := "계정 13개에 24번 실패한 뒤 15:13에 d 계정으로 로그인, c 계정에 24번 실패한 뒤 15:12에 로그인, b 계정에 24번 실패한 뒤 15:11에 로그인 외 1개 계정"
	if got := siemSignIns(list, func(at time.Time) string { return at.In(time.Local).Format("15:04") }); got != want {
		t.Fatalf("sign-ins = %q\nwant %q", got, want)
	}
}

// TestSIEMIncidentWatchQueuesOnce: a channel that takes incidents hears of an
// attack chain once an incident, not of an incident without one, of one an
// analyst closed or of an address whose notices are muted, and of a closed
// incident that went on once each time it was closed.
func TestSIEMIncidentWatchQueuesOnce(t *testing.T) {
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
	now := time.Now().UTC().Truncate(time.Millisecond)
	closed := chainIncident("10.0.0.6", now.Add(-5*time.Hour))
	if _, err := f.pg.SaveSIEMIncidentReview(t.Context(), db.SIEMIncidentReview{SourceID: source.ID, SourceIP: closed.SourceIP,
		StartedAt: closed.Start, ReviewedThrough: closed.End, Status: securitysource.TriageClosed, Verdict: "true_positive"}, nil); err != nil {
		t.Fatal(err)
	}
	scan := chainIncident("10.0.0.8", now.Add(-4*time.Hour))
	scan.Chain, scan.Stage = nil, securitysource.StageRecon
	earlier := chainIncident("10.210.1.1", now.Add(-6*time.Hour))
	incidents := []securitysource.OverviewIncident{earlier, chainIncident("10.210.1.1", now.Add(-3*time.Hour)), closed, scan,
		chainIncident("10.0.0.9", now.Add(-2*time.Hour))}
	calls := 0
	w := newSIEMAnomalyWatch(f.s)
	w.overview = func(_ context.Context, s *db.SecuritySource, ingest bool) (*securitysource.Overview, error) {
		if s.ID != source.ID {
			return &securitysource.Overview{Interval: "30m"}, nil
		}
		if calls++; ingest {
			t.Error("asked for the streams' ingest, which no channel takes")
		}
		return &securitysource.Overview{Interval: "30m", Start: now.Add(-24 * time.Hour), End: now, Detections: &securitysource.OverviewDetections{
			// No channel takes detections: neither a rule nor a risky address is notified.
			Rules:     []securitysource.OverviewRule{{Name: "SQL injection attempt", Level: "high", Count: 3}},
			Attackers: []securitysource.OverviewAttacker{riskyAttacker("10.210.1.1", 100)}, Incidents: slices.Clone(incidents)}}, nil
	}
	f.createChannel(t, map[string]any{"name": "취약점만", "kind": notify.KindDingTalk, "config": map[string]any{"webhook": hook.URL}})
	if n := w.step(t.Context()); n != 0 || calls != 0 {
		t.Fatalf("watched with no channel opted in: queued %d, asked %d times", n, calls)
	}
	ch := f.createChannel(t, map[string]any{"name": "사건", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_incident": true}})
	// One for 10.210.1.1, its latest chain.
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("first step queued %d, want 1", n)
	}
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("the same chain was queued again (%d)", n)
	}
	// The incident going on is no news; the same address's next chain is.
	incidents[1].End, incidents[1].Count = now, 50
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("a chain that went on was queued again (%d)", n)
	}
	if _, err := f.pg.Exec(`UPDATE siem_anomaly_notices SET notified_at = now() - interval '150 minutes' WHERE source_id = $1`, source.ID); err != nil {
		t.Fatal(err)
	}
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("a chain notified since its incident started was queued again (%d)", n)
	}
	incidents = append(incidents, chainIncident("10.210.1.1", now.Add(-30*time.Minute)))
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("the address's next chain queued %d, want 1", n)
	}

	// A closed incident that went on: once, and again once closed again.
	reopened := chainIncident("10.0.0.5", now.Add(-2*time.Hour))
	reopened.Chain, reopened.State, reopened.New = nil, securitysource.TriageStateReopened, 4
	reopened.Review = &securitysource.IncidentReview{StartedAt: reopened.Start, DetectionTriage: securitysource.DetectionTriage{
		Status: securitysource.TriageClosed, Verdict: "false_positive", UpdatedAt: now.Add(-time.Hour)}}
	muted := reopened
	muted.SourceIP = "10.0.0.9"
	list := []securitysource.OverviewIncident{reopened, muted}
	for step, want := range []int{1, 0} {
		if n := w.notifyIncidents(t.Context(), source, list); n != want {
			t.Fatalf("reopened, step %d queued %d, want %d", step, n, want)
		}
	}
	list[0].Review.UpdatedAt = time.Now().Add(time.Second)
	if n := w.notifyIncidents(t.Context(), source, list); n != 1 {
		t.Fatalf("closed again and went on queued %d, want 1", n)
	}

	// A guessed sign-in: once, again when another account is got into, and in
	// place of the chain it completed.
	taken := signInIncident("10.0.0.4", now.Add(-40*time.Minute), "admin@lab.test")
	taken.Chain = &securitysource.IncidentChain{Recon: taken.Start, Attempt: taken.Start, Success: taken.SignIns[0].At}
	list = []securitysource.OverviewIncident{taken}
	for step, want := range []int{1, 0} {
		if n := w.notifyIncidents(t.Context(), source, list); n != want {
			t.Fatalf("signed in, step %d queued %d, want %d", step, n, want)
		}
	}
	list[0].SignIns = append(list[0].SignIns, securitysource.SignIn{Account: "jim@lab.test", At: time.Now().Add(time.Second), Failures: 12})
	if n := w.notifyIncidents(t.Context(), source, list); n != 1 {
		t.Fatalf("another account queued %d, want 1", n)
	}

	f.deliver(t, ch, "https://artex.example.com")
	if hook.count() != 6 {
		t.Fatalf("channel got %d messages, want 6", hook.count())
	}
	var all string
	for i := range hook.count() {
		all += markdownText(t, hook.body(t, i)) + "\n"
	}
	for _, want := range []string{"공격 연쇄 · 10.210.1.1", "정찰 ", "종료한 사건 다시 이어짐 · 10.0.0.5", "에 종료(오탐)한 사건에 새 탐지 4건",
		"비밀번호 대입 뒤 로그인 성공 · 10.0.0.4", "jim@lab.test 계정에 12번 실패한 뒤"} {
		if !strings.Contains(strings.ReplaceAll(all, `\`, ""), want) {
			t.Fatalf("messages lack %q:\n%s", want, all)
		}
	}
	for _, not := range []string{"10.0.0.6", "10.0.0.8", "10.0.0.9", "위험 출발지", "탐지 규칙"} {
		if strings.Contains(all, not) {
			t.Fatalf("messages hold %q:\n%s", not, all)
		}
	}
	first := incidents[1]
	want := fmt.Sprintf("https://artex.example.com/defensive/siem/?from=%s&range=24h&source=%d&source_ip=10.210.1.1&trace=1",
		strings.ReplaceAll(first.Start.Format(time.RFC3339Nano), ":", "%3A"), source.ID)
	if card, _ := hook.body(t, 0)["actionCard"].(map[string]any); card == nil || card["singleURL"] != want {
		t.Fatalf("link = %v, want %s", hook.body(t, 0), want)
	}
}
