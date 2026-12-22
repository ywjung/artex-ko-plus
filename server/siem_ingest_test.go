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

func TestSIEMIngestNotice(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	last := now.Add(-3*time.Hour - 12*time.Minute)
	s := securitysource.OverviewIngest{Stream: "practice-juice-shop-* · juice_shop.audit", Label: "Juice Shop 감사", Kind: "audit",
		Status: securitysource.IngestStopped, Severity: "medium", Last: &last, ActiveHours: 22, Count: 4321, Watched: true, QuietMinutes: 120}
	key, snap := siemIngestNotice(7, "실습 OpenSearch", s, now)
	if key != "ingest:practice-juice-shop-* · juice_shop.audit@2026-12-22T08:48:00Z" {
		t.Fatalf("key = %q", key)
	}
	if snap.Kind != notify.EventSIEMAnomaly || snap.VulnClass != "SIEM 로그 수집" || snap.Name != "로그 수집 멈춤 · Juice Shop 감사" ||
		snap.Severity != "medium" || snap.Link != "/defensive/siem/?range=24h&source=7" {
		t.Fatalf("snapshot = %+v", snap)
	}
	at := last.In(time.Local).Format("01/02 15:04 MST")
	want := "실습 OpenSearch: 마지막 수신 " + at + "(3시간 12분 전) · 평소 24시간 중 22시간 수신, 4,321건 · 2시간 넘게 조용하면 멈춤으로 봅니다" +
		" · practice-juice-shop-* · juice_shop.audit"
	if snap.Summary != want {
		t.Fatalf("summary = %q\nwant      %q", snap.Summary, want)
	}

	// Without a label the title names the stream (clipped), the summary does
	// not again, and a long one is hashed in the key.
	s.Label, s.Stream = "", strings.Repeat("a", 300)
	key, snap = siemIngestNotice(7, "실습", s, now)
	if !strings.HasPrefix(key, "ingest:sha256:") || strings.Contains(snap.Summary, "aaaa") ||
		snap.Name != "로그 수집 멈춤 · "+strings.Repeat("a", 80)+"…" {
		t.Fatalf("long stream: key %q, snapshot %+v", key, snap)
	}
}

func TestSIEMElapsed(t *testing.T) {
	for d, want := range map[time.Duration]string{
		-time.Minute: "0분", 59 * time.Second: "0분", 45 * time.Minute: "45분", time.Hour: "1시간",
		25*time.Hour + 5*time.Minute: "25시간 5분", 49 * time.Hour: "2일", 9 * 24 * time.Hour: "9일",
	} {
		if got := siemElapsed(d); got != want {
			t.Errorf("siemElapsed(%v) = %q, want %q", d, got, want)
		}
	}
}

// TestSIEMIngestWatchQueuesStopsOnce: a channel that takes anomalies hears of
// a stopped stream once, again when the stop turns high, and anew for a later
// stop. The watch asks for the ingestion check only for such a channel.
func TestSIEMIngestWatchQueuesStopsOnce(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "실습 OpenSearch", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "audit"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })

	last := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	streams := []securitysource.OverviewIngest{
		{Stream: "practice-juice-shop-*", Kind: "audit", Status: securitysource.IngestStopped, Severity: "medium", Last: &last,
			ActiveHours: 24, Count: 2400, Watched: true, QuietMinutes: 60},
		// Bursty or receiving streams are only shown.
		{Stream: "practice-sample-web", Kind: "audit", Status: securitysource.IngestSporadic, Last: &last, ActiveHours: 4, Count: 50},
		{Stream: "waf-alerts", Kind: "alert", Status: securitysource.IngestReceiving, Last: &last, ActiveHours: 24, Count: 99, Watched: true},
	}
	var asked []bool
	w := newSIEMAnomalyWatch(f.s)
	w.overview = func(_ context.Context, s *db.SecuritySource, ingest bool) (*securitysource.Overview, error) {
		if s.ID != source.ID {
			return &securitysource.Overview{Interval: "30m"}, nil
		}
		asked = append(asked, ingest)
		out := &securitysource.Overview{Interval: "30m", Logs: &securitysource.OverviewLogs{}}
		if ingest {
			out.Ingest = streams
		}
		return out, nil
	}

	// A channel that takes only detections needs no ingestion check.
	f.createChannel(t, map[string]any{"name": "탐지", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_detection": true}})
	if n := w.step(t.Context()); n != 0 || len(asked) != 1 || asked[0] {
		t.Fatalf("detections only: queued %d, asked %v", n, asked)
	}
	ch := f.createChannel(t, map[string]any{"name": "이상 징후", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_anomaly": true}})
	if n := w.step(t.Context()); n != 1 || !asked[1] {
		t.Fatalf("first step queued %d (want 1), asked %v", n, asked)
	}
	if n := w.step(t.Context()); n != 0 {
		t.Fatalf("the same stop was queued again (%d)", n)
	}
	// Turning high is news within the cooldown.
	streams[0].Severity = "high"
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("the stop turning high queued %d, want 1", n)
	}
	// Data came back and stopped again: a new stop.
	later := last.Add(time.Hour)
	streams[0].Last = &later
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("a later stop queued %d, want 1", n)
	}

	f.deliver(t, ch, "https://artex.example.com")
	if hook.count() != 3 {
		t.Fatalf("channel got %d messages, want 3", hook.count())
	}
	text := markdownText(t, hook.body(t, 0))
	for _, want := range []string{"로그 수집 멈춤 · practice-juice-shop-", "실습 OpenSearch: 마지막 수신", "평소 24시간 중 24시간 수신, 2,400건",
		"1시간 넘게 조용하면 멈춤으로 봅니다"} {
		if !strings.Contains(text, want) {
			t.Fatalf("message lacks %q:\n%s", want, text)
		}
	}
	all := ""
	for i := range hook.count() {
		all += markdownText(t, hook.body(t, i))
	}
	if strings.Contains(all, "practice-sample-web") || strings.Contains(all, "waf-alerts") {
		t.Fatalf("a stream that did not stop was sent:\n%s", all)
	}
	want := fmt.Sprintf("https://artex.example.com/defensive/siem/?range=24h&source=%d", source.ID)
	if card, _ := hook.body(t, 0)["actionCard"].(map[string]any); card == nil || card["singleURL"] != want {
		t.Fatalf("link = %v, want %s", hook.body(t, 0), want)
	}
}
