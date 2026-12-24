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

func TestSIEMDetectorNotice(t *testing.T) {
	zone := time.Local
	time.Local = time.FixedZone("KST", 9*3600)
	t.Cleanup(func() { time.Local = zone })
	to := time.Date(2026, 12, 22, 6, 10, 0, 0, time.UTC)
	missed := securitysource.OverviewWatch{Detectors: 1, Missed: 1204, MissedTo: &to, MissedLevel: "high",
		MissedRules: []securitysource.OverviewTerm{{Key: "SQL injection attempt", Count: 1200}, {Key: "Scanner", Count: 4}}}
	key, snap := siemDetectorNotice(7, "실습 OpenSearch", missed)
	want := "실습 OpenSearch: 탐지기가 켜져 있는데도 규칙에 맞는 요청 1,204건에 탐지 결과가 없습니다(최근 24시간) · 규칙 SQL injection attempt (1,200), Scanner (4)" +
		" · 마지막 12/22 15:10 KST · 탐지기가 돌고 있는지, 로그가 탐지기가 보는 인덱스에 쌓이는지 확인하세요"
	if key != "detector:missed" || snap.Kind != notify.EventSIEMAnomaly || snap.VulnClass != "SIEM 탐지기" || snap.Name != "탐지기가 요청을 놓침" ||
		snap.Severity != "high" || snap.Summary != want || snap.Link != "/defensive/siem/?range=24h&source=7" {
		t.Fatalf("missed = %q %+v", key, snap)
	}
	for level, want := range map[string]string{"critical": "high", "medium": "medium", "low": "medium", "": "medium"} {
		missed.MissedLevel = level
		if _, snap := siemDetectorNotice(7, "s", missed); snap.Severity != want {
			t.Errorf("level %q is %s, want %s", level, snap.Severity, want)
		}
	}
	if key, snap := siemDetectorNotice(7, "s", securitysource.OverviewWatch{}); key != "detector:off" || snap.Name != "켜진 탐지기 없음" || snap.Severity != "high" {
		t.Fatalf("off = %q %+v", key, snap)
	}
}

func TestSIEMStoppedDetectorNotice(t *testing.T) {
	zone := time.Local
	time.Local = time.FixedZone("KST", 9*3600)
	t.Cleanup(func() { time.Local = zone })
	d := securitysource.StoppedDetector{ID: "d2", Name: "artex-practice-juice-shop-2", At: time.Date(2026, 12, 24, 11, 10, 0, 0, time.UTC), Rules: 1}
	key, snap := siemStoppedDetectorNotice(7, "실습 OpenSearch", d)
	want := "실습 OpenSearch: 탐지기가 12/24 20:10 KST부터 꺼져 있습니다 · 이 탐지기의 규칙 1개로는 지금 들어오는 로그를 검사하지 않습니다" +
		" · 일부러 끈 것이 아니면 Security Analytics에서 다시 켜세요"
	if key != "detector:stopped:d2:1798110600" || snap.Kind != notify.EventSIEMAnomaly || snap.VulnClass != "SIEM 탐지기" ||
		snap.Name != "탐지기 꺼짐 · artex-practice-juice-shop-2" || snap.Severity != "high" || snap.Summary != want || snap.Link != "/defensive/siem/?range=24h&source=7" {
		t.Fatalf("stopped = %q %+v", key, snap)
	}
}

// TestSIEMDetectorWatchQueuesOnce: missed requests, no enabled detector, and
// each one turned off while others run, are told once two rounds agree, and
// once a cooldown.
func TestSIEMDetectorWatchQueuesOnce(t *testing.T) {
	f := newNotifyFixture(t)
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "실습 OpenSearch", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "alert", Findings: "artex_web"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	hook := newFakeWebhook(t)
	ch := f.createChannel(t, map[string]any{"name": "이상 징후", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_anomaly": true}})

	var watch *securitysource.OverviewWatch
	w := newSIEMAnomalyWatch(f.s)
	w.overview = func(_ context.Context, s *db.SecuritySource, _ bool) (*securitysource.Overview, error) {
		out := &securitysource.Overview{Interval: "30m"}
		if s.ID == source.ID {
			out.Detections = &securitysource.OverviewDetections{Watch: watch}
		}
		return out, nil
	}
	missed := func(n int) *securitysource.OverviewWatch {
		return &securitysource.OverviewWatch{Detectors: 1, Missed: n, MissedLevel: "high"}
	}
	off, fine := &securitysource.OverviewWatch{}, missed(0)
	at := time.Date(2026, 12, 22, 6, 10, 0, 0, time.UTC)
	first, second := securitysource.StoppedDetector{ID: "d2", Name: "web-2", At: at, Rules: 1}, securitysource.StoppedDetector{ID: "d3", Name: "web-3", At: at, Rules: 4}
	later := first
	later.At = at.Add(time.Hour)
	stopped := func(detectors int, list ...securitysource.StoppedDetector) *securitysource.OverviewWatch {
		return &securitysource.OverviewWatch{Detectors: detectors, Stopped: list}
	}
	one, two, again, offBoth := stopped(2, first), stopped(1, first, second), stopped(1, later, second), stopped(0, later, second)
	for i, step := range []struct {
		watch *securitysource.OverviewWatch
		want  int
	}{
		{missed(3), 0}, {fine, 0}, // the detector caught up
		{missed(3), 0}, {missed(3), 1}, {missed(4), 0}, // the same trouble
		{missed(30), 1},     // ten times as many
		{off, 0}, {fine, 0}, // being replaced
		{off, 0}, {off, 1}, {off, 0},
		{nil, 0}, {off, 0}, // unknown in between: seen anew
		{fine, 0}, {one, 0}, {fine, 0}, // turned back on within a round
		{one, 0}, {one, 1}, {one, 0},
		{two, 0}, {two, 1}, // the other one too
		{again, 0}, {again, 1}, // on, and off once more
		{offBoth, 0}, {offBoth, 0}, // all of them: told of as such, a moment ago
	} {
		watch = step.watch
		if n := w.step(t.Context()); n != step.want {
			t.Fatalf("round %d queued %d, want %d", i, n, step.want)
		}
	}
	f.deliver(t, ch, "https://artex.example.com")
	if hook.count() != 6 {
		t.Fatalf("channel got %d messages, want 6", hook.count())
	}
	all := ""
	for i := range hook.count() {
		all += markdownText(t, hook.body(t, i))
	}
	for _, want := range []string{"탐지기가 요청을 놓침", "켜진 탐지기 없음", "SIEM 탐지기", "탐지기 꺼짐 · web-2", "탐지기 꺼짐 · web-3"} {
		if !strings.Contains(all, want) {
			t.Fatalf("messages lack %q:\n%s", want, all)
		}
	}
}
