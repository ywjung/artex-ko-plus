package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMMuteValues(t *testing.T) {
	if reason, msg := siemMuteValues(securitysource.AnomalyAttackTool, "sqlmap/1.8 (https://sqlmap.org)", 30, "  사내 점검  "); msg != "" || reason != "사내 점검" {
		t.Fatalf("valid rule: %q %q", reason, msg)
	}
	if _, msg := siemMuteValues(siemMuteDetection, "ARTEX practice - SQL injection attempt", 7, ""); msg != "" {
		t.Fatalf("a detection rule: %q", msg)
	}
	for name, in := range map[string]struct {
		kind, subject string
		days          int
		reason        string
	}{
		"spike":         {securitysource.AnomalyRequestSpike, "x", 7, ""},
		"no subject":    {securitysource.AnomalyAuthFailures, "", 7, ""},
		"long subject":  {securitysource.AnomalyAttackTool, strings.Repeat("a", siemMuteSubjectMax+1), 7, ""},
		"control":       {securitysource.AnomalyAttackTool, "agent\n", 7, ""},
		"odd days":      {securitysource.AnomalyAuthFailures, "10.0.0.7", 3, ""},
		"long reason":   {securitysource.AnomalyAuthFailures, "10.0.0.7", 7, strings.Repeat("가", siemMuteReasonMax+1)},
		"reason break":  {securitysource.AnomalyAuthFailures, "10.0.0.7", 7, "a\nb"},
		"invalid utf-8": {securitysource.AnomalyAuthFailures, "\xff", 7, ""},
	} {
		if _, msg := siemMuteValues(in.kind, in.subject, in.days, in.reason); msg == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	at := time.Now()
	mutes := []*db.SIEMAnomalyMute{{Kind: securitysource.AnomalyAuthFailures, Subject: "10.0.0.7", Until: at.Add(time.Hour)},
		{Kind: securitysource.AnomalyPathScan, Subject: "10.0.0.8", Until: at.Add(-time.Second)}}
	for _, c := range []struct {
		kind, subject string
		want          bool
	}{
		{securitysource.AnomalyAuthFailures, "10.0.0.7", true},
		{securitysource.AnomalyPathScan, "10.0.0.7", false}, // another kind
		{securitysource.AnomalyPathScan, "10.0.0.8", false}, // ended
		{securitysource.AnomalyRequestSpike, "", false},
	} {
		if got := siemMuted(mutes, securitysource.OverviewAnomaly{Kind: c.kind, Subject: c.subject}); got != c.want {
			t.Errorf("siemMuted(%s %s) = %v", c.kind, c.subject, got)
		}
	}
}

// TestSIEMAnomalyMutes saves, lists and deletes rules through the API, and
// checks that the watch does not notify a muted anomaly.
// A detection rule mute silences that rule by its exact name while in force.
func TestSIEMRuleMuted(t *testing.T) {
	at := time.Now()
	mutes := []*db.SIEMAnomalyMute{{Kind: siemMuteDetection, Subject: "SQL injection", Until: at.Add(time.Hour)},
		{Kind: siemMuteDetection, Subject: "Scanner", Until: at.Add(-time.Second)},
		{Kind: securitysource.AnomalyAttackTool, Subject: "Path traversal", Until: at.Add(time.Hour)}}
	for name, want := range map[string]bool{"SQL injection": true, "sql injection": false, "Scanner": false, "Path traversal": false} {
		if got := siemRuleMuted(mutes, name); got != want {
			t.Errorf("siemRuleMuted(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestSIEMAnomalyMutes(t *testing.T) {
	f := newNotifyFixture(t)
	hook := newFakeWebhook(t)
	f.createChannel(t, map[string]any{"name": "이상 징후", "kind": notify.KindDingTalk,
		"config": map[string]any{"webhook": hook.URL}, "filter": map[string]any{"on_siem_anomaly": true}})
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "무시 규칙 연결", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "audit"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	base := fmt.Sprintf("/api/purple/sources/%d/anomaly-mutes", source.ID)

	r := f.request("POST", base, `{"kind":"auth_failures","subject":"10.0.0.7","days":7,"reason":"사내 점검 스캐너"}`)
	if r.Code != 201 {
		t.Fatalf("mute: %d %s", r.Code, r.Body)
	}
	var m db.SIEMAnomalyMute
	if err := json.Unmarshal(r.Body.Bytes(), &m); err != nil || m.ID == 0 || m.Reason != "사내 점검 스캐너" ||
		m.Until.Before(time.Now().Add(7*24*time.Hour-time.Minute)) {
		t.Fatalf("mute = %+v, %v", m, err)
	}
	for body, code := range map[string]int{
		`{"kind":"request_spike","subject":"x","days":7}`:        400,
		`{"kind":"auth_failures","subject":"10.0.0.7","days":3}`: 400,
		`{"kind":"auth_failures","subject":"10.0.0.7"`:           400,
	} {
		if r := f.request("POST", base, body); r.Code != code {
			t.Errorf("POST %s: %d %s", body, r.Code, r.Body)
		}
	}
	if r := f.request("POST", "/api/purple/sources/999999999/anomaly-mutes", `{"kind":"auth_failures","subject":"10.0.0.7","days":7}`); r.Code != 404 {
		t.Fatalf("unknown connection: %d %s", r.Code, r.Body)
	}
	r = f.request("GET", base, "")
	var list []db.SIEMAnomalyMute
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &list) != nil || len(list) != 1 || list[0].ID != m.ID {
		t.Fatalf("list: %d %s", r.Code, r.Body)
	}

	w := newSIEMAnomalyWatch(f.s)
	w.overview = siemFixedOverview(source.ID, nil, []securitysource.OverviewAnomaly{
		{Kind: securitysource.AnomalyAuthFailures, Severity: "high", Subject: "10.0.0.7", Count: 151},
		{Kind: securitysource.AnomalyPathScan, Severity: "medium", Subject: "10.0.0.7", Count: 300, Paths: 40, Ratio: 0.9},
	}, nil)
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("queued %d, want only the unmuted path scan", n)
	}
	var muted int
	if err := f.pg.QueryRowContext(t.Context(), `SELECT count(*) FROM siem_anomaly_notices WHERE source_id=$1 AND key=$2`,
		source.ID, "auth_failures:10.0.0.7").Scan(&muted); err != nil || muted != 0 {
		t.Fatalf("muted anomaly noticed: %d, %v", muted, err)
	}

	if r := f.request("DELETE", fmt.Sprintf("%s/%d", base, m.ID), ""); r.Code != 204 {
		t.Fatalf("unmute: %d %s", r.Code, r.Body)
	}
	if r := f.request("DELETE", fmt.Sprintf("%s/%d", base, m.ID), ""); r.Code != 404 {
		t.Fatalf("unmute twice: %d %s", r.Code, r.Body)
	}
	// Unmuted, the anomaly is news again.
	if n := w.step(t.Context()); n != 1 {
		t.Fatalf("after unmuting queued %d, want 1", n)
	}
}
