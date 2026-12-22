package db

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMAnomalyMutes(t *testing.T) {
	d, _ := purpleDB(t)
	save := func(name string) *SecuritySource {
		t.Helper()
		source, err := d.SaveSecuritySource(t.Context(), 0, 0, name, securitysource.Config{Type: securitysource.TypeOpenSearch,
			BaseURL: "https://opensearch.example.invalid:9200", Streams: []securitysource.LogStream{{Index: "logs-*", Kind: "audit"}}},
			true, []byte("cipher-placeholder"))
		if err != nil {
			t.Fatal(err)
		}
		// t.Context() is already cancelled when cleanups run.
		t.Cleanup(func() { _ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
		return source
	}
	source, other := save("siem mute fixture"), save("siem mute other")
	week := time.Now().Add(7 * 24 * time.Hour).UTC().Truncate(time.Second)

	m, err := d.MuteSIEMAnomaly(t.Context(), source.ID, "auth_failures", "10.0.0.7", "사내 점검 스캐너", week)
	if err != nil || m.ID == 0 || m.SourceID != source.ID || !m.Until.Equal(week) || m.Reason != "사내 점검 스캐너" {
		t.Fatalf("mute = %+v, %v", m, err)
	}
	// The same kind and subject replaces the rule; another kind is its own.
	month := week.Add(23 * 24 * time.Hour)
	again, err := d.MuteSIEMAnomaly(t.Context(), source.ID, "auth_failures", "10.0.0.7", "", month)
	if err != nil || again.ID != m.ID || !again.Until.Equal(month) || again.Reason != "" {
		t.Fatalf("mute again = %+v, %v", again, err)
	}
	if _, err := d.MuteSIEMAnomaly(t.Context(), source.ID, "path_scan", "10.0.0.7", "", week); err != nil {
		t.Fatal(err)
	}
	// An ended rule is not listed, and pruning removes it.
	ended, err := d.MuteSIEMAnomaly(t.Context(), source.ID, "attack_tool", "sqlmap/1.8", "", time.Now().Add(-time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	list, err := d.ListSIEMAnomalyMutes(t.Context(), source.ID)
	if err != nil || len(list) != 2 || list[0].Kind != "path_scan" || list[1].ID != m.ID {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := d.PruneSIEMAnomalyMutes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := d.UnmuteSIEMAnomaly(t.Context(), source.ID, ended.ID); !errors.Is(err, ErrSIEMAnomalyMuteNotFound) {
		t.Fatalf("pruned rule: %v", err)
	}

	// Rules belong to their connection.
	if list, err := d.ListSIEMAnomalyMutes(t.Context(), other.ID); err != nil || len(list) != 0 {
		t.Fatalf("other connection's list = %+v, %v", list, err)
	}
	if err := d.UnmuteSIEMAnomaly(t.Context(), other.ID, m.ID); !errors.Is(err, ErrSIEMAnomalyMuteNotFound) {
		t.Fatalf("unmute through another connection: %v", err)
	}
	if err := d.UnmuteSIEMAnomaly(t.Context(), source.ID, m.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.MuteSIEMAnomaly(t.Context(), 1<<40, "auth_failures", "10.0.0.7", "", week); !errors.Is(err, ErrSecuritySourceNotFound) {
		t.Fatalf("unknown connection: %v", err)
	}
	if _, err := d.MuteSIEMAnomaly(t.Context(), source.ID, "attack_tool", strings.Repeat("a", 1025), "", week); err == nil {
		t.Fatal("an overlong subject was stored")
	}
	// Deleting the connection takes its rules along.
	if _, err := d.MuteSIEMAnomaly(t.Context(), other.ID, "auth_failures", "10.0.0.9", "", week); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSecuritySource(t.Context(), other.ID, other.Revision); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM siem_anomaly_mutes WHERE source_id = $1`, other.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rules left behind: %d, %v", n, err)
	}
}
