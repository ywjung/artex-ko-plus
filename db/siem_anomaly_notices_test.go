package db

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

func TestRecordSIEMAnomaly(t *testing.T) {
	d, _ := purpleDB(t)
	source, err := d.SaveSecuritySource(t.Context(), 0, 0, "siem notice fixture", securitysource.Config{
		BaseURL: "https://opensearch.example.invalid:9200", Index: "logs", AuditSourcetype: "a", AlertSourcetype: "b",
		CorrelationField: "verification_id", ActionField: "action"}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	// t.Context() is already cancelled when cleanups run.
	t.Cleanup(func() { _ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	events := func() int {
		t.Helper()
		var n int
		if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM notification_events WHERE kind=$1 AND snapshot->>'name'=$2`,
			notify.EventSIEMAnomaly, "fixture anomaly").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Cleanup(func() {
		_, _ = d.ExecContext(context.Background(), `DELETE FROM notification_events WHERE kind=$1 AND snapshot->>'name'='fixture anomaly'`, notify.EventSIEMAnomaly)
	})
	snap := notify.Snapshot{Kind: notify.EventSIEMAnomaly, Name: "fixture anomaly", Severity: "high", Link: "/defensive/siem/"}
	record := func(key string, cooldown time.Duration) bool {
		t.Helper()
		queued, err := d.RecordSIEMAnomaly(t.Context(), SIEMNotice{SourceID: source.ID, Key: key, Cooldown: cooldown, Snapshot: snap})
		if err != nil {
			t.Fatal(err)
		}
		return queued
	}
	if !record("auth_failures:10.0.0.7", time.Hour) || events() != 1 {
		t.Fatal("first notice not queued")
	}
	// The same anomaly within the cooldown is not queued again; another one is.
	if record("auth_failures:10.0.0.7", time.Hour) || events() != 1 {
		t.Fatal("repeat queued within the cooldown")
	}
	if !record("auth_failures:10.0.0.8", time.Hour) || events() != 2 {
		t.Fatal("another subject was held back")
	}
	// Growing to high within the cooldown is queued once; falling back is not.
	snap.Severity = "critical"
	if !record("auth_failures:10.0.0.8", time.Hour) || events() != 3 {
		t.Fatal("escalation held back")
	}
	snap.Severity = "high"
	if record("auth_failures:10.0.0.8", time.Hour) || events() != 3 {
		t.Fatal("de-escalation queued within the cooldown")
	}
	// Past the cooldown it is queued again.
	if _, err := d.ExecContext(t.Context(), `UPDATE siem_anomaly_notices SET notified_at = now() - interval '2 hours' WHERE source_id=$1`, source.ID); err != nil {
		t.Fatal(err)
	}
	if !record("auth_failures:10.0.0.7", time.Hour) || events() != 4 {
		t.Fatal("not queued after the cooldown")
	}
	// Pruning forgets old notices only.
	if err := d.PruneSIEMAnomalyNotices(t.Context(), time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM siem_anomaly_notices WHERE source_id=$1`, source.ID).Scan(&left); err != nil || left != 1 {
		t.Fatal("prune left", left, err)
	}
}

// A notice with a surge is queued again within the cooldown once its count
// reaches that many times the count last queued, marked by Surged; one whose
// last count is unknown never surges.
func TestRecordSIEMAnomalySurge(t *testing.T) {
	d, _ := purpleDB(t)
	source, err := d.SaveSecuritySource(t.Context(), 0, 0, "siem surge fixture", securitysource.Config{
		BaseURL: "https://opensearch.example.invalid:9200", Index: "logs", AuditSourcetype: "a", AlertSourcetype: "b",
		CorrelationField: "verification_id", ActionField: "action"}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	t.Cleanup(func() {
		_, _ = d.ExecContext(context.Background(), `DELETE FROM notification_events WHERE kind=$1 AND snapshot->>'name' LIKE 'fixture rule%'`, notify.EventSIEMDetection)
	})
	names := func() []string {
		t.Helper()
		rows, err := d.QueryContext(t.Context(), `SELECT snapshot->>'name' FROM notification_events WHERE kind=$1 AND snapshot->>'name' LIKE 'fixture rule%' ORDER BY id`,
			notify.EventSIEMDetection)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			out = append(out, name)
		}
		return out
	}
	record := func(count, surge int) bool {
		t.Helper()
		queued, err := d.RecordSIEMAnomaly(t.Context(), SIEMNotice{SourceID: source.ID, Key: "detection:fixture", Cooldown: time.Hour,
			Count: count, Surge: surge,
			Snapshot: notify.Snapshot{Kind: notify.EventSIEMDetection, Name: "fixture rule", Severity: "high"},
			Surged: func(snap notify.Snapshot, last int64) notify.Snapshot {
				snap.Name += fmt.Sprintf(" surged from %d", last)
				return snap
			}})
		if err != nil {
			t.Fatal(err)
		}
		return queued
	}
	if !record(3, 10) {
		t.Fatal("first notice not queued")
	}
	if record(29, 10) || record(1000, 0) {
		t.Fatal("queued within the cooldown below the surge, or without one")
	}
	if !record(30, 10) || record(31, 10) || record(299, 10) || !record(300, 10) {
		t.Fatal("surges not queued once each")
	}
	if got := names(); !slices.Equal(got, []string{"fixture rule", "fixture rule surged from 3", "fixture rule surged from 30"}) {
		t.Fatalf("events = %q", got)
	}
	// A notice from before counts were kept (0) never surges.
	if _, err := d.ExecContext(t.Context(), `UPDATE siem_anomaly_notices SET notified_count = 0 WHERE source_id=$1`, source.ID); err != nil {
		t.Fatal(err)
	}
	if record(100000, 10) {
		t.Fatal("an unknown last count surged")
	}
}
