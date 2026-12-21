package db

import (
	"context"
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
		queued, err := d.RecordSIEMAnomaly(t.Context(), source.ID, key, cooldown, snap)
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
