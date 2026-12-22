package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// RecordSIEMAnomaly queues the notification for one SIEM anomaly or detection
// rule (snap.Kind; an anomaly when empty), unless the same one (a connection
// and a key naming its kind and subject) was queued within cooldown at the
// same or a higher severity. Growing from
// medium to high is news, and a channel that only takes high ones would
// otherwise never hear of it. The notice and the event are written in one
// transaction: an event that fails to save leaves no notice behind to silence
// the next try. It reports whether the event was queued.
func (d *DB) RecordSIEMAnomaly(ctx context.Context, sourceID int64, key string, cooldown time.Duration, snap notify.Snapshot) (bool, error) {
	if snap.Kind == "" {
		snap.Kind = notify.EventSIEMAnomaly
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return false, fmt.Errorf("SIEM 이상 징후 알림 직렬화 실패: %w", err)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var queued bool
	err = tx.QueryRowContext(ctx, `INSERT INTO siem_anomaly_notices(source_id, key, severity_rank, notified_at)
VALUES($1, $2, $3, now())
ON CONFLICT (source_id, key) DO UPDATE SET severity_rank = EXCLUDED.severity_rank, notified_at = now()
WHERE siem_anomaly_notices.notified_at <= now() - make_interval(secs => $4)
   OR siem_anomaly_notices.severity_rank < EXCLUDED.severity_rank
RETURNING true`, sourceID, key, notify.SeverityRank(snap.Severity), cooldown.Seconds()).Scan(&queued)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // notified within the cooldown
	}
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind, finding_id, snapshot) VALUES($1, 0, $2)`,
		snap.Kind, string(raw)); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// PruneSIEMAnomalyNotices forgets notices older than before: past every
// cooldown, they only take up room.
func (d *DB) PruneSIEMAnomalyNotices(ctx context.Context, before time.Time) error {
	_, err := d.ExecContext(ctx, `DELETE FROM siem_anomaly_notices WHERE notified_at < $1`, before)
	return err
}
