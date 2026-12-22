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

// SIEMNotice is one SIEM anomaly or detection rule to notify on a connection.
type SIEMNotice struct {
	SourceID int64
	// Key names its kind and subject on the connection.
	Key string
	// Cooldown is how long the same notice stays quiet once queued.
	Cooldown time.Duration
	// Count is how many requests it counts now.
	Count int
	// Surge, from 2 up, queues it again within the cooldown once Count reaches
	// Surge times the count last queued. 0 never does.
	Surge int
	// Snapshot is the notification; its Kind is an anomaly when empty.
	Snapshot notify.Snapshot
	// Surged, if set, rewrites the snapshot of a notice queued for a surge,
	// given the count last queued.
	Surged func(snap notify.Snapshot, last int64) notify.Snapshot
}

// RecordSIEMAnomaly queues the notification for one SIEM anomaly or detection
// rule, unless the same one (a connection and a key naming its kind and
// subject) was queued within the cooldown at the same or a higher severity
// and, with a surge set, at more than a surge-th of its count now. Growing
// from medium to high is news, and a channel that only takes high ones would
// otherwise never hear of it; so is a rule that matched ten times as often.
// The notice and the event are written in one transaction: an event that
// fails to save leaves no notice behind to silence the next try. It reports
// whether the event was queued.
func (d *DB) RecordSIEMAnomaly(ctx context.Context, n SIEMNotice) (bool, error) {
	snap := n.Snapshot
	if snap.Kind == "" {
		snap.Kind = notify.EventSIEMAnomaly
	}
	rank := notify.SeverityRank(snap.Severity)
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	var lastRank int
	var last int64
	var recent bool
	err = tx.QueryRowContext(ctx, `SELECT severity_rank, notified_count, notified_at > now() - make_interval(secs => $3)
FROM siem_anomaly_notices WHERE source_id = $1 AND key = $2 FOR UPDATE`, n.SourceID, n.Key, n.Cooldown.Seconds()).Scan(&lastRank, &last, &recent)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if recent {
		surged := n.Surge > 1 && last > 0 && int64(n.Count) >= last*int64(n.Surge)
		if lastRank >= rank && !surged {
			return false, nil // notified within the cooldown
		}
		if surged && n.Surged != nil {
			snap = n.Surged(snap, last)
		}
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return false, fmt.Errorf("SIEM 이상 징후 알림 직렬화 실패: %w", err)
	}
	// The watcher is the only writer, so the row read above is the one replaced.
	if _, err := tx.ExecContext(ctx, `INSERT INTO siem_anomaly_notices(source_id, key, severity_rank, notified_count, notified_at)
VALUES($1, $2, $3, $4, now())
ON CONFLICT (source_id, key) DO UPDATE SET severity_rank = EXCLUDED.severity_rank,
    notified_count = EXCLUDED.notified_count, notified_at = now()`, n.SourceID, n.Key, rank, n.Count); err != nil {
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
