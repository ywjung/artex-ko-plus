package db

import (
	"context"
	"time"
)

// SIEMDetector is a detector as a connection lists it.
type SIEMDetector struct {
	ID, Name, LogType string
	Rules             int
	Enabled           bool
	// StoppedAt is when a disabled one was turned off; nil when it is not
	// told, or another took its place.
	StoppedAt *time.Time
}

// SIEMDetectorListing is one look at a connection's detectors.
type SIEMDetectorListing struct {
	// Cluster is the address asked. What another cluster listed says nothing
	// of this one's detectors.
	Cluster string
	// At is just before it was asked, so that a detector another look found
	// since is not taken for a missing one.
	At time.Time
	// Types are the log types asked for, and Complete whether all of their
	// detectors are listed: only then is one that is not listed gone.
	Types     []string
	Complete  bool
	Detectors []SIEMDetector
}

// GoneSIEMDetector is a detector that is no longer listed: At is when that was
// first seen, SeenAt when it was listed last.
type GoneSIEMDetector struct {
	ID, Name   string
	Rules      int
	SeenAt, At time.Time
}

const (
	// siemDetectorOff is how long after it was turned off a detector's removal
	// is still told of: later, someone tidied up one that ran no rules.
	siemDetectorOff = 24 * time.Hour
	// siemDetectorKeep outlasts the longest period a report made on its own
	// looks back on.
	siemDetectorKeep = 90 * 24 * time.Hour
)

// RecordSIEMDetectors remembers the detectors a connection lists, and marks
// those it no longer does as gone. One that an enabled detector of the same
// name took the place of is forgotten.
func (d *DB) RecordSIEMDetectors(ctx context.Context, sourceID int64, l SIEMDetectorListing) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	// The screen and the watch may look at once: one records after the other.
	if _, err := tx.ExecContext(ctx, `SELECT 1 FROM security_sources WHERE id = $1 FOR NO KEY UPDATE`, sourceID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM siem_detectors WHERE source_id = $1 AND (cluster <> $2 OR gone_at < $3)`,
		sourceID, l.Cluster, l.At.Add(-siemDetectorKeep)); err != nil {
		return err
	}
	ids := []string{}
	for _, s := range l.Detectors {
		ids = append(ids, s.ID)
		// An older look than the one recorded last changes nothing.
		if _, err := tx.ExecContext(ctx, `INSERT INTO siem_detectors(source_id, detector_id, cluster, name, log_type, rules, enabled, stopped_at, seen_at)
VALUES($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (source_id, detector_id) DO UPDATE SET name = EXCLUDED.name, log_type = EXCLUDED.log_type, rules = EXCLUDED.rules,
    enabled = EXCLUDED.enabled, stopped_at = EXCLUDED.stopped_at, seen_at = EXCLUDED.seen_at, gone_at = NULL
WHERE GREATEST(siem_detectors.seen_at, siem_detectors.gone_at) <= EXCLUDED.seen_at`,
			sourceID, s.ID, l.Cluster, s.Name, s.LogType, s.Rules, s.Enabled, s.StoppedAt, l.At); err != nil {
			return err
		}
	}
	if l.Complete {
		const missing = ` WHERE source_id = $1 AND log_type = ANY($2::text[]) AND detector_id <> ALL($3::text[]) AND gone_at IS NULL AND seen_at < $4`
		if _, err := tx.ExecContext(ctx, `DELETE FROM siem_detectors`+missing+` AND NOT enabled AND (stopped_at IS NULL OR stopped_at < $5)`,
			sourceID, l.Types, ids, l.At, l.At.Add(-siemDetectorOff)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE siem_detectors SET gone_at = $4`+missing, sourceID, l.Types, ids, l.At); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM siem_detectors gone WHERE source_id = $1 AND gone_at IS NOT NULL AND EXISTS (
    SELECT 1 FROM siem_detectors now WHERE now.source_id = $1 AND now.gone_at IS NULL AND now.enabled AND now.name = gone.name)`, sourceID); err != nil {
		return err
	}
	return tx.Commit()
}

// ListGoneSIEMDetectors lists the connection's detectors of the log types
// found gone from from to to, the latest first.
func (d *DB) ListGoneSIEMDetectors(ctx context.Context, sourceID int64, types []string, from, to time.Time) ([]GoneSIEMDetector, error) {
	rows, err := d.QueryContext(ctx, `SELECT detector_id, name, rules, seen_at, gone_at FROM siem_detectors
WHERE source_id = $1 AND log_type = ANY($2::text[]) AND gone_at >= $3 AND gone_at <= $4 ORDER BY gone_at DESC, name`, sourceID, types, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GoneSIEMDetector
	for rows.Next() {
		var g GoneSIEMDetector
		if err := rows.Scan(&g.ID, &g.Name, &g.Rules, &g.SeenAt, &g.At); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
