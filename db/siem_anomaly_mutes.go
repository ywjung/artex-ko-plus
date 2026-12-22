package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrSIEMAnomalyMuteNotFound is returned for a mute rule that is gone or
// belongs to another connection.
var ErrSIEMAnomalyMuteNotFound = errors.New("이상 징후 무시 규칙을 찾을 수 없습니다")

// SIEMAnomalyMute silences one connection's anomalies of a kind about one
// subject (a source IP or user agent) until Until: they are not notified, and
// the SIEM screen sets them apart.
type SIEMAnomalyMute struct {
	ID        int64     `json:"id"`
	SourceID  int64     `json:"source_id"`
	Kind      string    `json:"kind"`
	Subject   string    `json:"subject"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
	Until     time.Time `json:"until"`
}

const siemAnomalyMuteColumns = `id, source_id, kind, subject, reason, created_at, until`

func scanSIEMAnomalyMute(row interface{ Scan(...any) error }) (*SIEMAnomalyMute, error) {
	var m SIEMAnomalyMute
	if err := row.Scan(&m.ID, &m.SourceID, &m.Kind, &m.Subject, &m.Reason, &m.CreatedAt, &m.Until); err != nil {
		return nil, err
	}
	return &m, nil
}

// MuteSIEMAnomaly saves the rule for a kind and subject on a connection. A
// rule for the same pair is replaced: muting again sets a new end and reason.
// Callers check the values; the table only refuses an empty or overlong subject.
func (d *DB) MuteSIEMAnomaly(ctx context.Context, sourceID int64, kind, subject, reason string, until time.Time) (*SIEMAnomalyMute, error) {
	m, err := scanSIEMAnomalyMute(d.QueryRowContext(ctx, `INSERT INTO siem_anomaly_mutes(source_id, kind, subject, reason, until)
SELECT id, $2, $3, $4, $5 FROM security_sources WHERE id = $1
ON CONFLICT (source_id, kind, subject) DO UPDATE SET reason = EXCLUDED.reason, until = EXCLUDED.until, created_at = now()
RETURNING `+siemAnomalyMuteColumns, sourceID, kind, subject, reason, until))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecuritySourceNotFound
	}
	return m, err
}

// ListSIEMAnomalyMutes returns a connection's rules still in force, the one
// ending soonest first.
func (d *DB) ListSIEMAnomalyMutes(ctx context.Context, sourceID int64) ([]*SIEMAnomalyMute, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+siemAnomalyMuteColumns+` FROM siem_anomaly_mutes
WHERE source_id = $1 AND until > now() ORDER BY until, id`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SIEMAnomalyMute{}
	for rows.Next() {
		m, err := scanSIEMAnomalyMute(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// UnmuteSIEMAnomaly deletes one of a connection's rules.
func (d *DB) UnmuteSIEMAnomaly(ctx context.Context, sourceID, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM siem_anomaly_mutes WHERE id = $1 AND source_id = $2`, id, sourceID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrSIEMAnomalyMuteNotFound
	}
	return nil
}

// PruneSIEMAnomalyMutes forgets rules that have ended.
func (d *DB) PruneSIEMAnomalyMutes(ctx context.Context) error {
	_, err := d.ExecContext(ctx, `DELETE FROM siem_anomaly_mutes WHERE until <= now()`)
	return err
}
