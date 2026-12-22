package db

import (
	"context"
	"time"
)

// SIEMDetectionTriage is an analyst's review of one detection rule's matches
// from one source address on a connection: open, in progress, or closed with
// a verdict. ReviewedThrough is the latest match seen when it was saved.
type SIEMDetectionTriage struct {
	SourceID        int64     `json:"source_id"`
	Rule            string    `json:"rule"`
	SourceIP        string    `json:"source_ip"`
	Status          string    `json:"status"`
	Verdict         string    `json:"verdict,omitempty"`
	Note            string    `json:"note,omitempty"`
	ReviewedThrough time.Time `json:"reviewed_through"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// SIEMTriageGroup names a group to review and the latest match seen in it.
type SIEMTriageGroup struct {
	Rule            string
	SourceIP        string
	ReviewedThrough time.Time
}

const siemDetectionTriageColumns = `source_id, rule, source_ip, status, verdict, note, reviewed_through, updated_at`

func scanSIEMDetectionTriage(row interface{ Scan(...any) error }) (*SIEMDetectionTriage, error) {
	var t SIEMDetectionTriage
	if err := row.Scan(&t.SourceID, &t.Rule, &t.SourceIP, &t.Status, &t.Verdict, &t.Note, &t.ReviewedThrough, &t.UpdatedAt); err != nil {
		return nil, err
	}
	return &t, nil
}

// SaveSIEMTriage sets the same review on every group, in one transaction:
// a group's earlier review is replaced. Callers check the values; the table
// refuses a closed review without a verdict, or a verdict on an open one.
func (d *DB) SaveSIEMTriage(ctx context.Context, sourceID int64, groups []SIEMTriageGroup, status, verdict, note string) ([]*SIEMDetectionTriage, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var exists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM security_sources WHERE id = $1)`, sourceID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrSecuritySourceNotFound
	}
	out := make([]*SIEMDetectionTriage, 0, len(groups))
	for _, g := range groups {
		t, err := scanSIEMDetectionTriage(tx.QueryRowContext(ctx, `INSERT INTO siem_detection_triage(source_id, rule, source_ip, status, verdict, note, reviewed_through)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (source_id, rule, source_ip) DO UPDATE SET status = EXCLUDED.status, verdict = EXCLUDED.verdict,
    note = EXCLUDED.note, reviewed_through = EXCLUDED.reviewed_through, updated_at = now()
RETURNING `+siemDetectionTriageColumns, sourceID, g.Rule, g.SourceIP, status, verdict, note, g.ReviewedThrough))
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, tx.Commit()
}

// ListSIEMTriage returns every review on a connection.
func (d *DB) ListSIEMTriage(ctx context.Context, sourceID int64) ([]*SIEMDetectionTriage, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+siemDetectionTriageColumns+` FROM siem_detection_triage
WHERE source_id = $1 ORDER BY rule, source_ip`, sourceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SIEMDetectionTriage{}
	for rows.Next() {
		t, err := scanSIEMDetectionTriage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
