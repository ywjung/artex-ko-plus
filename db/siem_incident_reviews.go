package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

// SIEMIncidentReview is an analyst's review of one incident: what a source
// address did on a connection from StartedAt through ReviewedThrough, the
// latest detection seen when it was saved.
type SIEMIncidentReview struct {
	SourceID        int64     `json:"source_id"`
	SourceIP        string    `json:"source_ip"`
	StartedAt       time.Time `json:"started_at"`
	ReviewedThrough time.Time `json:"reviewed_through"`
	Status          string    `json:"status"`
	Verdict         string    `json:"verdict,omitempty"`
	Note            string    `json:"note,omitempty"`
	UpdatedAt       time.Time `json:"updated_at"`
}

const siemIncidentReviewColumns = `source_id, source_ip, started_at, reviewed_through, status, verdict, note, updated_at`

func scanSIEMIncidentReview(row interface{ Scan(...any) error }) (*SIEMIncidentReview, error) {
	var r SIEMIncidentReview
	if err := row.Scan(&r.SourceID, &r.SourceIP, &r.StartedAt, &r.ReviewedThrough, &r.Status, &r.Verdict, &r.Note, &r.UpdatedAt); err != nil {
		return nil, err
	}
	return &r, nil
}

// SaveSIEMIncidentReview sets an incident's review, replacing the earlier
// ones about the same incident and covering what they covered, adds it to the
// incident's history, and sets the same review on the incident's groups in the
// triage queue, in one transaction. rules are the incident's, each with its latest match there; a
// group already reviewed past it is a later incident's and is left alone.
// Callers check the values, as for SaveSIEMTriage.
func (d *DB) SaveSIEMIncidentReview(ctx context.Context, in SIEMIncidentReview, rules []SIEMTriageGroup) (*SIEMIncidentReview, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	// The lock lets one save at a time replace a connection's reviews.
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM security_sources WHERE id = $1 FOR NO KEY UPDATE`, in.SourceID).Scan(&id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrSecuritySourceNotFound
		}
		return nil, err
	}
	// The same test as securitysource.SameIncident.
	rows, err := tx.QueryContext(ctx, `DELETE FROM siem_incident_reviews
WHERE source_id = $1 AND source_ip = $2 AND started_at < $3 AND reviewed_through > $4
RETURNING started_at, reviewed_through`, in.SourceID, in.SourceIP,
		in.ReviewedThrough.Add(securitysource.IncidentGap), in.StartedAt.Add(-securitysource.IncidentGap))
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var start, through time.Time
		if err := rows.Scan(&start, &through); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if start.Before(in.StartedAt) {
			in.StartedAt = start
		}
		if through.After(in.ReviewedThrough) {
			in.ReviewedThrough = through
		}
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	out, err := scanSIEMIncidentReview(tx.QueryRowContext(ctx, `INSERT INTO siem_incident_reviews(source_id, source_ip, started_at, reviewed_through, status, verdict, note)
VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING `+siemIncidentReviewColumns,
		in.SourceID, in.SourceIP, in.StartedAt, in.ReviewedThrough, in.Status, in.Verdict, in.Note))
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO siem_incident_history(source_id, source_ip, started_at, reviewed_through, status, verdict, note, changed_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		out.SourceID, out.SourceIP, out.StartedAt, out.ReviewedThrough, out.Status, out.Verdict, out.Note, out.UpdatedAt); err != nil {
		return nil, err
	}
	for _, g := range rules {
		if _, err := tx.ExecContext(ctx, `INSERT INTO siem_detection_triage(source_id, rule, source_ip, status, verdict, note, reviewed_through)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (source_id, rule, source_ip) DO UPDATE SET status = EXCLUDED.status, verdict = EXCLUDED.verdict,
    note = EXCLUDED.note, reviewed_through = EXCLUDED.reviewed_through, updated_at = now()
WHERE siem_detection_triage.reviewed_through <= EXCLUDED.reviewed_through`,
			in.SourceID, g.Rule, in.SourceIP, in.Status, in.Verdict, in.Note, g.ReviewedThrough); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

// ListSIEMIncidentReviews returns a connection's reviews of incidents that
// went on past since, the latest first.
func (d *DB) ListSIEMIncidentReviews(ctx context.Context, sourceID int64, since time.Time) ([]*SIEMIncidentReview, error) {
	return d.listSIEMIncidentReviews(ctx, `SELECT `+siemIncidentReviewColumns+` FROM siem_incident_reviews
WHERE source_id = $1 AND reviewed_through > $2 ORDER BY reviewed_through DESC, id DESC`, sourceID, since)
}

// ListSIEMIncidentHistory returns every save of a connection's reviews of
// incidents that went on past since, in the order they were saved; UpdatedAt
// is when.
func (d *DB) ListSIEMIncidentHistory(ctx context.Context, sourceID int64, since time.Time) ([]*SIEMIncidentReview, error) {
	return d.listSIEMIncidentReviews(ctx, `SELECT source_id, source_ip, started_at, reviewed_through, status, verdict, note, changed_at
FROM siem_incident_history WHERE source_id = $1 AND reviewed_through > $2 ORDER BY changed_at, id`, sourceID, since)
}

func (d *DB) listSIEMIncidentReviews(ctx context.Context, query string, args ...any) ([]*SIEMIncidentReview, error) {
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SIEMIncidentReview{}
	for rows.Next() {
		r, err := scanSIEMIncidentReview(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
