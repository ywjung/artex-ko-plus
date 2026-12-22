package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// ErrPracticeBlockNotFound is returned for a block that is gone, ended or
// already lifted.
var ErrPracticeBlockNotFound = errors.New("실습 프록시 차단을 찾을 수 없습니다")

// PracticeBlock is a source address an operator approved blocking at the
// practice audit proxy until Until. AppliedAt is when the proxy first said
// it enforced it.
type PracticeBlock struct {
	ID           int64      `json:"id"`
	IP           string     `json:"ip"`
	SourceID     *int64     `json:"source_id,omitempty"` // the connection it was raised from
	Reason       string     `json:"reason"`
	ApprovedFrom string     `json:"approved_from"` // where the approval came from (server/access_log.go)
	CreatedAt    time.Time  `json:"created_at"`
	Until        time.Time  `json:"until"`
	AppliedAt    *time.Time `json:"applied_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"` // when it was lifted, or closed after it ended
}

// End is when the block stopped, or will: lifted or run out.
func (b *PracticeBlock) End() time.Time {
	if b.RevokedAt != nil && b.RevokedAt.Before(b.Until) {
		return *b.RevokedAt
	}
	return b.Until
}

const practiceBlockColumns = `id, ip, source_id, reason, approved_from, created_at, until, applied_at, revoked_at`

func scanPracticeBlock(row interface{ Scan(...any) error }) (*PracticeBlock, error) {
	var b PracticeBlock
	var source sql.NullInt64
	var applied, revoked sql.NullTime
	if err := row.Scan(&b.ID, &b.IP, &source, &b.Reason, &b.ApprovedFrom, &b.CreatedAt, &b.Until, &applied, &revoked); err != nil {
		return nil, err
	}
	if source.Valid {
		b.SourceID = &source.Int64
	}
	if applied.Valid {
		b.AppliedAt = &applied.Time
	}
	if revoked.Valid {
		b.RevokedAt = &revoked.Time
	}
	return &b, nil
}

// BlockPracticeAddress approves blocking ip until until. A block in force on
// the same address is extended or shortened in place, keeping its id, so the
// proxy goes on enforcing it without a gap; one that has ended is closed and
// a new one starts. Callers check the values.
func (d *DB) BlockPracticeAddress(ctx context.Context, ip string, sourceID *int64, reason, approvedFrom string, until time.Time) (*PracticeBlock, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE practice_blocks SET revoked_at = until
WHERE ip = $1 AND revoked_at IS NULL AND until <= now()`, ip); err != nil {
		return nil, err
	}
	b, err := scanPracticeBlock(tx.QueryRowContext(ctx, `INSERT INTO practice_blocks(ip, source_id, reason, approved_from, until)
VALUES ($1, (SELECT id FROM security_sources WHERE id = $2), $3, $4, $5)
ON CONFLICT (ip) WHERE revoked_at IS NULL DO UPDATE
SET source_id = EXCLUDED.source_id, reason = EXCLUDED.reason, approved_from = EXCLUDED.approved_from,
    until = EXCLUDED.until, created_at = now()
RETURNING `+practiceBlockColumns, ip, sourceID, reason, approvedFrom, until))
	if err != nil {
		return nil, err
	}
	return b, tx.Commit()
}

// ListPracticeBlocks returns the blocks in force, the latest approved first.
func (d *DB) ListPracticeBlocks(ctx context.Context) ([]*PracticeBlock, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+practiceBlockColumns+` FROM practice_blocks
WHERE revoked_at IS NULL AND until > now() ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	return scanPracticeBlocks(rows)
}

// ListPracticeBlocksBetween returns the blocks raised from a connection that
// were in force at some time from start to end, lifted and ended ones
// included, the first approved first. Approving a block again while it is in
// force moves created_at, so when it was first enforced counts as well.
func (d *DB) ListPracticeBlocksBetween(ctx context.Context, sourceID int64, start, end time.Time) ([]*PracticeBlock, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+practiceBlockColumns+` FROM practice_blocks
WHERE source_id = $1 AND LEAST(created_at, COALESCE(applied_at, created_at)) < $3
  AND LEAST(until, COALESCE(revoked_at, until)) > $2 ORDER BY created_at, id`, sourceID, start, end)
	if err != nil {
		return nil, err
	}
	return scanPracticeBlocks(rows)
}

func scanPracticeBlocks(rows *sql.Rows) ([]*PracticeBlock, error) {
	defer rows.Close()
	out := []*PracticeBlock{}
	for rows.Next() {
		b, err := scanPracticeBlock(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// LiftPracticeBlock ends a block in force now and returns it.
func (d *DB) LiftPracticeBlock(ctx context.Context, id int64) (*PracticeBlock, error) {
	b, err := scanPracticeBlock(d.QueryRowContext(ctx, `UPDATE practice_blocks SET revoked_at = now()
WHERE id = $1 AND revoked_at IS NULL AND until > now() RETURNING `+practiceBlockColumns, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrPracticeBlockNotFound
	}
	return b, err
}

// MarkPracticeBlockApplied records when the proxy first enforced a block.
// A later report does not move it.
func (d *DB) MarkPracticeBlockApplied(ctx context.Context, id int64, at time.Time) error {
	_, err := d.ExecContext(ctx, `UPDATE practice_blocks SET applied_at = $2 WHERE id = $1 AND applied_at IS NULL`, id, at)
	return err
}
