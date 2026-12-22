package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/notify"
)

// The kinds of SIEM report made on their own: a week from Monday, and a
// calendar month.
const (
	SIEMReportWeekly  = "weekly"
	SIEMReportMonthly = "monthly"
)

// ErrSIEMReportNotFound is returned for a report that is gone or belongs to
// another connection.
var ErrSIEMReportNotFound = errors.New("보관한 보고서를 찾을 수 없습니다")

// SIEMReportSchedule is which reports are made for a connection on their own.
// The zero schedule makes none.
type SIEMReportSchedule struct {
	SourceID int64
	Weekly   bool
	Monthly  bool
	// OffsetMinutes is the UTC offset, in minutes east, the periods follow.
	OffsetMinutes int
	// WeeklyThrough and MonthlyThrough are where the last one made ended. A
	// report deleted since is not made again.
	WeeklyThrough  *time.Time
	MonthlyThrough *time.Time
	// Error is why the last try failed; empty once it works.
	Error string
}

const siemReportScheduleColumns = `source_id, weekly, monthly, tz_offset, weekly_through, monthly_through, error`

func scanSIEMReportSchedule(row interface{ Scan(...any) error }) (*SIEMReportSchedule, error) {
	var s SIEMReportSchedule
	if err := row.Scan(&s.SourceID, &s.Weekly, &s.Monthly, &s.OffsetMinutes, &s.WeeklyThrough, &s.MonthlyThrough, &s.Error); err != nil {
		return nil, err
	}
	return &s, nil
}

// GetSIEMReportSchedule returns a connection's schedule, the zero one when
// none was set.
func (d *DB) GetSIEMReportSchedule(ctx context.Context, sourceID int64) (*SIEMReportSchedule, error) {
	s, err := scanSIEMReportSchedule(d.QueryRowContext(ctx, `SELECT `+siemReportScheduleColumns+`
FROM siem_report_schedules WHERE source_id = $1`, sourceID))
	if errors.Is(err, sql.ErrNoRows) {
		return &SIEMReportSchedule{SourceID: sourceID}, nil
	}
	return s, err
}

// ListSIEMReportSchedules returns the schedules that make a report.
func (d *DB) ListSIEMReportSchedules(ctx context.Context) ([]*SIEMReportSchedule, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+siemReportScheduleColumns+`
FROM siem_report_schedules WHERE weekly OR monthly ORDER BY source_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SIEMReportSchedule{}
	for rows.Next() {
		s, err := scanSIEMReportSchedule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// SetSIEMReportSchedule sets which reports a connection makes and in whose
// day, and forgets the last failure. What was made so far is kept.
func (d *DB) SetSIEMReportSchedule(ctx context.Context, sourceID int64, weekly, monthly bool, offsetMinutes int) (*SIEMReportSchedule, error) {
	s, err := scanSIEMReportSchedule(d.QueryRowContext(ctx, `INSERT INTO siem_report_schedules(source_id, weekly, monthly, tz_offset)
SELECT id, $2, $3, $4 FROM security_sources WHERE id = $1
ON CONFLICT (source_id) DO UPDATE SET weekly = EXCLUDED.weekly, monthly = EXCLUDED.monthly, tz_offset = EXCLUDED.tz_offset,
    error = '', updated_at = now()
RETURNING `+siemReportScheduleColumns, sourceID, weekly, monthly, offsetMinutes))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSecuritySourceNotFound
	}
	return s, err
}

// SetSIEMReportError keeps why a connection's reports could not be made; an
// empty message says they can again.
func (d *DB) SetSIEMReportError(ctx context.Context, sourceID int64, message string) error {
	_, err := d.ExecContext(ctx, `UPDATE siem_report_schedules SET error = $2 WHERE source_id = $1`, sourceID, siemReportText(message))
	return err
}

// SIEMReport is one report made on its own and kept.
type SIEMReport struct {
	ID            int64      `json:"id"`
	SourceID      int64      `json:"-"`
	Kind          string     `json:"kind"`
	Start         time.Time  `json:"start"`
	End           time.Time  `json:"end"`
	OffsetMinutes int        `json:"tz"`
	CreatedAt     time.Time  `json:"created_at"`
	OpenedAt      *time.Time `json:"opened_at,omitempty"`
	// The document, left out of a list.
	Markdown string `json:"-"`
	HTML     string `json:"-"`
}

// siemReportText is text the database takes: logged values can hold a NUL.
func siemReportText(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
}

// SaveSIEMReport keeps a report, notes on the schedule that its period is
// done and queues the notification notice gives for its ID, all in one
// transaction; notice may be nil. It keeps nothing, and returns 0, when the
// period has a report already or the kind was switched off meanwhile.
func (d *DB) SaveSIEMReport(ctx context.Context, r SIEMReport, notice func(id int64) notify.Snapshot) (int64, error) {
	through := map[string]string{SIEMReportWeekly: "weekly", SIEMReportMonthly: "monthly"}[r.Kind]
	if through == "" {
		return 0, fmt.Errorf("알 수 없는 보고서 종류입니다: %q", r.Kind)
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // a no-op after Commit
	done, err := tx.ExecContext(ctx, `UPDATE siem_report_schedules SET `+through+`_through = GREATEST(`+through+`_through, $2)
WHERE source_id = $1 AND `+through, r.SourceID, r.End)
	if err != nil {
		return 0, err
	}
	if n, err := done.RowsAffected(); err != nil || n == 0 {
		return 0, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO siem_reports(source_id, kind, starts_at, ends_at, tz_offset, markdown, html)
VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (source_id, kind, ends_at) DO NOTHING RETURNING id`,
		r.SourceID, r.Kind, r.Start, r.End, r.OffsetMinutes, siemReportText(r.Markdown), siemReportText(r.HTML)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, tx.Commit()
	}
	if err != nil {
		return 0, err
	}
	if notice != nil {
		snap := notice(id)
		raw, err := json.Marshal(snap)
		if err != nil {
			return 0, fmt.Errorf("SIEM 보고서 알림 직렬화 실패: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind, finding_id, snapshot) VALUES($1, 0, $2)`,
			snap.Kind, string(raw)); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

const siemReportColumns = `id, source_id, kind, starts_at, ends_at, tz_offset, created_at, opened_at`

func scanSIEMReport(row interface{ Scan(...any) error }, more ...any) (*SIEMReport, error) {
	var r SIEMReport
	if err := row.Scan(append([]any{&r.ID, &r.SourceID, &r.Kind, &r.Start, &r.End, &r.OffsetMinutes, &r.CreatedAt, &r.OpenedAt}, more...)...); err != nil {
		return nil, err
	}
	return &r, nil
}

// ListSIEMReports returns a connection's kept reports without their
// documents, the latest period first, at most limit of them.
func (d *DB) ListSIEMReports(ctx context.Context, sourceID int64, limit int) ([]*SIEMReport, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+siemReportColumns+` FROM siem_reports
WHERE source_id = $1 ORDER BY ends_at DESC, id DESC LIMIT $2`, sourceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SIEMReport{}
	for rows.Next() {
		r, err := scanSIEMReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// OpenSIEMReport returns a kept report with its document and notes that it
// has been opened.
func (d *DB) OpenSIEMReport(ctx context.Context, sourceID, id int64) (*SIEMReport, error) {
	var markdown, html string
	r, err := scanSIEMReport(d.QueryRowContext(ctx, `UPDATE siem_reports SET opened_at = COALESCE(opened_at, now())
WHERE source_id = $1 AND id = $2 RETURNING `+siemReportColumns+`, markdown, html`, sourceID, id), &markdown, &html)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSIEMReportNotFound
	}
	if err != nil {
		return nil, err
	}
	r.Markdown, r.HTML = markdown, html
	return r, nil
}

// DeleteSIEMReport deletes a kept report. Its period is not made again.
func (d *DB) DeleteSIEMReport(ctx context.Context, sourceID, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM siem_reports WHERE source_id = $1 AND id = $2`, sourceID, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		err = ErrSIEMReportNotFound
	}
	return err
}
