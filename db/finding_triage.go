package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/notify"
)

// How a finding is decided on and followed up: why a risk is accepted and until when, by
// when an open finding is to be handled, and the history of what changed.

// Who changed a finding (finding_changes.actor).
const (
	ChangeByUser   = "user"
	ChangeByRetest = "retest"
	ChangeBySystem = "system" // a date that passed
)

var (
	ErrAcceptReason = errors.New("위험을 수용하는 이유를 적어 주세요")
	ErrAcceptUntil  = errors.New("위험 수용 기한은 지금보다 뒤여야 합니다")
	ErrReasonLong   = errors.New("이유는 2000자 이내로 적어 주세요")
	ErrDueStatus    = errors.New("처리할 취약점에만 조치 기한을 정할 수 있습니다")
)

// StatusChange is a finding's new triage state and what goes with it.
type StatusChange struct {
	Status string
	Actor  string
	Reason string     // kept in the history; for an accepted risk also with the finding
	Until  *time.Time // when an accepted risk is opened again; nil: never by itself
	Note   string     // put before the summary the notice shows
}

// history is the change as the finding's history keeps it.
func (c StatusChange) history(from string) FindingChange {
	reason := c.Reason
	if c.Status == FindingRiskAccepted && c.Until != nil {
		reason = strings.TrimSpace(fmt.Sprintf("%s (%s까지)", reason, dayText(*c.Until)))
	}
	return FindingChange{Field: "status", Before: from, After: c.Status, Reason: reason, Actor: c.Actor}
}

// dayText is a date the way messages write it, in the zone the server runs in.
func dayText(t time.Time) string { return t.Local().Format("2006-01-02") }

// FindingChange is one line of a finding's history.
type FindingChange struct {
	ID     int64     `json:"id"`
	Field  string    `json:"field"` // status, severity, cvss or due
	Before string    `json:"before"`
	After  string    `json:"after"`
	Reason string    `json:"reason"`
	Actor  string    `json:"actor"`
	At     time.Time `json:"at"`
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func addFindingChange(ctx context.Context, x execer, id int64, c FindingChange) error {
	_, err := x.ExecContext(ctx, `INSERT INTO finding_changes(finding_id,field,before,after,reason,actor) VALUES($1,$2,$3,$4,$5,$6)`,
		id, c.Field, c.Before, c.After, c.Reason, c.Actor)
	return err
}

// FindingChanges returns a finding's history, the newest first.
func (d *DB) FindingChanges(ctx context.Context, id int64) ([]FindingChange, error) {
	rows, err := d.QueryContext(ctx, `SELECT id,field,before,after,reason,actor,created_at FROM finding_changes WHERE finding_id=$1 ORDER BY id DESC LIMIT 200`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingChange{}
	for rows.Next() {
		var c FindingChange
		if err := rows.Scan(&c.ID, &c.Field, &c.Before, &c.After, &c.Reason, &c.Actor, &c.At); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// TriageFinding sets a finding's state as a person decided it. Accepting a risk takes a
// reason; a finding that is accepted already may be set again without one, which settles a
// retest that contradicted the decision and leaves its reason and end as they are.
func (d *DB) TriageFinding(ctx context.Context, id int64, change StatusChange) (from string, found, notified bool, err error) {
	change.Actor, change.Note = ChangeByUser, ""
	change.Reason = strings.TrimSpace(change.Reason)
	if utf8.RuneCountInString(change.Reason) > 2000 {
		return "", false, false, ErrReasonLong
	}
	if change.Until != nil && !change.Until.After(time.Now()) {
		return "", false, false, ErrAcceptUntil
	}
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		from, found, _, notified, txErr = setFindingStatusTx(ctx, tx, id, change)
		if txErr == nil && found && change.Status == FindingRiskAccepted && change.Reason == "" && (from != FindingRiskAccepted || change.Until != nil) {
			return ErrAcceptReason // nothing of the above is kept
		}
		return txErr
	})
	return from, found, notified, err
}

// FindingDuePolicy is how many days a finding of each severity has; 0 is no deadline.
type FindingDuePolicy struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// DefaultFindingDuePolicy is what finding_due_at (schema.sql) falls back on.
var DefaultFindingDuePolicy = FindingDuePolicy{Critical: 7, High: 30, Medium: 90, Low: 120}

const settingFindingDueDays = "finding_due_days"

// findingDueSQL is when an open finding f is to be handled, and NULL for the others.
const findingDueSQL = `CASE WHEN f.status IN ` + openFindingStatusSQL + ` THEN finding_due_at(f.severity, COALESCE(f.due_from, f.created_at), f.due_at) END`

func (d *DB) FindingDuePolicy() (FindingDuePolicy, error) {
	p := DefaultFindingDuePolicy
	raw, ok, err := d.GetSetting(settingFindingDueDays)
	if err != nil || !ok {
		return p, err
	}
	return p, json.Unmarshal([]byte(raw), &p)
}

func (d *DB) SetFindingDuePolicy(p FindingDuePolicy) error {
	for _, days := range []int{p.Critical, p.High, p.Medium, p.Low} {
		if days < 0 || days > 3650 {
			return errors.New("조치 기한은 0일에서 3650일 사이로 적어 주세요(0은 기한 없음)")
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return d.SetSetting(settingFindingDueDays, string(raw))
}

// SetFindingDue sets the day an open finding is to be handled by; nil goes back to the
// days its severity gets.
func (d *DB) SetFindingDue(ctx context.Context, id int64, due *time.Time) (found bool, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var status string
		var before, after *time.Time
		if err := tx.QueryRowContext(ctx, `SELECT f.status,`+findingDueSQL+` FROM findings f WHERE f.id=$1 FOR UPDATE`, id).Scan(&status, &before); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		found = true
		if !openFindingStatus(status) {
			return ErrDueStatus
		}
		if err := tx.QueryRowContext(ctx, `UPDATE findings f SET due_at=$2,due_notified_at=NULL WHERE f.id=$1 RETURNING `+findingDueSQL, id, due).Scan(&after); err != nil {
			return err
		}
		text := func(t *time.Time) string {
			if t == nil {
				return ""
			}
			return t.UTC().Format(time.RFC3339)
		}
		if text(before) == text(after) {
			return nil
		}
		return addFindingChange(ctx, tx, id, FindingChange{Field: "due", Before: text(before), After: text(after), Actor: ChangeByUser})
	})
	return found, err
}

// findingOrder is the ORDER BY of a list of findings, and what it joins for that.
//
// priority is the order to work in: what is open first, then the worst, then what was
// seen to work over what was only inferred, then what the defense missed over what it was
// not checked for over what it noticed, and last the nearest deadline.
func findingOrder(sort string) (order, join string) {
	const newest = `f.created_at DESC, f.id DESC`
	const severity = `CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, `
	switch sort {
	case "severity":
		return severity + newest, ""
	case "due":
		return findingDueSQL + ` ASC NULLS LAST, ` + severity + newest, ""
	case "priority":
		return `(f.status IN ` + openFindingStatusSQL + `) DESC, ` + severity +
				`CASE f.confidence WHEN 'observed' THEN 2 WHEN 'inferred' THEN 0 ELSE 1 END DESC, ` +
				`CASE defended.result WHEN 'missed' THEN 2 WHEN 'detected' THEN 0 ELSE 1 END DESC, ` +
				findingDueSQL + ` ASC NULLS LAST, ` + newest,
			` LEFT JOIN (` + purpleOverviewCTE + `SELECT finding_id, result FROM overview) defended ON defended.finding_id=f.id`
	}
	return newest, ""
}

// SweepFindingDeadlines opens the findings again whose accepted risk ran out, and records
// a notice, once, for each open one whose deadline passed.
func (d *DB) SweepFindingDeadlines(ctx context.Context) (reopened, overdue int, err error) {
	lapsed, err := queryIDs(ctx, d, `SELECT id FROM findings WHERE status='risk_accepted' AND accepted_until<=now() ORDER BY id LIMIT 200`)
	if err != nil {
		return 0, 0, err
	}
	for _, id := range lapsed {
		err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
			var reason string
			// Someone may have decided anew since the list was read.
			err := tx.QueryRowContext(ctx, `SELECT accepted_reason FROM findings WHERE id=$1 AND status='risk_accepted' AND accepted_until<=now() FOR UPDATE`, id).Scan(&reason)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			_, _, _, _, err = setFindingStatusTx(ctx, tx, id, StatusChange{Status: FindingConfirmed, Actor: ChangeBySystem,
				Reason: strings.TrimSpace("위험 수용 기한이 지났습니다. 수용한 이유: " + reason), Note: "위험 수용 기한이 지나 다시 열었습니다."})
			if err == nil {
				reopened++
			}
			return err
		})
		if err != nil {
			return reopened, 0, err
		}
	}
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT f.id,f.vulnclass,f.name,f.severity,f.summary,COALESCE(f.task_id,0),f.asset_ids,`+findingDueSQL+`
			FROM findings f WHERE f.due_notified_at IS NULL AND `+findingDueSQL+`<now() ORDER BY f.id LIMIT 200 FOR UPDATE OF f`)
		if err != nil {
			return err
		}
		defer rows.Close()
		var late []notify.Snapshot
		for rows.Next() {
			s := notify.Snapshot{Kind: notify.EventFindingOverdue}
			var assets []byte
			var due time.Time
			if err := rows.Scan(&s.FindingID, &s.VulnClass, &s.Name, &s.Severity, &s.Summary, &s.TaskID, &assets, &due); err != nil {
				return err
			}
			_ = json.Unmarshal(assets, &s.AssetIDs)
			s.Summary = strings.TrimSpace(fmt.Sprintf("조치 기한(%s)이 지났습니다. %s", dayText(due), s.Summary))
			late = append(late, s)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for _, s := range late {
			if !RecordNotificationEventTx(ctx, tx, s.Kind, s.FindingID, s) {
				continue // tried again on the next sweep
			}
			if _, err := tx.ExecContext(ctx, `UPDATE findings SET due_notified_at=now() WHERE id=$1`, s.FindingID); err != nil {
				return err
			}
			overdue++
		}
		return nil
	})
	return reopened, overdue, err
}

func queryIDs(ctx context.Context, d *DB, query string, args ...any) ([]int64, error) {
	rows, err := d.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
