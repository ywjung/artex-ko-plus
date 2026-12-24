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

// Whether the defense still notices what it noticed: a finding can be verified again
// every so often, and a run that the defense missed after an earlier one it noticed is
// told of.

// DefenseSchedule verifies a finding against a log connection every so many days.
type DefenseSchedule struct {
	EveryDays int       `json:"every_days"`
	SourceID  int64     `json:"source_id,string"`
	NextAt    time.Time `json:"next_at"`
	Note      string    `json:"note"` // why the last one could not be started
}

// ErrDefenseSchedule is an interval that is not offered.
var ErrDefenseSchedule = fmt.Errorf("%w: 재검증 주기는 7일, 30일, 90일 가운데 고르세요", ErrDefenseInvalid)

func defenseScheduleTx(ctx context.Context, tx *sql.Tx, findingID int64) (*DefenseSchedule, error) {
	s := &DefenseSchedule{}
	err := tx.QueryRowContext(ctx, `SELECT every_days,source_id,next_at,note FROM finding_defense_schedules WHERE finding_id=$1`, findingID).
		Scan(&s.EveryDays, &s.SourceID, &s.NextAt, &s.Note)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return s, err
}

// SetDefenseSchedule verifies the finding every so many days from now; 0 stops that.
func (d *DB) SetDefenseSchedule(ctx context.Context, findingID, sourceID int64, everyDays int) error {
	switch everyDays {
	case 0:
		_, err := d.ExecContext(ctx, `DELETE FROM finding_defense_schedules WHERE finding_id=$1`, findingID)
		return err
	case 7, 30, 90:
	default:
		return ErrDefenseSchedule
	}
	res, err := d.ExecContext(ctx, `INSERT INTO finding_defense_schedules(finding_id,source_id,every_days,next_at)
		SELECT id,$2,$3,now()+make_interval(days=>$3) FROM findings WHERE id=$1
		ON CONFLICT(finding_id) DO UPDATE SET source_id=excluded.source_id,every_days=excluded.every_days,next_at=excluded.next_at,note=''`, findingID, sourceID, everyDays)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrFindingNotFound)
	}
	return nil
}

// DueDefenseSchedule is a finding to verify now.
type DueDefenseSchedule struct{ FindingID, SourceID int64 }

// DueDefenseSchedules lists the findings whose time has come. One that was called wrong, a
// repeat or not worth it waits until that changes.
func (d *DB) DueDefenseSchedules(ctx context.Context) ([]DueDefenseSchedule, error) {
	rows, err := d.QueryContext(ctx, `SELECT s.finding_id,s.source_id FROM finding_defense_schedules s JOIN findings f ON f.id=s.finding_id
		WHERE s.next_at<=now() AND f.status NOT IN ('false_positive','duplicate','ignored') ORDER BY s.next_at,s.finding_id LIMIT 20`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DueDefenseSchedule
	for rows.Next() {
		var s DueDefenseSchedule
		if err := rows.Scan(&s.FindingID, &s.SourceID); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// AdvanceDefenseSchedule sets when the finding is verified next: after its days when a run
// was started, and after retry, with the reason, when none could be.
func (d *DB) AdvanceDefenseSchedule(ctx context.Context, findingID int64, reason string, retry time.Duration) error {
	_, err := d.ExecContext(ctx, `UPDATE finding_defense_schedules SET note=$2,
		next_at=CASE WHEN $2='' THEN now()+make_interval(days=>every_days) ELSE now()+$3*interval '1 second' END WHERE finding_id=$1`, findingID, reason, retry.Seconds())
	return err
}

// noteDefenseRegressionTx compares the verdict a, the last word on run e, with the last run
// before it that came to one with the same log connection. What the defense noticed or
// stopped then and does not now is kept with the run, and told of once.
func noteDefenseRegressionTx(ctx context.Context, tx *sql.Tx, e *DefenseExecution, a *DefenseAssessment) error {
	if e.SourceKind != "file" && (e.Retest == nil || e.Retest.FinishedAt == nil || a.Evidence.CollectedAt.Before(e.Retest.FinishedAt.Add(DefenseSettleTime))) {
		return nil // the logs may not be complete
	}
	var parts []string
	var lost []string
	for _, side := range []struct{ name, column, had, has, before, now string }{
		{"detection", "detection", "detected", a.Detection, "탐지했지만", "탐지하지 못했습니다"},
		{"prevention", "prevention", "blocked", a.Prevention, "차단했지만", "차단하지 못했습니다"},
	} {
		if side.has != "missed" && side.has != "not_blocked" {
			continue
		}
		var run int64
		var verdict string
		var at time.Time
		err := tx.QueryRowContext(ctx, `SELECT p.id,v.verdict,p.created_at FROM finding_defense_executions p
			CROSS JOIN LATERAL (SELECT `+side.column+` AS verdict FROM finding_defense_assessments WHERE execution_id=p.id ORDER BY id DESC LIMIT 1) v
			WHERE p.finding_id=$1 AND p.id<$2 AND p.source_kind=$3 AND p.source_id=$4 AND v.verdict<>'inconclusive' ORDER BY p.id DESC LIMIT 1`,
			e.FindingID, e.ID, e.SourceKind, e.SourceID).Scan(&run, &verdict, &at)
		if errors.Is(err, sql.ErrNoRows) || err == nil && verdict != side.had {
			continue
		}
		if err != nil {
			return err
		}
		parts = append(parts, side.name)
		lost = append(lost, fmt.Sprintf("실행 #%d(%s)에서는 %s 이번 실행 #%d에서는 %s.", run, dayText(at), side.before, e.ID, side.now))
	}
	regression := strings.Join(parts, "+")
	var before string
	if err := tx.QueryRowContext(ctx, `SELECT regression FROM finding_defense_executions WHERE id=$1 FOR UPDATE`, e.ID).Scan(&before); err != nil {
		return err
	}
	if before == regression {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_defense_executions SET regression=$2 WHERE id=$1`, e.ID, regression); err != nil || before != "" {
		return err
	}
	snap := notify.Snapshot{Kind: notify.EventDefenseRegressed, FindingID: e.FindingID, Summary: strings.Join(lost, " ")}
	var assets []byte
	if err := tx.QueryRowContext(ctx, `SELECT vulnclass,name,severity,COALESCE(task_id,0),asset_ids FROM findings WHERE id=$1`, e.FindingID).
		Scan(&snap.VulnClass, &snap.Name, &snap.Severity, &snap.TaskID, &assets); err != nil {
		return err
	}
	_ = json.Unmarshal(assets, &snap.AssetIDs)
	RecordNotificationEventTx(ctx, tx, snap.Kind, snap.FindingID, snap)
	return nil
}
