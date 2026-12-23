package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Autumn-27/artex/cvecheck"
)

// MaxCVEChecks is how many scans a task keeps.
const MaxCVEChecks = 200

var (
	ErrCVECheckTask      = errors.New("작업이 없거나 보관 중이라 점검 결과를 넣을 수 없습니다")
	ErrCVECheckNotFound  = errors.New("점검 기록을 찾을 수 없습니다")
	ErrCVECheckDuplicate = errors.New("이미 넣은 점검 결과입니다")
	ErrCVECheckArtifact  = errors.New("이 대상은 다른 방식으로 점검해 왔습니다. 이미지 점검과 폴더 점검은 보는 패키지가 달라 비교할 수 없으니 대상 이름을 다르게 적어 주세요")
	ErrCVECheckLimit     = errors.New("이 작업에 점검 기록이 200개 있습니다. 오래된 기록을 지우고 다시 넣어 주세요")
)

// AddCVECheck keeps a scan of a task's target. sum tells the scan from others:
// the same one is not kept twice.
func (d *DB) AddCVECheck(ctx context.Context, taskID int64, check cvecheck.Check, sum string) (int64, error) {
	report, err := json.Marshal(check.Report)
	if err != nil {
		return 0, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	// Locks the task: an archive does not take it in between, and scans are
	// counted and compared one at a time.
	if err := LockTaskEvidenceTx(tx, taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) || errors.Is(err, ErrTaskArchiveState) {
			return 0, ErrCVECheckTask
		}
		return 0, err
	}
	var duplicate, other bool
	var kept int
	if err := tx.QueryRowContext(ctx, `SELECT
    COALESCE(bool_or(target = $2 AND sha256 = $3), false),
    COALESCE(bool_or(target = $2 AND artifact <> $4), false),
    count(*)
FROM task_cve_checks WHERE task_id = $1`, taskID, check.Target, sum, check.Report.Artifact).Scan(&duplicate, &other, &kept); err != nil {
		return 0, err
	}
	switch {
	case duplicate:
		return 0, ErrCVECheckDuplicate
	case other:
		return 0, ErrCVECheckArtifact
	case kept >= MaxCVEChecks:
		return 0, ErrCVECheckLimit
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO task_cve_checks(task_id, target, version, note, artifact, db_updated_at, scanned_at, sha256, report)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`, taskID, check.Target, check.Version, check.Note, check.Report.Artifact,
		check.DBUpdatedAt, check.ScannedAt, sum, string(jsonbClean(report))).Scan(&id); err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// ListCVEChecks returns a task's scans by target, each oldest first; the target
// scanned last comes first. An empty target means all of them.
func (d *DB) ListCVEChecks(ctx context.Context, taskID int64, target string) ([][]cvecheck.Check, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, target, version, note, db_updated_at, scanned_at, report
FROM task_cve_checks WHERE task_id = $1 AND ($2 = '' OR target = $2) ORDER BY scanned_at, id`, taskID, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := map[string][]cvecheck.Check{}
	for rows.Next() {
		var c cvecheck.Check
		var report []byte
		if err := rows.Scan(&c.ID, &c.Target, &c.Version, &c.Note, &c.DBUpdatedAt, &c.ScannedAt, &report); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(report, &c.Report); err != nil {
			return nil, err
		}
		groups[c.Target] = append(groups[c.Target], c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([][]cvecheck.Check, 0, len(groups))
	for _, checks := range groups {
		out = append(out, checks)
	}
	last := func(checks []cvecheck.Check) (time.Time, int64) {
		c := checks[len(checks)-1]
		return c.ScannedAt, c.ID
	}
	slices.SortFunc(out, func(a, b []cvecheck.Check) int {
		at, aid := last(a)
		bt, bid := last(b)
		if c := bt.Compare(at); c != 0 {
			return c
		}
		return int(bid - aid)
	})
	return out, nil
}

// DeleteCVECheck removes one of a task's scans.
func (d *DB) DeleteCVECheck(ctx context.Context, taskID, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM task_cve_checks WHERE id = $1 AND task_id = $2`, id, taskID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return ErrCVECheckNotFound
}

// CVEFinding is one of a task's findings that names a CVE.
type CVEFinding struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

// ListCVEFindings returns a task's findings by the CVE they name.
func (d *DB) ListCVEFindings(ctx context.Context, taskID int64) (map[string][]CVEFinding, error) {
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT upper(m[1]) cve, f.id, COALESCE(NULLIF(f.name, ''), f.vulnclass), f.status
FROM findings f, regexp_matches(concat_ws(' ', f.name, f.vulnclass, f.summary, f.evidence, f.report), '\m(CVE-[0-9]{4}-[0-9]{4,})\M', 'gi') m
WHERE f.task_id = $1 ORDER BY cve, f.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]CVEFinding{}
	for rows.Next() {
		var cve string
		var f CVEFinding
		if err := rows.Scan(&cve, &f.ID, &f.Name, &f.Status); err != nil {
			return nil, err
		}
		out[cve] = append(out[cve], f)
	}
	return out, rows.Err()
}
