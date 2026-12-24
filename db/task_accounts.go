package db

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// The accounts of the target a task may sign in with. What is secret about one, its
// password and the seed of its one-time codes, arrives here sealed by the server and is
// never part of an archive: the rows stay with the task's own row, and go with it.

// MaxTaskAccounts is how many accounts a task may have.
const MaxTaskAccounts = 10

var (
	ErrTaskAccount         = errors.New("시험 계정의 이름과 아이디를 적어 주세요. 이름은 60자, 아이디는 200자, 메모는 500자까지입니다")
	ErrTaskAccountURL      = errors.New("로그인 주소는 http:// 나 https:// 로 시작하는 500자 이내의 주소여야 합니다")
	ErrTaskAccountLimit    = errors.New("시험 계정은 작업마다 10개까지 넣을 수 있습니다")
	ErrTaskAccountNotFound = errors.New("시험 계정을 찾을 수 없습니다")
)

// TaskAccount is one of them. Sealed never leaves the server.
type TaskAccount struct {
	ID          int64     `json:"id"`
	Label       string    `json:"label"`
	LoginURL    string    `json:"login_url"`
	Username    string    `json:"username"`
	Note        string    `json:"note"`
	HasPassword bool      `json:"has_password"`
	HasTOTP     bool      `json:"has_totp"`
	Sealed      []byte    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// NormalizeTaskAccount checks what a person wrote of an account and trims it.
func NormalizeTaskAccount(a *TaskAccount) error {
	line := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	a.Label, a.Username, a.Note, a.LoginURL = line(a.Label), strings.TrimSpace(a.Username), line(a.Note), strings.TrimSpace(a.LoginURL)
	long := func(s string, most int) bool { return utf8.RuneCountInString(s) > most }
	if a.Label == "" || a.Username == "" || long(a.Label, 60) || long(a.Username, 200) || long(a.Note, 500) || strings.ContainsFunc(a.Username, isControl) {
		return ErrTaskAccount
	}
	if a.LoginURL == "" {
		return nil
	}
	u, err := url.Parse(a.LoginURL)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || long(a.LoginURL, 500) || strings.ContainsFunc(a.LoginURL, isControl) {
		return ErrTaskAccountURL
	}
	return nil
}

func isControl(r rune) bool { return r < ' ' || r == 0x7f }

const taskAccountColumns = `id,label,login_url,username,note,has_password,has_totp,sealed,created_at,updated_at`

func scanTaskAccount(row interface{ Scan(...any) error }) (*TaskAccount, error) {
	a := &TaskAccount{}
	return a, row.Scan(&a.ID, &a.Label, &a.LoginURL, &a.Username, &a.Note, &a.HasPassword, &a.HasTOTP, &a.Sealed, &a.CreatedAt, &a.UpdatedAt)
}

// ListTaskAccounts returns a task's accounts, the oldest first.
func (d *DB) ListTaskAccounts(ctx context.Context, taskID int64) ([]*TaskAccount, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+taskAccountColumns+` FROM task_accounts WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TaskAccount{}
	for rows.Next() {
		a, err := scanTaskAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// TaskAccount returns one account of a task.
func (d *DB) TaskAccount(ctx context.Context, taskID, id int64) (*TaskAccount, error) {
	a, err := scanTaskAccount(d.QueryRowContext(ctx, `SELECT `+taskAccountColumns+` FROM task_accounts WHERE task_id=$1 AND id=$2`, taskID, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrTaskAccountNotFound
	}
	return a, err
}

// AddTaskAccount gives a task one more account and fills in its id.
func (d *DB) AddTaskAccount(ctx context.Context, taskID int64, a *TaskAccount) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		// Two people adding the last one at once wait for each other here.
		var task int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&task); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM task_accounts WHERE task_id=$1`, taskID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxTaskAccounts {
			return ErrTaskAccountLimit
		}
		return insertTaskAccounts(tx, taskID, []*TaskAccount{a})
	})
}

func insertTaskAccounts(tx *sql.Tx, taskID int64, accounts []*TaskAccount) error {
	if len(accounts) > MaxTaskAccounts {
		return ErrTaskAccountLimit
	}
	for _, a := range accounts {
		if err := NormalizeTaskAccount(a); err != nil {
			return err
		}
		if err := tx.QueryRow(`INSERT INTO task_accounts(task_id,label,login_url,username,note,has_password,has_totp,sealed)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id,created_at,updated_at`,
			taskID, a.Label, a.LoginURL, a.Username, a.Note, a.HasPassword, a.HasTOTP, a.Sealed).Scan(&a.ID, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return err
		}
	}
	return nil
}

// UpdateTaskAccount replaces an account with what is given, its sealed part included.
func (d *DB) UpdateTaskAccount(ctx context.Context, taskID int64, a *TaskAccount) error {
	if err := NormalizeTaskAccount(a); err != nil {
		return err
	}
	err := d.QueryRowContext(ctx, `UPDATE task_accounts SET label=$3,login_url=$4,username=$5,note=$6,has_password=$7,has_totp=$8,sealed=$9,updated_at=now()
		WHERE task_id=$1 AND id=$2 RETURNING created_at,updated_at`,
		taskID, a.ID, a.Label, a.LoginURL, a.Username, a.Note, a.HasPassword, a.HasTOTP, a.Sealed).Scan(&a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrTaskAccountNotFound
	}
	return err
}

// DeleteTaskAccount takes an account, and what is secret about it, away from a task.
func (d *DB) DeleteTaskAccount(ctx context.Context, taskID, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM task_accounts WHERE task_id=$1 AND id=$2`, taskID, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrTaskAccountNotFound)
	}
	return nil
}
