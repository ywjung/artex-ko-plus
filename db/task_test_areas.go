package db

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/wstg"
)

// What a task tested, by the areas of the testing guide (wstg). It is counted from what
// the task recorded: each fact names the areas it checked (record_fact), and a finding's
// CWE has one. A person may add what no record tells (task_test_areas).

const (
	TestAreaTested   = "tested"   // tested, by someone's word
	TestAreaExcluded = "excluded" // nothing there to test, or not agreed to
)

var (
	ErrTestArea     = errors.New("시험 영역이나 결과가 올바르지 않습니다")
	ErrTestAreaNote = errors.New("시험 영역의 근거를 500자 이내로 적어 주세요")
)

// TestAreaNote is what a person wrote about an area.
type TestAreaNote struct {
	State     string    `json:"state"`
	Note      string    `json:"note"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TaskTestRecords are the facts of a task by the area they name, how many name none, and
// what people wrote.
type TaskTestRecords struct {
	Facts    map[string]int
	Unmarked int
	Notes    map[string]TestAreaNote
}

func (d *DB) TaskTestRecords(ctx context.Context, taskID int64) (*TaskTestRecords, error) {
	out := &TaskTestRecords{Facts: map[string]int{}, Notes: map[string]TestAreaNote{}}
	// The first fact of a task is its goal, not something it found out.
	rows, err := d.QueryContext(ctx, `SELECT area, count(DISTINCT id) FROM (
		SELECT n.id, CASE WHEN jsonb_typeof(n.payload->'wstg')='array' THEN n.payload->'wstg' ELSE '[]' END AS areas
		FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
		WHERE t.id=$1 AND n.kind=$2 AND COALESCE(n.state,'')<>$3
		) facts LEFT JOIN LATERAL jsonb_array_elements_text(facts.areas) area ON true GROUP BY area`, taskID, KindFact, StateOrigin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var area *string
		var n int
		if err := rows.Scan(&area, &n); err != nil {
			return nil, err
		}
		if area == nil {
			out.Unmarked = n
		} else {
			out.Facts[*area] = n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	notes, err := d.QueryContext(ctx, `SELECT area,state,note,updated_at FROM task_test_areas WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer notes.Close()
	for notes.Next() {
		var area string
		var n TestAreaNote
		if err := notes.Scan(&area, &n.State, &n.Note, &n.UpdatedAt); err != nil {
			return nil, err
		}
		out.Notes[area] = n
	}
	return out, notes.Err()
}

// SetTaskTestArea keeps what a person says of an area, with the ground for it; an empty
// state takes it back.
func (d *DB) SetTaskTestArea(ctx context.Context, taskID int64, area, state, note string) error {
	note = strings.TrimSpace(note)
	if wstg.Code(area) != area || area == "" || state != "" && state != TestAreaTested && state != TestAreaExcluded {
		return ErrTestArea
	}
	if state == "" {
		_, err := d.ExecContext(ctx, `DELETE FROM task_test_areas WHERE task_id=$1 AND area=$2`, taskID, area)
		return err
	}
	if note == "" || utf8.RuneCountInString(note) > 500 {
		return ErrTestAreaNote
	}
	_, err := d.ExecContext(ctx, `INSERT INTO task_test_areas(task_id,area,state,note) VALUES($1,$2,$3,$4)
		ON CONFLICT(task_id,area) DO UPDATE SET state=excluded.state,note=excluded.note,updated_at=now()`, taskID, area, state, note)
	return err
}
