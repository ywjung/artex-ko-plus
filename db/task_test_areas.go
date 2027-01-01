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
	Tests    map[string]bool // the tests of the guide that facts name, by their code
	Notes    map[string]TestAreaNote
}

// TestProgress is which tests of the guide a task has tried (wstg.Tests), by their code.
type TestProgress struct {
	Done    map[string]bool // a fact says it was tested
	Active  map[string]bool // in an intent that has not ended, or that no model answered
	Paused  map[string]bool // in an intent the user paused
	Removed map[string]bool // in an intent the user deleted
	Tries   map[string]int  // intents that ended with it
}

// TestProgress reads what the facts and the intents of the task say of the tests.
func (s *ExplorationStore) TestProgress() (*TestProgress, error) {
	rows, err := s.db.Query(`SELECT CASE WHEN n.kind=$2 THEN 'done' WHEN n.state='deleted' THEN 'removed' WHEN n.state='paused' THEN 'paused'
			WHEN n.state IN ('open','running') OR n.state='blocked' AND n.blocked_reason IS NOT NULL THEN 'active' ELSE 'tried' END,
			test, count(DISTINCT n.id)
		FROM exploration_nodes n, LATERAL jsonb_array_elements_text(
			CASE WHEN jsonb_typeof(n.payload->'wstg_tests')='array' THEN n.payload->'wstg_tests' ELSE '[]' END) test
		WHERE n.exploration_id=$1 AND n.kind IN ($2,$3) AND n.state<>'dismissed' GROUP BY 1,2
		UNION ALL
		SELECT 'removed', test, 1 FROM explorations e, LATERAL jsonb_array_elements_text(e.removed_tests) test WHERE e.id=$1`, s.expID, KindFact, KindIntent)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &TestProgress{Done: map[string]bool{}, Active: map[string]bool{}, Paused: map[string]bool{}, Removed: map[string]bool{}, Tries: map[string]int{}}
	for rows.Next() {
		var is, test string
		var n int
		if err := rows.Scan(&is, &test, &n); err != nil {
			return nil, err
		}
		switch is {
		case "done":
			out.Done[test] = true
		case "active":
			out.Active[test] = true
		case "paused":
			out.Paused[test] = true
		case "removed":
			out.Removed[test] = true
		default:
			out.Tries[test] = n
		}
	}
	return out, rows.Err()
}

// ProvenGoals are the goals with a proof, and what proves them.
func (s *ExplorationStore) ProvenGoals() (map[int64][]int64, error) {
	rows, err := s.db.Query(`SELECT dst_id, src_id FROM exploration_edges WHERE exploration_id=$1 AND rel=$2 ORDER BY src_id`, s.expID, RelProves)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]int64{}
	for rows.Next() {
		var goal, evidence int64
		if err := rows.Scan(&goal, &evidence); err != nil {
			return nil, err
		}
		out[goal] = append(out[goal], evidence)
	}
	return out, rows.Err()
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
	var expID int64
	if err := d.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&expID); err != nil {
		return nil, err
	}
	progress, err := d.Exploration(expID).TestProgress()
	if err != nil {
		return nil, err
	}
	out.Tests = progress.Done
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
