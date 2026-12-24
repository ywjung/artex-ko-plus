package db

import (
	"cmp"
	"context"
	"slices"
	"time"
)

// Comparing a diagnosis with an earlier one of the same target: which findings are
// still there, which are new, and which did not show up this time. The findings are
// matched by the rule that suggests duplicates, so no model is involved, and nothing
// is changed: a finding that did not show up may simply not have been looked for.

// ComparedTask is a diagnosis to compare with.
type ComparedTask struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Status     string     `json:"status"`
	FirstRunAt *time.Time `json:"first_run_at"`
}

// RemainingFinding is a finding that the earlier diagnosis had as well.
type RemainingFinding struct {
	Current  SimilarFinding `json:"current"`
	Previous SimilarFinding `json:"previous"`
	Path     string         `json:"path,omitempty"`
	// Others are the other earlier findings it looks like, best match first.
	Others []SimilarFinding `json:"others"`
	// Returned: the earlier one had been closed as fixed. Unsure: several look like it,
	// and only some of them had been, so which one it was is for a person to say.
	Returned bool `json:"returned"`
	Unsure   bool `json:"unsure"`
}

type TaskComparison struct {
	Base       *ComparedTask      `json:"base"` // nil: no earlier diagnosis of this target
	Candidates []ComparedTask     `json:"candidates"`
	Remaining  []RemainingFinding `json:"remaining"`
	Added      []SimilarFinding   `json:"added"`
	Missing    []SimilarFinding   `json:"missing"`
}

// earlierDiagnoses lists the diagnoses that ran before this one against the same
// target, newest first. The same target means a host-level asset in common.
func (d *DB) earlierDiagnoses(ctx context.Context, taskID int64) ([]ComparedTask, error) {
	rows, err := d.QueryContext(ctx, `SELECT b.id, COALESCE(NULLIF(b.name,''),b.description), b.status, b.first_run_at
FROM tasks t JOIN tasks b ON b.first_run_at < t.first_run_at AND b.deleted_at IS NULL
WHERE t.id=$1 AND EXISTS (SELECT 1 FROM assets a
  WHERE a.type IN ('service','subdomain','ip') AND t.id=ANY(a.task_ids) AND b.id=ANY(a.task_ids))
ORDER BY b.first_run_at DESC, b.id DESC LIMIT 20`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ComparedTask{}
	for rows.Next() {
		var c ComparedTask
		if err := rows.Scan(&c.ID, &c.Name, &c.Status, &c.FirstRunAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CompareTaskFindings compares the findings of a task with those of an earlier
// diagnosis of the same target: the given one, or the newest (baseID 0). A baseID
// that is not such a diagnosis gives no base.
func (d *DB) CompareTaskFindings(ctx context.Context, taskID, baseID int64) (*TaskComparison, error) {
	out := &TaskComparison{Remaining: []RemainingFinding{}, Added: []SimilarFinding{}, Missing: []SimilarFinding{}}
	var err error
	if out.Candidates, err = d.earlierDiagnoses(ctx, taskID); err != nil {
		return nil, err
	}
	i := slices.IndexFunc(out.Candidates, func(c ComparedTask) bool { return baseID == 0 || c.ID == baseID })
	if i < 0 {
		return out, nil
	}
	out.Base = &out.Candidates[i]
	current, err := d.similarRows(ctx, `task_id=$1 AND status NOT IN ('duplicate','false_positive')`, taskID)
	if err != nil {
		return nil, err
	}
	// An earlier false positive is kept for matching, so that the same report is not
	// presented as a new one.
	previous, err := d.similarRows(ctx, `task_id=$1 AND status<>'duplicate'`, out.Base.ID)
	if err != nil {
		return nil, err
	}
	distinct, err := d.distinctPairs(ctx)
	if err != nil {
		return nil, err
	}
	out.Remaining, out.Added, out.Missing = compareFindings(current, previous, distinct)
	return out, nil
}

func compareFindings(current, previous []SimilarFinding, distinct map[[2]int64]bool) (remaining []RemainingFinding, added, missing []SimilarFinding) {
	remaining, added, missing = []RemainingFinding{}, []SimilarFinding{}, []SimilarFinding{}
	shapes := make([]findingShape, len(previous))
	for i, p := range previous {
		shapes[i] = p.shape()
	}
	seen := make([]bool, len(previous))
	closed := func(f SimilarFinding) bool { return f.Status == "fixed" || f.Status == "resolved" }
	type match struct {
		SimilarFinding
		path string
	}
	for _, c := range current {
		shape := c.shape()
		var matches []match
		for i, p := range previous {
			if distinct[[2]int64{min(p.ID, c.ID), max(p.ID, c.ID)}] {
				continue
			}
			path, ok := shapes[i].similar(shape)
			if !ok {
				continue
			}
			seen[i] = true
			matches = append(matches, match{p, path})
		}
		if len(matches) == 0 {
			added = append(added, c)
			continue
		}
		// The most specific common path says best which one it was. Between equals the
		// one still open comes first, then the older, whatever order they came in.
		slices.SortFunc(matches, func(a, b match) int {
			rank := func(m match) int {
				switch {
				case openFindingStatus(m.Status):
					return 0
				case closed(m.SimilarFinding):
					return 1
				}
				return 2
			}
			return cmp.Or(cmp.Compare(len(b.path), len(a.path)), cmp.Compare(rank(a), rank(b)), cmp.Compare(a.ID, b.ID))
		})
		r := RemainingFinding{Current: c, Previous: matches[0].SimilarFinding, Path: matches[0].path, Others: []SimilarFinding{}}
		r.Returned = closed(r.Previous)
		for _, m := range matches[1:] {
			r.Others = append(r.Others, m.SimilarFinding)
			r.Unsure = r.Unsure || closed(m.SimilarFinding) != closed(r.Previous)
		}
		r.Returned = r.Returned && !r.Unsure
		remaining = append(remaining, r)
	}
	for i, p := range previous {
		if !seen[i] && p.Status != "false_positive" {
			missing = append(missing, p)
		}
	}
	return remaining, added, missing
}
