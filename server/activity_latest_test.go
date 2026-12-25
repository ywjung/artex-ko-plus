package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The dashboard card asks for a task's most recent steps without a cursor; the
// sessions tab pages forward with since. Both orders must keep working.
func TestActivityLatestReturnsNewestStepsAscending(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("activity latest", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	var ids []int64
	for i := range 40 {
		id, err := task.Store.AppendActivity(db.Activity{Worker: "planner", Kind: "text", Summary: fmt.Sprintf("step %d", i)})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	s := &Server{m: m, engine: NewEngine(m)}
	list := func(query string) ([]int64, int64) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.activity(rec, httptest.NewRequest(http.MethodGet, "/api/exploration/activity?task="+task.ID+query, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", query, rec.Code, rec.Body.String())
		}
		var body struct {
			Items []struct {
				Seq int64 `json:"seq"`
			} `json:"items"`
			Cursor int64 `json:"cursor"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		seqs := make([]int64, 0, len(body.Items))
		for _, item := range body.Items {
			seqs = append(seqs, item.Seq)
		}
		return seqs, body.Cursor
	}

	if got, cursor := list("&latest=1&limit=5"); !slices.Equal(got, ids[35:]) || cursor != ids[39] {
		t.Fatalf("latest=1 returned %v cursor=%d, want the newest five %v in ascending order", got, cursor, ids[35:])
	}
	if got, _ := list("&latest=1&limit=100"); !slices.Equal(got, ids) {
		t.Fatalf("latest=1 with a limit above the row count returned %d rows, want all %d ascending", len(got), len(ids))
	}
	if got, cursor := list("&limit=5"); !slices.Equal(got, ids[:5]) || cursor != ids[4] {
		t.Fatalf("default order returned %v cursor=%d, want the oldest five %v", got, cursor, ids[:5])
	}
	if got, cursor := list(fmt.Sprintf("&since=%d&limit=5", ids[9])); !slices.Equal(got, ids[10:15]) || cursor != ids[14] {
		t.Fatalf("since paging returned %v cursor=%d, want %v", got, cursor, ids[10:15])
	}
}
