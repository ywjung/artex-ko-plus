package server

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The live stream keeps one cursor per subscriber and skips any id at or below
// it, so a step published after a higher id is lost until the page reloads.
func TestEmitActivityPublishesInIDOrder(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	task, err := m.CreateTask("activity order", "publish in id order", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	e := NewEngine(m)
	live, unsubscribe := e.Broadcaster().Subscribe(task.ID)
	var got []int64
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for a := range live {
			got = append(got, a.ID)
		}
	}()

	const writers, each = 8, 60
	var wg sync.WaitGroup
	for w := range writers {
		wg.Go(func() {
			worker := "worker-" + strconv.Itoa(w)
			for range each {
				e.emitActivity(task, db.Activity{Worker: worker, Kind: "text", Summary: "step"})
			}
		})
	}
	wg.Wait()
	unsubscribe()
	<-collected

	if len(got) != writers*each {
		t.Fatalf("subscriber received %d of %d steps", len(got), writers*each)
	}
	for i := 1; i < len(got); i++ {
		if got[i] <= got[i-1] {
			t.Fatalf("step %d was published after step %d: a subscriber whose cursor is at %d drops it", got[i], got[i-1], got[i-1])
		}
	}
}

// The follow-up audit row is written by its own transaction, not by
// emitActivity. It must still reach subscribers before any later step.
func TestDeepenFindingAuditIsPublishedBeforeLaterActivity(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	// With a limit on and no LLM wired, admission queues the task and records
	// that in a second activity row.
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTask("deepen order", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	findingNodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "source"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	findingID, err := m.pg.AddFinding(taskID, findingNodeID, "test", "source", db.SeverityHigh, "source", "", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteFinding(findingID)
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx}
	live, unsubscribe := s.engine.Broadcaster().Subscribe(task.ID)
	defer unsubscribe()
	req := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/deepen", bytes.NewBufferString(`{"description":"follow up"}`))
	req.SetPathValue("id", strconv.FormatInt(findingID, 10))
	rec := httptest.NewRecorder()
	s.deepenFinding(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("deepen status=%d body=%s", rec.Code, rec.Body.String())
	}

	var got []db.Activity
	for range 2 {
		select {
		case a := <-live:
			got = append(got, a)
		default:
		}
	}
	if len(got) != 2 {
		t.Fatalf("want the audit row and the queued notice, got %d rows: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Summary, auditFindingFollowUpSummary) {
		t.Fatalf("first published row is %q, want the follow-up audit", got[0].Summary)
	}
	if got[1].ID <= got[0].ID {
		t.Fatalf("rows published out of id order: %d then %d", got[0].ID, got[1].ID)
	}
}
