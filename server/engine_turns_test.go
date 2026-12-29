package server

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/norma/llm"
)

func TestWrapUpTime(t *testing.T) {
	for seconds, want := range map[int]time.Duration{0: 0, 600: 50 * time.Second, 3600: 5 * time.Minute, 86400: 5 * time.Minute} {
		if got := wrapUpTime(seconds); got != want {
			t.Errorf("%d s: %s, want %s", seconds, got, want)
		}
	}
}

// TestFairShare: with more tests than workers each gets a part of the time that is left.
func TestFairShare(t *testing.T) {
	for name, tc := range map[string]struct {
		left             time.Duration
		workers, intents int
		want             time.Duration
	}{
		"nobody waits":    {time.Hour, 3, 3, 0},
		"twice as many":   {time.Hour, 3, 6, 30 * time.Minute},
		"too many":        {20 * time.Minute, 3, 20, minShare},
		"nothing is left": {-time.Minute, 3, 6, minShare},
	} {
		if got := fairShare(tc.left, tc.workers, tc.intents); got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
	}
}

// TestInterrupted: work that the app's own end stopped goes on after the restart. What
// the deadline or a met goal stopped does not.
func TestInterrupted(t *testing.T) {
	closing, stop := context.WithCancel(context.Background())
	running, cancel := context.WithCancelCause(closing)
	defer cancel(nil)
	if interrupted(closing, running) {
		t.Error("nothing stopped it")
	}
	cancel(agent.AbortGoalMet)
	if interrupted(closing, running) {
		t.Error("stopped by the goal")
	}
	paused, pause := context.WithCancelCause(closing)
	pause(agent.AbortPausedByUser)
	if !interrupted(closing, paused) {
		t.Error("paused work goes on later")
	}
	ending, end := context.WithCancelCause(closing)
	defer end(nil)
	stop()
	if !interrupted(closing, ending) {
		t.Error("the app is closing")
	}
	if interrupted(closing, running) {
		t.Error("stopped by the goal before the app closed")
	}
}

// TestClaimNext: a task that goes through every test gives a turn to what has waited, and
// no worker starts something new in the time kept for the wrap-up.
func TestClaimNext(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("test", "goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	add := func(priority int, ago time.Duration) int64 {
		t.Helper()
		id, err := store.AddIntent(map[string]any{"summary": "x"}, priority, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE exploration_nodes SET created_at=now()-make_interval(secs => $2) WHERE id=$1`, id, ago.Seconds()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	waited, urgent, last := add(5, 2*maxWait), add(8, 0), add(4, 2*maxWait)
	e := NewEngine(nil)
	task := &Task{ID: "t1", Store: store, TimeoutSeconds: 3600}
	claim := func() int64 {
		t.Helper()
		if n := e.claimNext(task, "w"); n != nil {
			return n.ID
		}
		return 0
	}
	if got := claim(); got != urgent {
		t.Fatalf("claimed %d, want the most urgent %d", got, urgent)
	}
	again := add(8, 0)
	task.CoverTests = true
	if got := claim(); got != waited {
		t.Fatalf("claimed %d, want %d, which has waited (not %d)", got, waited, again)
	}
	e.deadline.Store(task.ID, time.Now().Add(4*time.Minute).Unix())
	if got := claim(); got != 0 {
		t.Fatalf("claimed %d with only the wrap-up left", got)
	}
	e.deadline.Store(task.ID, time.Now().Add(30*time.Minute).Unix())
	if got := claim(); got != last {
		t.Fatalf("claimed %d, want %d", got, last)
	}
	if share := e.intentShare(task, 3); share != 0 { // three run, one waits: not more than four in all
		if want := fairShare(25*time.Minute, 3, 4); share < want-2*time.Second || share > want {
			t.Fatalf("share %s, want %s", share, want)
		}
	} else {
		t.Fatal("no share with one waiting")
	}
	task.CoverTests = false
	if share := e.intentShare(task, 3); share != 0 {
		t.Fatalf("share %s in a task with a goal of its own", share)
	}
}

// TestWorkGoesOnAfterRestart: the work that runs when the app ends waits for a worker
// again. It used to end as blocked, and nobody took it up.
func TestWorkGoesOnAfterRestart(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	row, err := d.CreateTaskWithOptions("restart", "http://lab.local", db.TaskCreateOptions{CoverTests: true, TimeoutSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(row.ID)
	store := d.Exploration(row.ExplorationID)
	id, err := store.AddIntent(map[string]any{"summary": "x"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := store.ClaimIntent(id, "w"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	intent, err := store.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(&Manager{pg: d, assets: d.Assets(), dir: t.TempDir(), tasks: map[string]*Task{}})
	task := &Task{ID: strconv.FormatInt(row.ID, 10), ExpID: row.ExplorationID, Store: store, CoverTests: true, TimeoutSeconds: 3600, Guard: guard.New(), notify: make(chan struct{}, 1)}
	closing, stop := context.WithCancel(context.Background())
	defer stop()
	worker := agent.NewWorker(retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		stop() // the app ends while the model answers
		<-ctx.Done()
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}}, "test", t.TempDir(), nil, 0, 0)
	worker.SetNonStreaming(func() bool { return true })
	e.runIntent(closing, task, "w", worker, intent, "", "")
	if after, err := store.GetNode(id); err != nil || after.State != "open" {
		t.Fatalf("the intent is %s, want open (%v)", after.State, err)
	}
}
