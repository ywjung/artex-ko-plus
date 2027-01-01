package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/wstg"
	"github.com/Autumn-27/norma/harness"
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
	closing, stop := context.WithCancelCause(context.Background())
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
	stop(agent.AbortShutdown)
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
	// What a pause stopped goes on, for there may be something to write down.
	if err := store.SetIntentState(waited, "open"); err != nil {
		t.Fatal(err)
	}
	if got := claim(); got != waited {
		t.Fatalf("claimed %d in the wrap-up, want %d, which had begun", got, waited)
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

type answer func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error)

func says(text string) (llm.Message, string, llm.Usage, error) {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}, "end_turn", llm.Usage{}, nil
}

func calls(tool string, in map[string]any) (llm.Message, string, llm.Usage, error) {
	raw, _ := json.Marshal(in)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "1", Name: tool, Input: raw}}}, "tool_use", llm.Usage{}, nil
}

func finds(name string, intent int64) (llm.Message, string, llm.Usage, error) {
	return calls("report_finding", map[string]any{"vulnclass": name, "name": name, "severity": "high", "summary": name + " 재현함",
		"cwe": "CWE-89", "cvss": "", "confidence": "observed", "evidence": "x", "intent_id": intent})
}

// newEngineTask makes a task and an engine whose workers and planner ask these models.
func newEngineTask(t *testing.T, opts db.TaskCreateOptions, worker, planner answer) (context.Context, *Engine, *Task) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	row, err := d.CreateTaskWithOptions("engine", "http://lab.local", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(row.ID) })
	task := &Task{ID: strconv.FormatInt(row.ID, 10), ExpID: row.ExplorationID, Store: d.Exploration(row.ExplorationID), Status: "running",
		CoverTests: opts.CoverTests, TimeoutSeconds: opts.TimeoutSeconds, Guard: guard.New(), notify: make(chan struct{}, 1)}
	e := NewEngine(&Manager{pg: d, assets: d.Assets(), dir: t.TempDir(), tasks: map[string]*Task{task.ID: task}})
	useAnswers(t, e, worker, planner)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(func() { stop(); e.Shutdown() })
	return ctx, e, task
}

// useAnswers puts the two in place of the models of the workers and the planner.
func useAnswers(t *testing.T, e *Engine, worker, planner answer) {
	e.debounce = 20 * time.Millisecond
	w, p := agent.NewWorker(retestProvider{worker}, "test", t.TempDir(), nil, 0, 0), agent.NewPlanner(retestProvider{planner}, "test", t.TempDir(), nil, 0, 0)
	w.SetNonStreaming(func() bool { return true })
	p.SetNonStreaming(func() bool { return true })
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
}

// intentIn is the intent that a worker's request is about.
func intentIn(req llm.CompletionRequest) int64 {
	_, after, _ := strings.Cut(strings.Join(req.System, "\n"), " id: ")
	id, _ := strconv.ParseInt(after[:strings.IndexFunc(after, func(r rune) bool { return r < '0' || r > '9' })], 10, 64)
	return id
}

func testsOf(store *db.ExplorationStore, intent int64) []string {
	var p struct {
		Tests []string `json:"wstg_tests"`
	}
	if n, _ := store.GetNode(intent); n != nil {
		_ = json.Unmarshal(n.Payload, &p)
	}
	return p.Tests
}

// doesTests records that the intent did the tests it was given, and ends.
func doesTests(store *db.ExplorationStore, intent int64) (llm.Message, string, llm.Usage, error) {
	if facts, _ := store.FactsYielded(intent); len(facts) > 0 {
		return says("끝")
	}
	return calls("record_fact", map[string]any{"summary": "시험함", "wstg": testsOf(store, intent), "intent_id": intent})
}

func addIntent(t *testing.T, task *Task, tests ...string) int64 {
	t.Helper()
	id, err := task.Store.AddIntent(map[string]any{"summary": "x", "wstg_tests": tests}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func intentStates(t *testing.T, task *Task) map[string]int {
	t.Helper()
	nodes, err := task.Store.ListByKind(db.KindIntent, 1000)
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]int{}
	for _, n := range nodes {
		states[n.State]++
	}
	return states
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not within 30 seconds: ", what)
		}
	}
}

// TestFoundIsKept: the end of a task does not cut off a worker that is writing down what
// it found.
func TestFoundIsKept(t *testing.T) {
	// slowly gives the planner time to act on what was written before.
	slowly := func(ctx context.Context) error {
		select {
		case <-time.After(400 * time.Millisecond):
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	kept := func(t *testing.T, e *Engine, task *Task) {
		t.Helper()
		eventually(t, "the task ends", func() bool { return e.m.TaskStatus(task.ID) == "done" && intentStates(t, task)["running"] == 0 })
		found, err := task.Store.ListByKind(db.KindFinding, 10)
		if err != nil {
			t.Fatal(err)
		}
		if states := intentStates(t, task); len(found) != 2 || states["stopped"] != 0 {
			t.Errorf("%d findings of 2, intents %v", len(found), states)
		}
	}

	t.Run("after the last test", func(t *testing.T) {
		var codes []string
		for _, test := range wstg.Tests {
			codes = append(codes, test.Code)
		}
		last := codes[len(codes)-2:]
		var turns, asked atomic.Int64
		var id int64
		ctx, e, task := newEngineTask(t, db.TaskCreateOptions{CoverTests: true}, func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			turn := turns.Add(1)
			if err := slowly(ctx); err != nil {
				return llm.Message{}, "", llm.Usage{}, err
			}
			switch turn {
			case 1:
				return calls("record_fact", map[string]any{"summary": "두 항목을 시험함", "wstg": last, "intent_id": id})
			case 2, 3:
				return finds(fmt.Sprint("취약점 ", turn), id)
			}
			return says("끝")
		}, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			asked.Add(1)
			return says("기다린다")
		})
		goal, err := task.Store.AddGoal(map[string]any{"text": "x"}, "system")
		if err != nil {
			t.Fatal(err)
		}
		fact, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "근거", "wstg_tests": codes[:len(codes)-2]}, 5, "confirmed", "w", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.Link(fact, db.RelProves, goal); err != nil {
			t.Fatal(err)
		}
		id = addIntent(t, task, last...)
		e.Run(ctx, task)
		kept(t, e, task)
		if asked.Load() != 0 {
			t.Errorf("the planner's model was asked %d times with nothing left to plan", asked.Load())
		}
	})

	// Without the tests the goal ends the task, but not in the time kept for writing.
	for name, before := range map[string]bool{"in the wrap-up": false, "by a round that began before the wrap-up": true} {
		t.Run(name, func(t *testing.T) {
			var first, second, goal int64
			var store *db.ExplorationStore
			wrapUp, planning := make(chan struct{}), make(chan struct{}, 100)
			ctx, e, task := newEngineTask(t, db.TaskCreateOptions{TimeoutSeconds: 3600}, func(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if req.Messages[len(req.Messages)-1].Role == llm.RoleUser && len(req.Messages) > 2 {
					return says("끝") // it has reported
				}
				if strings.Contains(strings.Join(req.System, "\n"), fmt.Sprintf("id: %d（", first)) {
					if !before {
						<-wrapUp
					}
					return finds("첫 워커의 취약점", first)
				}
				<-wrapUp
				if err := slowly(ctx); err != nil {
					return llm.Message{}, "", llm.Usage{}, err
				}
				return finds("둘째 워커의 취약점", second)
			}, func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
				if running, _ := store.CountRunningIntents(); !before && running > 0 {
					t.Error("the planner judged the goal while a worker was still writing")
				}
				planning <- struct{}{}
				<-wrapUp
				found, _ := store.ListByKind(db.KindFinding, 10)
				if g, _ := store.GetNode(goal); len(found) > 0 && g.State == "open" {
					return calls("prove_goal", map[string]any{"goal_id": goal, "evidence_id": found[0].ID, "reason": "x"})
				}
				return says("기다린다")
			})
			store = task.Store
			var err error
			if goal, err = store.AddGoal(map[string]any{"text": "x"}, "system"); err != nil {
				t.Fatal(err)
			}
			first, second = addIntent(t, task), addIntent(t, task)
			e.Run(ctx, task)
			if before {
				<-planning
			} else {
				eventually(t, "both work", func() bool { return intentStates(t, task)["running"] == 2 })
			}
			e.deadline.Store(task.ID, time.Now().Add(3*time.Minute).Unix())
			close(wrapUp)
			kept(t, e, task)
		})
	}
}

// TestWritersThatCannotBeCounted: the end of a task cuts off who still writes. That nobody
// does has to be known.
func TestWritersThatCannotBeCounted(t *testing.T) {
	_, e, task := newEngineTask(t, db.TaskCreateOptions{TimeoutSeconds: 3600}, nil, nil)
	e.deadline.Store(task.ID, time.Now().Add(time.Minute).Unix())
	if e.workersWrite(task) {
		t.Error("nobody works, and somebody writes")
	}
	dsn, _, _ := db.DSN()
	lost, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	_ = lost.Close()
	task.Store = lost.Exploration(task.ExpID)
	if !e.workersWrite(task) {
		t.Error("the workers cannot be counted, and the task ends")
	}
	e.deadline.Store(task.ID, time.Now().Add(time.Hour).Unix())
	if e.workersWrite(task) {
		t.Error("the time for writing down has not come")
	}
}

// TestSettleAfterDone: the goals may be met while the deadline waits for the workers. There
// is nothing left to judge then.
func TestSettleAfterDone(t *testing.T) {
	var asked atomic.Int64
	ctx, e, task := newEngineTask(t, db.TaskCreateOptions{TimeoutSeconds: 3600}, nil, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		asked.Add(1)
		return says("끝")
	})
	if err := e.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	run := new(deadlineRun)
	e.coordStarted.Store(task.ID, run)
	e.settleTask(ctx, task, run)
	if status := e.m.TaskStatus(task.ID); status != "done" || asked.Load() != 0 {
		t.Errorf("the task is %s, and the model was asked %d times", status, asked.Load())
	}
}

// TestNoModelReason: an intent that a model refused for its length was tried. One that got
// no answer goes on later, but not for ever.
func TestNoModelReason(t *testing.T) {
	fresh, old := &db.Node{CreatedAt: time.Now()}, &db.Node{CreatedAt: time.Now().Add(-25 * time.Hour)}
	quota := &taskLLMError{taskID: "1", chainExhausted: true, cause: errors.New("insufficient_quota")}
	for _, c := range []struct {
		intent *db.Node
		reason harness.TerminalReason
		err    error
		want   string
	}{
		{fresh, harness.ReasonModelError, errors.New("dial tcp 127.0.0.1:11434: connect: connection refused"), db.IntentBlockedLLMDown},
		{fresh, harness.ReasonModelError, errors.New("openai: status 401: invalid api key"), db.IntentBlockedLLMDown},
		{fresh, harness.ReasonModelError, errors.New("openai: status 400: Model Not Exist"), db.IntentBlockedLLMDown},
		{fresh, harness.ReasonModelError, errors.New("openai: status 400: maximum context length is 32768 tokens"), ""},
		{old, harness.ReasonModelError, errors.New("openai: status 500: crash"), ""},
		{old, harness.ReasonModelError, quota, db.IntentBlockedLLMQuota},
		{fresh, harness.ReasonPromptTooLong, errors.New("prompt is too long"), ""},
		{fresh, "", errors.New("no work folder"), ""},
	} {
		if got := noModelReason(c.intent, c.reason, c.err); got != c.want {
			t.Errorf("%s, %v: %q, want %q", c.reason, c.err, got, c.want)
		}
	}
}

// TestModelOutage: a task loses no test while no model answers. It tries again with the
// intents it has and one more, only when the heartbeat wakes it, and goes on once a model
// is back, even if that of the planner is not.
func TestModelOutage(t *testing.T) {
	var down atomic.Bool
	down.Store(true)
	var failed atomic.Int64
	var store *db.ExplorationStore
	ctx, e, task := newEngineTask(t, db.TaskCreateOptions{CoverTests: true}, func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if down.Load() {
			failed.Add(1)
			return llm.Message{}, "", llm.Usage{}, errors.New("openai: status 401: invalid api key")
		}
		return doesTests(store, intentIn(req))
	}, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{}, "", llm.Usage{}, errors.New("openai: status 401: invalid api key")
	})
	store = task.Store
	if _, err := store.AddGoal(map[string]any{"text": "x"}, "system"); err != nil {
		t.Fatal(err)
	}
	e.Run(ctx, task)
	var tries int64
	for round := 1; round <= 3; round++ {
		blocked := 2 + round
		tries += int64(blocked)
		eventually(t, "the workers fail", func() bool { return failed.Load() >= tries && intentStates(t, task)["blocked"] == blocked })
		time.Sleep(500 * time.Millisecond)
		progress, err := store.TestProgress()
		if err != nil {
			t.Fatal(err)
		}
		if states := intentStates(t, task); failed.Load() != tries || len(states) != 1 || states["blocked"] != blocked || len(progress.Tries) != 0 {
			t.Fatalf("round %d: %d calls of %d, intents %v, tried %v", round, failed.Load(), tries, states, progress.Tries)
		}
		down.Store(round < 3)
		task.Notify() // without news, as the heartbeat does
	}
	eventually(t, "every test is done", func() bool {
		progress, err := store.TestProgress()
		return err == nil && len(progress.Done) == len(wstg.Tests)
	})
}

// TestRefusedIntents: intents that the model always refuses do not keep the other tests
// from their turn.
func TestRefusedIntents(t *testing.T) {
	var mu sync.Mutex
	refused := map[int64]bool{}
	var store *db.ExplorationStore
	ctx, e, task := newEngineTask(t, db.TaskCreateOptions{CoverTests: true}, func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		id := intentIn(req)
		mu.Lock()
		defer mu.Unlock()
		if len(refused) < 3 {
			refused[id] = true
		}
		if refused[id] {
			return llm.Message{}, "", llm.Usage{}, errors.New("openai: status 400: the prompt was filtered by the content management policy")
		}
		return doesTests(store, id)
	}, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return says("살펴보겠습니다")
	})
	store = task.Store
	if _, err := store.AddGoal(map[string]any{"text": "x"}, "system"); err != nil {
		t.Fatal(err)
	}
	e.Run(ctx, task)
	eventually(t, "three are refused", func() bool { mu.Lock(); defer mu.Unlock(); return len(refused) == 3 })
	want := len(wstg.Tests)
	for id := range refused {
		want -= len(testsOf(store, id))
	}
	done := 0
	for end := time.Now().Add(20 * time.Second); done < want && time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		progress, err := store.TestProgress()
		if err != nil {
			t.Fatal(err)
		}
		done = len(progress.Done)
		task.Notify() // the heartbeat
	}
	if done != want {
		t.Errorf("%d tests done, want %d of %d", done, want, len(wstg.Tests))
	}
}

// TestWorkerModelDown: while only the model of the workers is down, the planner does not
// hand out one intent after the other. The heartbeat wakes it.
func TestWorkerModelDown(t *testing.T) {
	down := func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		return llm.Message{}, "", llm.Usage{}, errors.New("openai: status 401: invalid api key")
	}
	t.Run("with a goal", func(t *testing.T) {
		var asked atomic.Int64
		ctx, e, task := newEngineTask(t, db.TaskCreateOptions{}, down, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
			if n := asked.Add(1); n%2 == 1 {
				return calls("add_intent", map[string]any{"summary": fmt.Sprint("다른 방법 ", n), "priority": 5})
			}
			return says("의도를 냈다")
		})
		if _, err := task.Store.AddGoal(map[string]any{"text": "x"}, "system"); err != nil {
			t.Fatal(err)
		}
		e.Run(ctx, task)
		for round := 1; round <= 2; round++ {
			eventually(t, "the worker fails", func() bool { return intentStates(t, task)["blocked"] >= round })
			time.Sleep(500 * time.Millisecond)
			if n, states := asked.Load(), intentStates(t, task); n != int64(2*round) || states["blocked"] != round {
				t.Fatalf("round %d: the planner's model was asked %d times, intents %v", round, n, states)
			}
			task.Notify() // the heartbeat
		}
	})
	t.Run("without one the task ends with its last intent", func(t *testing.T) {
		ctx, e, task := newEngineTask(t, db.TaskCreateOptions{}, down, nil)
		addIntent(t, task)
		e.Run(ctx, task)
		eventually(t, "the task ends", func() bool { return e.m.TaskStatus(task.ID) == "done" })
	})
}

// lastRound is a task of an hour in a server. Its one worker works until released, and its
// planner is at the model, which proves the goal as soon as judge is called.
type lastRound struct {
	s              *Server
	ctx            context.Context
	task           *Task
	goal           int64
	asked          atomic.Int64 // how often the planner's model was asked
	judge, release func()
}

func newLastRound(t *testing.T) *lastRound {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	dir, written, judge, r := t.TempDir(), make(chan struct{}), make(chan struct{}), new(lastRound)
	r.judge, r.release = sync.OnceFunc(func() { close(judge) }), sync.OnceFunc(func() { close(written) })
	ctx, stop := context.WithCancel(context.Background())
	r.ctx, r.s = ctx, New(ctx, m, dir, dir, dir)
	t.Cleanup(func() { r.judge(); r.release(); stop(); r.s.Close() })
	if r.task, err = m.CreateTaskWithOptions("끝나는 작업", "http://lab.local", db.TaskCreateOptions{TimeoutSeconds: 3600}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(r.task.ID, DeleteTaskOptions{}) })
	useAnswers(t, r.s.engine, func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		select {
		case <-written:
			return says("끝")
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
	}, func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if r.asked.Add(1) > 1 {
			return says("기다린다")
		}
		<-judge
		origin, _ := r.task.Store.OriginFactID()
		return calls("prove_goal", map[string]any{"goal_id": r.goal, "evidence_id": origin, "reason": "x"})
	})
	if r.goal, err = r.task.Store.AddGoal(map[string]any{"text": "첫 목표"}, "system"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(r.task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	addIntent(t, r.task)
	r.s.engine.Run(ctx, r.task)
	eventually(t, "the worker works", func() bool { return intentStates(t, r.task)["running"] == 1 })
	r.task.Notify()
	eventually(t, "the planner judges", func() bool { return r.asked.Load() == 1 })
	return r
}

// endingTask is a lastRound whose goal is met in the time for writing down, so that the
// task waits for its worker.
func endingTask(t *testing.T) *lastRound {
	t.Helper()
	r := newLastRound(t)
	r.s.engine.deadline.Store(r.task.ID, time.Now().Add(3*time.Minute).Unix())
	r.judge()
	eventually(t, "the goal is met", func() bool { n, _ := r.task.Store.GetNode(r.goal); return n != nil && n.State == "met" })
	time.Sleep(300 * time.Millisecond) // the round is over, and waits for the worker
	if status, states := r.status(), intentStates(t, r.task); status != "running" || states["running"] != 1 {
		t.Fatalf("the task is %s with %v", status, states)
	}
	return r
}

// timesUp ends the time of the task, which waits for its worker then. end lets the worker
// and the planner come to an end, and the task with them.
func (r *lastRound) timesUp(t *testing.T) (end func()) {
	t.Helper()
	run, settled := new(deadlineRun), make(chan struct{})
	r.s.engine.coordStarted.Store(r.task.ID, run)
	r.s.engine.deadline.Store(r.task.ID, time.Now().Unix())
	go func() { defer close(settled); r.s.engine.settleTask(r.ctx, r.task, run) }()
	eventually(t, "it waits for the worker", func() bool { return r.s.engine.isSettling(r.task.ID) })
	return func() { r.judge(); r.release(); <-settled }
}

// endsWithout says that the task ends once the intent is done: its goal is met and nothing
// that was asked for is left. What the planner had in mind besides is not done any more.
func (r *lastRound) endsWithout(t *testing.T, id int64) {
	t.Helper()
	r.release()
	eventually(t, "it is done", func() bool { return r.intent(t, id) == "done" })
	left := addIntent(t, r.task)
	if ok, err := r.task.Store.ClaimIntent(left, "nobody"); err != nil || !ok { // no worker is to take it before
		t.Fatal(ok, err)
	}
	r.judge()
	eventually(t, "the task ends", func() bool { return r.status() == "done" })
	time.Sleep(300 * time.Millisecond)
	if status := r.status(); status != "done" {
		t.Errorf("the task is %s again, for an intent of its planner", status)
	}
}

// handle calls a handler for the task as the browser does.
func (r *lastRound) handle(t *testing.T, handler http.HandlerFunc, body string, path ...string) {
	t.Helper()
	req, rec := httptest.NewRequest("POST", "/", strings.NewReader(body)), httptest.NewRecorder()
	req.SetPathValue("id", r.task.ID)
	for i := 0; i < len(path); i += 2 {
		req.SetPathValue(path[i], path[i+1])
	}
	if handler(rec, req); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
}

func (r *lastRound) status() string { return r.s.m.TaskStatus(r.task.ID) }

func (r *lastRound) addGoal(t *testing.T) {
	t.Helper()
	r.handle(t, r.s.addGoal, `{"text":"새 목표"}`)
}

// addIntent does what the main agent does when the user asks it for something.
func (r *lastRound) addIntent(t *testing.T) int64 {
	t.Helper()
	id := addIntent(t, r.task)
	r.task.Notify()
	r.s.reviveTask(r.task, id)
	return id
}

func (r *lastRound) intent(t *testing.T, id int64) string {
	t.Helper()
	n, err := r.task.Store.GetNode(id)
	if err != nil || n == nil {
		t.Fatal(n, err)
	}
	return n.State
}

// hasNewTime says that the task runs with its time from the start.
func (r *lastRound) hasNewTime() bool {
	return r.status() == "running" && time.Until(time.Unix(r.s.engine.taskDeadline(r.task), 0)) > 50*time.Minute
}

// TestAddedWhileEnding: what the user adds while a task waits for its last worker is done
// after that, as if it had been added to the finished task.
func TestAddedWhileEnding(t *testing.T) {
	t.Run("nothing", func(t *testing.T) {
		r := endingTask(t)
		r.release()
		eventually(t, "the task ends", func() bool { return r.status() == "done" })
		time.Sleep(300 * time.Millisecond)
		if status := r.status(); status != "done" || r.asked.Load() != 2 {
			t.Errorf("the task is %s, and the model was asked %d times", status, r.asked.Load())
		}
	})
	t.Run("a goal", func(t *testing.T) {
		r := endingTask(t)
		r.addGoal(t)
		r.release()
		eventually(t, "the planner plans for it", func() bool { return r.asked.Load() > 2 && r.hasNewTime() })
	})
	t.Run("an edit of the goal", func(t *testing.T) {
		r := endingTask(t)
		r.handle(t, r.s.editGoal, `{"text":"고친 목표"}`, "gid", strconv.FormatInt(r.goal, 10))
		r.release()
		eventually(t, "the planner plans for it", func() bool { return r.asked.Load() > 2 && r.hasNewTime() })
	})
	t.Run("an intent", func(t *testing.T) {
		r := endingTask(t)
		r.addIntent(t)
		r.release()
		eventually(t, "it is done and the task ends", func() bool { return intentStates(t, r.task)["done"] == 2 && r.status() == "done" })
	})
	// The worker at work is stopped then, for the goal it worked for is met.
	t.Run("an intent in the round that ends the task", func(t *testing.T) {
		r := newLastRound(t)
		started, err := r.task.Store.ListByKind(db.KindIntent, 1)
		if err != nil {
			t.Fatal(err)
		}
		added := addIntent(t, r.task)
		if ok, err := r.task.Store.ClaimIntent(added, "nobody"); err != nil || !ok { // the other workers are not to take it before
			t.Fatal(ok, err)
		}
		r.s.reviveTask(r.task, added)
		r.judge()
		eventually(t, "the worker is stopped", func() bool { n, _ := r.task.Store.GetNode(started[0].ID); return n.State != "running" })
		if n, _ := r.task.Store.GetNode(started[0].ID); n.State != "stopped" || r.status() != "running" {
			t.Errorf("its intent is %s, and the task is %s", n.State, r.status())
		}
	})
	// An idle worker takes it while the planner still decides.
	t.Run("an intent that is taken in the round that ends the task", func(t *testing.T) {
		r := newLastRound(t)
		added := r.addIntent(t)
		eventually(t, "the idle worker takes it", func() bool { return r.intent(t, added) == "running" })
		r.judge()
		eventually(t, "the other worker is stopped", func() bool { return intentStates(t, r.task)["stopped"] == 1 })
		r.release()
		eventually(t, "it is done and the task ends", func() bool { return r.intent(t, added) == "done" && r.status() == "done" })
	})
	t.Run("the planner's own intent", func(t *testing.T) {
		r := newLastRound(t)
		own := addIntent(t, r.task)
		eventually(t, "the idle worker takes it", func() bool { return r.intent(t, own) == "running" })
		r.judge()
		eventually(t, "both are stopped and the task ends", func() bool { return intentStates(t, r.task)["stopped"] == 2 && r.status() == "done" })
	})
	t.Run("a goal after the deadline", func(t *testing.T) {
		r := newLastRound(t)
		end := r.timesUp(t)
		r.addGoal(t)
		end()
		eventually(t, "the task goes on", r.hasNewTime)
	})
	t.Run("an intent that is done before the round ends", func(t *testing.T) {
		r := newLastRound(t)
		r.endsWithout(t, r.addIntent(t))
	})
	// It has had its time, and the planner knew of it.
	t.Run("an intent from before the deadline", func(t *testing.T) {
		r := newLastRound(t)
		id := addIntent(t, r.task)
		if ok, err := r.task.Store.ClaimIntent(id, "nobody"); err != nil || !ok {
			t.Fatal(ok, err)
		}
		r.s.reviveTask(r.task, id)
		end := r.timesUp(t)
		r.goal = -1 // the planner proves nothing
		end()
		time.Sleep(300 * time.Millisecond)
		if status, state := r.status(), r.intent(t, id); status != "timeout" || state != "running" {
			t.Errorf("the task is %s, and the intent %s", status, state)
		}
	})
	// The first goal is not met, and its time is up. The user has asked for nothing more.
	for what, takeBack := range map[string]func(t *testing.T, r *lastRound){
		"a goal": func(t *testing.T, r *lastRound) {
			r.addGoal(t)
			goals, err := r.task.Store.ListByKind(db.KindGoal, 10)
			if err != nil || len(goals) != 2 {
				t.Fatal(goals, err)
			}
			r.handle(t, r.s.deleteGoal, "", "gid", strconv.FormatInt(max(goals[0].ID, goals[1].ID), 10))
		},
		"an intent": func(t *testing.T, r *lastRound) {
			id := r.addIntent(t)
			if _, err := r.s.applyIntentControl(r.ctx, r.task, id, "cancel", "잘못 눌렀음", ""); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(what+" taken back after the deadline", func(t *testing.T) {
			r := newLastRound(t)
			end := r.timesUp(t)
			takeBack(t, r)
			r.goal = -1 // the planner proves nothing
			end()
			time.Sleep(300 * time.Millisecond)
			if status := r.status(); status != "timeout" {
				t.Errorf("the task is %s", status)
			}
		})
	}
}

// TestResumedIntentRuns: an intent the user paused does not keep the task from ending. When
// the user resumes it, or sends its worker a message, it runs, whether the task has ended by
// then or is about to.
func TestResumedIntentRuns(t *testing.T) {
	control := func(t *testing.T, r *lastRound, id int64, action string) {
		t.Helper()
		if _, err := r.s.applyIntentControl(r.ctx, r.task, id, action, "", ""); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("in a finished task", func(t *testing.T) {
		r := newLastRound(t)
		r.judge()
		eventually(t, "the task ends", func() bool { return r.status() == "done" })
		id := r.addIntent(t)
		eventually(t, "the worker works", func() bool { return r.intent(t, id) == "running" })
		control(t, r, id, "pause")
		r.task.Notify()
		eventually(t, "the task ends without it", func() bool { return r.status() == "done" })
		control(t, r, id, "resume")
		r.release()
		eventually(t, "it is done and the task ends", func() bool { return r.intent(t, id) == "done" && r.status() == "done" })
	})
	for how, goOn := range map[string]func(t *testing.T, r *lastRound, id int64){
		"resumed": func(t *testing.T, r *lastRound, id int64) { control(t, r, id, "resume") },
		"by a message": func(t *testing.T, r *lastRound, id int64) {
			if err := r.s.engine.runDetachedIntent(r.ctx, r.task, id, "", "이 경로를 먼저 보라", "이 경로를 먼저 보라"); err != nil {
				t.Fatal(err)
			}
		},
		"rerun": func(t *testing.T, r *lastRound, id int64) {
			if err := r.task.Store.SetIntentState(id, "stopped"); err != nil {
				t.Fatal(err)
			}
			r.handle(t, r.s.rerunIntent, "", "iid", strconv.FormatInt(id, 10))
		},
		"rerun with all that failed": func(t *testing.T, r *lastRound, id int64) {
			if err := r.task.Store.SetIntentState(id, "blocked"); err != nil {
				t.Fatal(err)
			}
			r.handle(t, r.s.rerunBlocked, "")
		},
	} {
		t.Run("in the round that ends the task, "+how, func(t *testing.T) {
			r := newLastRound(t)
			id := addIntent(t, r.task)
			eventually(t, "the worker works", func() bool { return r.intent(t, id) == "running" })
			control(t, r, id, "pause")
			goOn(t, r, id)
			eventually(t, "the worker works again", func() bool { return r.intent(t, id) == "running" })
			r.judge()
			eventually(t, "the other worker is stopped", func() bool { return intentStates(t, r.task)["stopped"] == 1 })
			r.release()
			eventually(t, "it is done and the task ends", func() bool { return r.intent(t, id) == "done" && r.status() == "done" })
		})
		t.Run("done before the round ends, "+how, func(t *testing.T) {
			r := newLastRound(t)
			id := addIntent(t, r.task)
			eventually(t, "the worker works", func() bool { return r.intent(t, id) == "running" })
			control(t, r, id, "pause")
			goOn(t, r, id)
			r.endsWithout(t, id)
		})
	}
}

// TestPauseWhileEnding: a task paused while it waits for its last worker goes on with it
// when it is resumed. With its goals met it does not end as out of time.
func TestPauseWhileEnding(t *testing.T) {
	r := endingTask(t)
	addIntent(t, r.task) // no worker starts it in the time for writing down
	r.s.engine.Pause(r.task.ID, agent.AbortPausedByUser)
	eventually(t, "the worker stops", func() bool { return intentStates(t, r.task)["running"] == 0 })
	time.Sleep(300 * time.Millisecond)
	if status, states := r.status(), intentStates(t, r.task); status != "running" || states["open"] != 2 {
		t.Fatalf("paused, the task is %s with %v", status, states)
	}
	r.release()
	r.s.engine.Resume(r.task)
	eventually(t, "the worker ends", func() bool { return intentStates(t, r.task)["done"] == 1 })
	before, run := r.asked.Load(), new(deadlineRun)
	r.s.engine.coordStarted.Store(r.task.ID, run)
	r.s.engine.deadline.Store(r.task.ID, time.Now().Unix())
	r.s.engine.settleTask(r.ctx, r.task, run)
	if status := r.status(); status != "done" || r.asked.Load() != before {
		t.Errorf("the task is %s, and the model was asked %d times more", status, r.asked.Load()-before)
	}
}

// TestAddedStaysWhenItCannotBeRead: the database may fail just as the task ends. What was
// added is not given up then: its worker puts it back, and the task goes on.
func TestAddedStaysWhenItCannotBeRead(t *testing.T) {
	r := newLastRound(t)
	ending := goalMet{since: time.Now(), added: r.s.engine.addedCount(r.task.ID)}
	added := r.addIntent(t)
	eventually(t, "the idle worker takes it", func() bool { return r.intent(t, added) == "running" })
	var resumed atomic.Int64
	r.s.engine.SetTakeUp(func(*Task) { resumed.Add(1) })
	if err := r.s.m.SetTaskStatus(r.task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	pg := r.s.m.PG()
	if _, err := pg.Exec(`UPDATE exploration_nodes SET created_at='infinity' WHERE id=$1`, added); err != nil {
		t.Fatal(err)
	}
	if n, err := r.task.Store.GetNode(added); err == nil {
		t.Fatal("it can be read: ", n)
	}
	r.s.engine.cancelExec(r.task.ID, ending)
	r.s.engine.goOn(r.task, ending.added)
	state := "running"
	eventually(t, "its worker stops", func() bool {
		if err := pg.QueryRow(`SELECT state FROM exploration_nodes WHERE id=$1`, added).Scan(&state); err != nil {
			t.Fatal(err)
		}
		return state != "running"
	})
	if state != "open" || resumed.Load() != 1 {
		t.Errorf("it is %s, and the task was taken up %d times", state, resumed.Load())
	}
}

// TestGoalEditedInTheRound: a model that read the old text does not prove the new one.
func TestGoalEditedInTheRound(t *testing.T) {
	var goal, asked atomic.Int64
	var store *db.ExplorationStore
	var heard atomic.Value
	ctx, e, task := newEngineTask(t, db.TaskCreateOptions{}, nil, func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		origin, _ := store.OriginFactID()
		proves := map[string]any{"goal_id": goal.Load(), "evidence_id": origin, "reason": "x"}
		switch asked.Add(1) {
		case 1:
			if err := store.UpdateGoalPayload(goal.Load(), "결제 금액을 바꿔 주문하기", ""); err != nil {
				t.Error(err)
			}
			return calls("prove_goal", proves)
		case 2:
			n, _ := store.GetNode(goal.Load())
			raw, _ := json.Marshal(req.Messages[len(req.Messages)-1])
			heard.Store(n.State + " " + string(raw))
			return calls("prove_goal", proves)
		}
		return says("끝")
	})
	store = task.Store
	id, err := store.AddGoal(map[string]any{"text": "관리자 권한 얻기"}, "system")
	if err != nil {
		t.Fatal(err)
	}
	goal.Store(id)
	e.Run(ctx, task)
	eventually(t, "the task ends", func() bool { return e.m.TaskStatus(task.ID) == "done" })
	if got, _ := heard.Load().(string); !strings.HasPrefix(got, "open ") || !strings.Contains(got, "결제 금액을 바꿔 주문하기") {
		t.Errorf("after the first proof the goal is %s", got)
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
	closing, stop := context.WithCancelCause(context.Background())
	defer stop(nil)
	worker := agent.NewWorker(retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		stop(agent.AbortShutdown) // the app ends while the model answers
		<-ctx.Done()
		return llm.Message{}, "", llm.Usage{}, ctx.Err()
	}}, "test", t.TempDir(), nil, 0, 0)
	worker.SetNonStreaming(func() bool { return true })
	e.runIntent(closing, task, "w", worker, intent, "", "")
	if after, err := store.GetNode(id); err != nil || after.State != "open" {
		t.Fatalf("the intent is %s, want open (%v)", after.State, err)
	}
}
