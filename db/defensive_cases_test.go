package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/investigation"
	"github.com/google/uuid"
)

func defensiveDB(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("ARTEX_PG_DSN")
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is required for isolated PostgreSQL integration tests")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}
func defensiveCaseInput(t *testing.T) DefensiveCase {
	t.Helper()
	scope := investigation.Scope{Target: "app.example", Start: time.Now().UTC().Add(-time.Hour), End: time.Now().UTC().Add(-time.Minute)}
	mapping := investigation.DefaultMapping()
	collection, err := investigation.ParseFiles([]investigation.InputFile{{Name: "source.jsonl", Content: fmt.Sprintf(`{"timestamp":%q,"id":"standalone-event","target":"app.example","path":"/login","event_kind":"alert"}`, scope.Start.Add(time.Minute).Format(time.RFC3339Nano))}}, scope, mapping, true, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	return DefensiveCase{Title: "Standalone log case", Question: "이 경보의 근거를 확인하세요.", SourceKind: "file", SourceSnapshot: json.RawMessage(`{"kind":"file","name":"original logs"}`), Scope: scope, Mapping: mapping, Collection: collection}
}
func saveDefensiveCaseForTest(t *testing.T, d *DB) *DefensiveCase {
	t.Helper()
	c, err := d.SaveDefensiveCase(t.Context(), defensiveCaseInput(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM defensive_cases WHERE id=$1`, c.ID) })
	return c
}
func TestDefensiveCaseNoFindingIndependentSnapshot(t *testing.T) {
	d := defensiveDB(t)
	var before, after int
	if err := d.QueryRow(`SELECT count(*) FROM findings`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	in := defensiveCaseInput(t)
	in.Analysis.Summary = "client verdict must not be trusted"
	c, err := d.SaveDefensiveCase(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM defensive_cases WHERE id=$1`, c.ID) })
	if err = d.QueryRow(`SELECT count(*) FROM findings`).Scan(&after); err != nil || before != after {
		t.Fatal("created a synthesized finding", err)
	}
	if c.FindingID != 0 || c.FindingSnapshot != nil || c.Plan.Family != "defensive" || c.Analysis.ObservedCount != 1 || c.Analysis.Summary == in.Analysis.Summary {
		t.Fatalf("case %+v", c)
	}
	restored, err := d.GetDefensiveCase(t.Context(), c.ID)
	if err != nil || restored.Collection.Files[0].Content != in.Collection.Files[0].Content {
		t.Fatal("original evidence changed", err)
	}
	list, err := d.ListDefensiveCases(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "standalone-event") || strings.Contains(string(raw), "finding_snapshot") {
		t.Fatal("list leaked original evidence")
	}
	if _, err = d.GetDefensiveCase(t.Context(), c.ID+99999999); !errors.Is(err, ErrDefensiveCaseNotFound) {
		t.Fatal("missing case accepted", err)
	}
}
func TestDefensiveCaseDeleteBlocksActiveRunAndCascadesStoppedRuns(t *testing.T) {
	d := defensiveDB(t)
	c := saveDefensiveCaseForTest(t, d)
	run, created, err := d.CreateDefensiveCaseRun(t.Context(), c.ID, json.RawMessage(`{}`))
	if err != nil || !created {
		t.Fatal("create run", err)
	}
	if err = d.DeleteDefensiveCase(t.Context(), c.ID); !errors.Is(err, ErrDefensiveCaseActive) {
		t.Fatal("active case was deleted", err)
	}
	if _, err = d.GetDefensiveCase(t.Context(), c.ID); err != nil {
		t.Fatal("active case lost", err)
	}
	if _, err = d.CancelDefensiveCaseRun(t.Context(), c.ID, run.ID); err != nil {
		t.Fatal("cancel run", err)
	}
	if err = d.DeleteDefensiveCase(t.Context(), c.ID); err != nil {
		t.Fatal("delete stopped case", err)
	}
	if _, err = d.GetDefensiveCase(t.Context(), c.ID); !errors.Is(err, ErrDefensiveCaseNotFound) {
		t.Fatal("deleted case remained", err)
	}
	if _, err = d.GetDefensiveCaseRun(t.Context(), c.ID, run.ID); !errors.Is(err, ErrDefensiveCaseRunNotFound) {
		t.Fatal("case-owned run remained", err)
	}
	if err = d.DeleteDefensiveCase(t.Context(), c.ID); !errors.Is(err, ErrDefensiveCaseNotFound) {
		t.Fatal("repeated deletion was accepted", err)
	}
}
func TestDefensiveCaseOptionalFindingSurvivesDelete(t *testing.T) {
	d, id := purpleDB(t)
	overview, err := d.GetInvestigationOverview(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	in := defensiveCaseInput(t)
	in.FindingID = id
	in.EvidenceVersion = overview.EvidenceVersion
	in.SourceFingerprint = overview.SourceFingerprint
	c, err := d.SaveDefensiveCase(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM defensive_cases WHERE id=$1`, c.ID) })
	if c.FindingSnapshot == nil || c.FindingSnapshot.Evidence != "source evidence" {
		t.Fatal("optional finding snapshot missing")
	}
	if _, err = d.Exec(`UPDATE findings SET evidence='changed after snapshot' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err = d.SaveDefensiveCase(t.Context(), in); !errors.Is(err, ErrDefenseConflict) {
		t.Fatal("stale finding snapshot accepted", err)
	}
	if _, err = d.DeleteFinding(id); err != nil {
		t.Fatal(err)
	}
	restored, err := d.GetDefensiveCase(t.Context(), c.ID)
	if err != nil || restored.FindingSnapshot == nil || restored.FindingSnapshot.Evidence != "source evidence" {
		t.Fatal("case depended on finding lifecycle", err)
	}
	if _, created, err := d.CreateDefensiveCaseRun(t.Context(), c.ID, json.RawMessage(`{}`)); err != nil || !created {
		t.Fatal("snapshot cannot be investigated after finding removal", err)
	}
}
func TestDefensiveCaseRunConcurrentCancelRecoveryAndUsage(t *testing.T) {
	d := defensiveDB(t)
	c := saveDefensiveCaseForTest(t, d)
	const count = 6
	var wg sync.WaitGroup
	results := make(chan *DefensiveCaseRun, count)
	errs := make(chan error, count)
	for range count {
		wg.Go(func() {
			run, _, err := d.CreateDefensiveCaseRun(t.Context(), c.ID, json.RawMessage(`{"source_kind":"file"}`))
			if err != nil {
				errs <- err
			} else {
				results <- run
			}
		})
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var id int64
	for run := range results {
		if id == 0 {
			id = run.ID
		}
		if run.ID != id {
			t.Fatal("duplicate queued work")
		}
	}
	started, err := d.StartDefensiveCaseRun(t.Context(), id)
	if err != nil || !started {
		t.Fatal(err)
	}
	usage := InvestigationRunUsage{ModelCalls: 2, Queries: 1, Rounds: 1, InputTokens: 30}
	if _, err = d.AppendDefensiveCaseRunEvent(t.Context(), id, "evidence", json.RawMessage(`{"ref":"kept-evidence"}`), usage); err != nil {
		t.Fatal(err)
	}
	if _, err = d.AppendDefensiveCaseRunEvent(t.Context(), id, "bad", json.RawMessage(`{}`), InvestigationRunUsage{}); !errors.Is(err, ErrDefenseInvalid) {
		t.Fatal("budget counters erased", err)
	}
	cancelled, err := d.CancelDefensiveCaseRun(t.Context(), c.ID, id)
	if err != nil || cancelled.Status != "cancelled" || len(cancelled.Events) != 1 {
		t.Fatal("cancel evidence lost", err)
	}
	if changed, err := d.FinishDefensiveCaseRun(t.Context(), id, "completed", json.RawMessage(`{"summary":"late"}`), "", usage); err != nil || changed {
		t.Fatal("late worker overwrote cancellation", err)
	}
	fresh, created, err := d.CreateDefensiveCaseRun(t.Context(), c.ID, json.RawMessage(`{}`))
	if err != nil || !created || fresh.ID == id {
		t.Fatal("new run after stop failed", err)
	}
	if _, err = d.RecoverDefensiveCaseRuns(t.Context()); err != nil {
		t.Fatal(err)
	}
	interrupted, err := d.GetDefensiveCaseRun(t.Context(), c.ID, fresh.ID)
	if err != nil || interrupted.Status != "interrupted" {
		t.Fatal("restart recovery failed", err)
	}
	if _, err = d.GetDefensiveCaseRun(t.Context(), c.ID+1, id); !errors.Is(err, ErrDefensiveCaseRunNotFound) {
		t.Fatal("cross-case run exposed", err)
	}
}

func TestDefensiveCaseRegisteredVerificationWindowsAcrossFindings(t *testing.T) {
	d, id := purpleDB(t)
	if _, err := d.SaveDefensePlan(t.Context(), id, purplePlan()); err != nil {
		t.Fatal(err)
	}
	execution := completeDefenseExecutionFixture(t, d, createDefenseExecutionFixture(t, d, id, fileExecutionInput(t, d, id)))
	scope := defensiveCaseInput(t).Scope
	runs, err := d.KnownVerifications(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, run := range runs {
		if run.ID == execution.CorrelationID {
			found = true
			if !run.Start.Equal(execution.Retest.StartedAt.Add(-30*time.Second)) || !run.End.Equal(execution.Retest.FinishedAt.Add(time.Minute)) {
				t.Fatal("registered execution window lost")
			}
		}
	}
	if !found {
		t.Fatal("standalone case omitted another finding's verification")
	}
	// Archived/deleted conversations cannot remove an already recorded test window.
	if _, err = d.Exec(`DELETE FROM finding_retests WHERE id=$1`, execution.RetestID); err != nil {
		t.Fatal(err)
	}
	cached, err := d.KnownVerifications(t.Context(), scope)
	if err != nil || len(cached) != len(runs) {
		t.Fatal("cached verification snapshot lost", err)
	}
	scope.Start = time.Now().UTC().Add(-24 * time.Hour)
	scope.End = scope.Start.Add(time.Minute)
	outside, err := d.KnownVerifications(t.Context(), scope)
	if err != nil {
		t.Fatal(err)
	}
	for _, run := range outside {
		if run.ID == execution.CorrelationID {
			t.Fatal("unrelated execution window leaked into known markers")
		}
	}
}

func TestSIEMVerificationRuns(t *testing.T) {
	d, id := purpleDB(t)
	if _, err := d.SaveDefensePlan(t.Context(), id, purplePlan()); err != nil {
		t.Fatal(err)
	}
	execution := createDefenseExecutionFixture(t, d, id, fileExecutionInput(t, d, id))
	find := func(start, end time.Time) *InvestigationVerification {
		t.Helper()
		runs, err := d.SIEMVerificationRuns(t.Context(), start, end, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, run := range runs {
			if run.ID == execution.CorrelationID {
				return &run
			}
		}
		return nil
	}
	now := time.Now().UTC()
	// Not started yet: nothing has been sent under its ID.
	if find(now.Add(-time.Hour), now.Add(time.Minute)) != nil {
		t.Fatal("a run that has not started vouches for its ID")
	}
	// Running: its window stays open until now, as its requests arrive.
	if started, err := d.StartFindingRetest(t.Context(), execution.RetestID); err != nil || !started {
		t.Fatal("start retest", started, err)
	}
	run := find(now.Add(-time.Hour), time.Now().UTC())
	if run == nil || run.Start.After(time.Now()) || run.End.Before(time.Now().Add(50*time.Second)) {
		t.Fatalf("running window = %+v", run)
	}
	// Finished: the same window the investigations use.
	execution = completeDefenseExecutionFixture(t, d, execution)
	run = find(time.Now().UTC().Add(-time.Hour), time.Now().UTC())
	if run == nil || !run.Start.Equal(execution.Retest.StartedAt.Add(-30*time.Second)) || !run.End.Equal(execution.Retest.FinishedAt.Add(time.Minute)) {
		t.Fatalf("finished window = %+v", run)
	}
	// A period before the run, or one that ended before it began, does not see it.
	if find(now.Add(-48*time.Hour), now.Add(-24*time.Hour)) != nil {
		t.Fatal("a run outside the period was listed")
	}
	if runs, err := d.SIEMVerificationRuns(t.Context(), now.Add(-time.Hour), time.Now().UTC(), 1); err != nil || len(runs) > 1 {
		t.Fatal("limit not applied", len(runs), err)
	}
}

// TestSIEMVerificationRunsIncludesDiagnosisWindow pins that an ordinary task's
// run window is a verification run too: once the task has had its first run (so a
// verification_id is minted) its window appears in SIEMVerificationRuns with that
// id, and a task that never ran does not appear.
func TestSIEMVerificationRunsIncludesDiagnosisWindow(t *testing.T) {
	d := defensiveDB(t)
	ran, err := d.CreateTask("siem diagnosis window", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(ran.ID) })
	notRun, err := d.CreateTask("siem never ran", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(notRun.ID) })

	if _, err := d.StampFirstRun(ran.ID, 0); err != nil {
		t.Fatal(err)
	}
	verID, err := d.TaskVerificationID(ran.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uuid.Parse(verID); err != nil {
		t.Fatalf("first run must mint a UUID verification id, got %q (%v)", verID, err)
	}
	if other, _ := d.TaskVerificationID(notRun.ID); other != "" {
		t.Fatalf("a task that never ran must have no verification id, got %q", other)
	}

	now := time.Now().UTC()
	runs, err := d.SIEMVerificationRuns(t.Context(), now.Add(-time.Hour), now.Add(time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	var found *InvestigationVerification
	for i := range runs {
		if runs[i].ID == verID {
			found = &runs[i]
		}
		if runs[i].ID == "" {
			t.Fatalf("run with empty id: %+v", runs[i])
		}
	}
	if found == nil {
		t.Fatalf("diagnosis window for the ran task (%s) must be listed, got %d runs", verID, len(runs))
	}
	if !found.Start.Before(now) || !found.End.After(now) {
		t.Fatalf("diagnosis window must cover now: start=%s end=%s now=%s", found.Start, found.End, now)
	}
}

// A task that is taken up again days after its first run is still ARTEX's, and so are the
// requests of its first run. One that has done nothing for hours vouches for nothing new.
func TestSIEMVerificationRunsOfALongTask(t *testing.T) {
	d := defensiveDB(t)
	now := time.Now().UTC()
	task := func(lastActive time.Duration) string {
		created, err := d.CreateTask("siem long task", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.DeleteTask(created.ID) })
		if _, err := d.StampFirstRun(created.ID, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`UPDATE tasks SET first_run_at=$2 WHERE id=$1`, created.ID, now.Add(-48*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO activity(exploration_id,worker,kind,created_at) VALUES($1,'work#1','text',$2)`, created.ExplorationID, now.Add(-lastActive)); err != nil {
			t.Fatal(err)
		}
		id, err := d.TaskVerificationID(created.ID)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	active, stuck := task(time.Minute), task(24*time.Hour)
	covers := func(at time.Time) map[string]bool {
		runs, err := d.SIEMVerificationRuns(t.Context(), at, at, 1000)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, run := range runs {
			out[run.ID] = true
		}
		return out
	}
	if got := covers(now); !got[active] || got[stuck] {
		t.Errorf("now: active %v, stuck %v", got[active], got[stuck])
	}
	if got := covers(now.Add(-47 * time.Hour)); !got[active] || !got[stuck] {
		t.Errorf("first run: active %v, stuck %v", got[active], got[stuck])
	}
}

// Archiving a finished diagnosis must not turn its requests into attacks.
func TestSIEMVerificationRunsOfAnArchivedTask(t *testing.T) {
	d, _ := purpleDB(t)
	if err := errors.Join(d.EnsureLLMRecordsTable(), d.EnsureLLMUsageTable()); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTask("siem archived task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id = $1`, task.ID)
		_ = d.DeleteTask(task.ID)
	})
	if _, err := d.StampFirstRun(task.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	id, err := d.TaskVerificationID(task.ID)
	if err != nil || id == "" {
		t.Fatal(id, err)
	}
	listed := func(when string) {
		t.Helper()
		now := time.Now()
		runs, err := d.SIEMVerificationRuns(t.Context(), now, now, 1000)
		if err != nil || !slices.ContainsFunc(runs, func(run InvestigationVerification) bool { return run.ID == id }) {
			t.Fatalf("%s: the run is not listed (%v)", when, err)
		}
	}
	listed("done")
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE task_archives SET state = $2 WHERE id = $1`, archive.ID, Archiving); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/not-used.tar.zst", "sum", 1, 1); err != nil {
		t.Fatal(err)
	}
	listed("archived")
	if _, err := d.Exec(`UPDATE task_archives SET state = $2 WHERE id = $1`, archive.ID, Restoring); err != nil {
		t.Fatal(err)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	listed("restored")
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	listed("deleted")
}

// A diagnosis that did not finish leaves the time it was active, and one that never ran is deleted all the same.
// Deleting a finding takes its defense checks along, and leaves theirs.
func TestVerificationRunsOutliveWhatIsDeleted(t *testing.T) {
	d, finding := purpleDB(t)
	now := time.Now().UTC()
	window := func(id string) *InvestigationVerification {
		t.Helper()
		runs, err := d.KnownVerifications(t.Context(), investigation.Scope{Start: now.Add(-72 * time.Hour), End: now})
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(runs, func(run InvestigationVerification) bool { return run.ID == id }); i >= 0 {
			return &runs[i]
		}
		return nil
	}
	near := func(a, b time.Time) bool { return a.Sub(b).Abs() < time.Second }

	task, err := d.CreateTask("deleted while unfinished", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.StampFirstRun(task.ID, 0); err != nil {
		t.Fatal(err)
	}
	id, err := d.TaskVerificationID(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET first_run_at=$2 WHERE id=$1`, task.ID, now.Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO activity(exploration_id,worker,kind,created_at) VALUES($1,'work#1','text',$2)`, task.ExplorationID, now.Add(-24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	before := window(id)
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	after := window(id)
	if before == nil || after == nil || !near(after.Start, before.Start) || !near(after.End, before.End) || !near(after.End, now.Add(-18*time.Hour+time.Minute)) {
		t.Fatalf("unfinished task: %+v, then %+v", before, after)
	}

	if _, err := d.SaveDefensePlan(t.Context(), finding, purplePlan()); err != nil {
		t.Fatal(err)
	}
	execution := completeDefenseExecutionFixture(t, d, createDefenseExecutionFixture(t, d, finding, fileExecutionInput(t, d, finding)))
	before = window(execution.CorrelationID)
	if _, err := d.Exec(`DELETE FROM findings WHERE id=$1`, finding); err != nil {
		t.Fatal(err)
	}
	after = window(execution.CorrelationID)
	if before == nil || after == nil || !near(after.Start, before.Start) || !near(after.End, before.End) {
		t.Fatalf("defense check: %+v, then %+v", before, after)
	}

	never, err := d.CreateTask("deleted before it ran", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteTask(never.ID); err != nil {
		t.Fatal(err)
	}
	var left bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1)`, never.ID).Scan(&left); err != nil || left {
		t.Fatal("a task that never ran was not deleted", err)
	}
}
