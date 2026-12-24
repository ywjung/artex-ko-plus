package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
	"github.com/Autumn-27/norma/llm"
)

// A finished run gets its verdict without anyone pressing the button, but not before a
// detector had time to report: a detection that is only late must not become a miss.
func TestFinishedDefenseRunIsCollectedByItself(t *testing.T) {
	s, fid, _ := purpleAPIFixture(t)
	var calls atomic.Int32
	var fail, warn atomic.Bool
	var at time.Time
	var ran, unreadable sync.Map // by verification ID: when it ran, and whose logs cannot be read
	remote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		correlation := regexp.MustCompile(`[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}`).FindString(r.FormValue("search"))
		if _, broken := unreadable.Load(correlation); broken || fail.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		when, _ := ran.Load(correlation)
		row := map[string]any{"preview": false, "lastrow": true, "result": map[string]any{"_time": when.(time.Time).Format(time.RFC3339Nano), "verification_id": correlation, "action": "allowed", "_cd": "evidence-1"}}
		if warn.Load() {
			row["messages"] = []map[string]any{{"type": "WARN", "text": "a peer did not answer"}}
		}
		_ = json.NewEncoder(w).Encode(row)
	}))
	defer remote.Close()
	sum := sha256.Sum256(remote.Certificate().Raw)
	in, source := executionAPISource(t, s, fid, securitysource.Config{BaseURL: remote.URL, Index: "main", AuditSourcetype: "audit", AlertSourcetype: "alert", CorrelationField: "verification_id", ActionField: "action", TLSFingerprint: hex.EncodeToString(sum[:])})
	run := func(status string, ended time.Duration) *db.DefenseExecution {
		t.Helper()
		retest, _, execution, _, err := s.m.pg.CreateFindingRetestWithDefense(t.Context(), fid, "", in)
		if err != nil {
			t.Fatal(err)
		}
		at = time.Now().UTC().Add(-ended - 5*time.Second)
		ran.Store(execution.CorrelationID, at)
		if _, err := s.m.pg.Exec(`UPDATE finding_retests SET status=$4,started_at=$2,finished_at=$3 WHERE id=$1`, retest.ID, at.Add(-5*time.Second), at.Add(5*time.Second), status); err != nil {
			t.Fatal(err)
		}
		return execution
	}
	assessments := func(e *db.DefenseExecution) []*db.DefenseAssessment {
		t.Helper()
		got, err := s.m.pg.GetDefenseExecution(t.Context(), fid, e.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got.Assessments
	}
	state := func(e *db.DefenseExecution) (*db.DefenseExecution, *db.DefenseCollection) {
		t.Helper()
		got, err := s.m.pg.GetDefenseExecution(t.Context(), fid, e.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got, defenseCollection(got, time.Now())
	}
	waited := func(e *db.DefenseExecution) { // its next try has come
		t.Helper()
		if _, err := s.m.pg.Exec(`UPDATE finding_defense_executions SET collect_next=now() WHERE id=$1`, e.ID); err != nil {
			t.Fatal(err)
		}
	}

	early := run("completed", 2*time.Minute)
	s.collectDueDefenseRuns(t.Context())
	if n := calls.Load(); n != 0 || len(assessments(early)) != 0 {
		t.Fatalf("asked %d times two minutes after the run", n)
	}
	if _, c := state(early); c == nil || c.State != "waiting" || c.Provisional {
		t.Errorf("before it is due: %+v", c)
	}
	stopped := run("stopped", 5*time.Minute)
	s.collectDueDefenseRuns(t.Context())
	if _, c := state(stopped); len(assessments(stopped)) != 0 || c != nil {
		t.Fatalf("a run the user stopped was judged, or is said to be: %+v", c)
	}

	due := run("completed", 5*time.Minute)
	s.collectDueDefenseRuns(t.Context())
	got := assessments(due)
	if len(got) != 1 || got[0].Detection != "detected" || got[0].Prevention != "not_blocked" || !got[0].Evidence.Complete {
		t.Fatalf("assessments %+v", got)
	}
	before := calls.Load()
	s.collectDueDefenseRuns(t.Context())
	if _, c := state(due); calls.Load() != before || c != nil {
		t.Errorf("a judged run was asked again, or is said to be: %+v", c)
	}

	// Read by hand too early, it is judged again once everything had time to arrive. What
	// counts is when the logs were read: storing the verdict can take past that time.
	hasty := run("completed", 5*time.Minute)
	if _, err := s.collectDefenseEvidence(t.Context(), s.m.pg, fid, hasty.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE finding_defense_assessments SET evidence=jsonb_set(evidence,'{collected_at}',to_jsonb($2::text)) WHERE execution_id=$1`, hasty.ID, at.Add(2*time.Minute).Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, c := state(hasty); c == nil || c.State != "waiting" || !c.Provisional {
		t.Errorf("an early verdict passes for final: %+v", c)
	}
	// A reading that supports no verdict does not take away one that was found.
	warn.Store(true)
	s.collectDueDefenseRuns(t.Context())
	if e, c := state(hasty); len(e.Assessments) != 1 || e.Assessments[0].Detection != "detected" || c == nil || c.State != "retrying" || !c.Provisional || !strings.Contains(c.Error, "앞선 판정을 유지합니다 (Splunk가 검색 경고를") {
		t.Errorf("a cut search over a verdict: %+v %+v", e.Assessments, c)
	}
	warn.Store(false)
	waited(hasty)
	s.collectDueDefenseRuns(t.Context())
	s.collectDueDefenseRuns(t.Context())
	if _, c := state(hasty); len(assessments(hasty)) != 2 || c != nil {
		t.Errorf("%d verdicts, %+v", len(assessments(hasty)), c)
	}
	// Where there is none to lose, it is stored: the user reads in it what is missing.
	warn.Store(true)
	cut := run("completed", 5*time.Minute)
	s.collectDueDefenseRuns(t.Context())
	if e, c := state(cut); len(e.Assessments) != 1 || e.Assessments[0].Detection != "inconclusive" || c != nil {
		t.Errorf("a cut search alone: %+v %+v", e.Assessments, c)
	}
	warn.Store(false)

	// The logs of one run cannot be read, such as for their size. Its connection is asked
	// no more in that pass, and in the next one the other runs get their verdicts.
	broken, fine := run("completed", 5*time.Minute), run("completed", 5*time.Minute)
	unreadable.Store(broken.CorrelationID, true)
	s.collectDueDefenseRuns(t.Context())
	if e, c := state(fine); len(e.Assessments) != 0 || c == nil || c.State != "waiting" || c.Tries != 0 {
		t.Errorf("charged with the failure of another run: %+v", c)
	}
	s.collectDueDefenseRuns(t.Context())
	if _, c := state(broken); len(assessments(fine)) != 1 || c == nil || c.State != "retrying" || c.Tries != 1 {
		t.Errorf("one run keeps the others from their verdicts: %+v", c)
	}
	unreadable.Clear()
	waited(broken)
	s.collectDueDefenseRuns(t.Context())
	if len(assessments(broken)) != 1 {
		t.Error("no verdict once its logs can be read")
	}

	// A source that is down is asked once per pass, and for each run later each time.
	fail.Store(true)
	down, other := run("completed", 5*time.Minute), run("completed", 5*time.Minute)
	before = calls.Load()
	for want, wait := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute} {
		for pass := 1; pass <= 3; pass++ { // the last one finds none due
			s.collectDueDefenseRuns(t.Context())
			if n := int(calls.Load() - before); n != 2*want+min(pass, 2) {
				t.Fatalf("failure %d, pass %d: asked %d times", want+1, pass, n)
			}
		}
		for _, e := range []*db.DefenseExecution{down, other} {
			_, c := state(e)
			if c == nil || c.State != "retrying" || c.Tries != want+1 || c.Error == "" || c.Provisional {
				t.Fatalf("while the source is down: %+v", c)
			}
			if left := time.Until(c.Next); left > wait || left < wait-20*time.Second {
				t.Errorf("failure %d: next in %s, want %s", want+1, left, wait)
			}
			waited(e)
		}
	}
	// Nothing of that is kept in memory: whoever looks next goes on where it stopped.
	fail.Store(false)
	if _, err := s.m.pg.Exec(`UPDATE finding_defense_executions SET collect_next=now()+interval '1 hour' WHERE id=$1`, other.ID); err != nil {
		t.Fatal(err)
	}
	s.collectDueDefenseRuns(t.Context())
	if e, c := state(down); len(e.Assessments) != 1 || e.Assessments[0].Detection != "detected" || c != nil || e.CollectTries != 0 || e.CollectError != "" {
		t.Errorf("after the source came back: %+v %+v", e, c)
	}
	if len(assessments(other)) != 0 {
		t.Error("asked before its time")
	}

	// After six hours it is over, and the user is told so.
	old := run("completed", 5*time.Minute)
	if e, _ := state(old); e != nil {
		if c := defenseCollection(e, time.Now().Add(defenseCollectMaxAge)); c == nil || c.State != "expired" {
			t.Errorf("six hours later: %+v", c)
		}
		if _, err := s.m.pg.Exec(`DELETE FROM finding_defense_executions WHERE id=$1`, old.ID); err != nil {
			t.Fatal(err)
		}
	}

	// A run someone is reading is left to them.
	busy := run("completed", 5*time.Minute)
	unlock, err := lockDefenseRun(busy.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.collectDueDefenseRuns(t.Context())
	if e, _ := state(busy); len(e.Assessments) != 0 || e.CollectTries != 0 {
		t.Errorf("read twice at once: %+v", e)
	}
	if _, err := s.collectDefenseEvidence(t.Context(), s.m.pg, fid, busy.ID); err == nil {
		t.Error("two reads of one run at once")
	}
	unlock()

	// Credentials that cannot be read now may be readable once the key is put right.
	key := s.jwtKey
	s.jwtKey = []byte("another-test-only-signing-key-32-bytes")
	locked := run("completed", 5*time.Minute)
	s.collectDueDefenseRuns(t.Context())
	if _, c := state(locked); c == nil || c.State != "retrying" || !strings.Contains(c.Error, "인증 정보") {
		t.Errorf("credentials that cannot be read: %+v", c)
	}
	s.jwtKey = key
	waited(locked)
	s.collectDueDefenseRuns(t.Context())
	if len(assessments(locked)) != 1 {
		t.Error("no verdict once the credentials can be read")
	}

	// Two connections take turns, however long the runs of one of them have waited.
	busy = run("completed", 20*time.Minute)
	next := run("completed", 15*time.Minute)
	another, err := s.m.pg.SaveSecuritySource(t.Context(), 0, 0, "another SIEM connector", source.Config, true, []byte("placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM security_sources WHERE id=$1`, another.ID) })
	in.SourceID = another.ID
	late := run("completed", 5*time.Minute)
	turns, err := s.m.pg.DueDefenseExecutions(t.Context(), defenseCollectMaxAge, 0)
	if err != nil || len(turns) != 3 || turns[0].ID != busy.ID || turns[1].ID != late.ID || turns[2].ID != next.ID {
		t.Errorf("order %+v (runs %d, %d and %d): %v", turns, busy.ID, next.ID, late.ID, err)
	}

	// A changed connection cannot start to fit again, and does not stay in the way.
	if _, err := s.m.pg.SaveSecuritySource(t.Context(), source.ID, source.Revision, "changed", source.Config, true, nil); err != nil {
		t.Fatal(err)
	}
	s.collectDueDefenseRuns(t.Context())
	if e, c := state(busy); c == nil || c.State != "stopped" || !strings.Contains(c.Error, "변경") || len(e.Assessments) != 0 {
		t.Errorf("a changed source: %+v", c)
	}
	waited(busy)
	if left, err := s.m.pg.DueDefenseExecutions(t.Context(), defenseCollectMaxAge, busy.ID); err != nil || len(left) != 0 {
		t.Errorf("still on the list: %+v %v", left, err)
	}
}

func TestDefenseBatchStartsEveryChosenFinding(t *testing.T) {
	s, planned := newRetestServer(t)
	s.jwtKey = []byte("purple-test-only-signing-key-32-bytes")
	unplanned, err := s.m.pg.AddFinding(0, 0, "SQL_INJECTION", "계획 없는 취약점", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, unplanned)
		_, _ = s.m.pg.DeleteFinding(unplanned)
	}()
	cfg := securitysource.Config{BaseURL: "https://siem.invalid", Index: "main", AuditSourcetype: "audit", AlertSourcetype: "alert", CorrelationField: "verification_id", ActionField: "action"}
	_, source := executionAPISource(t, s, planned, cfg)
	turn := make(chan struct{})
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		select {
		case <-turn:
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("끝")}}, "end_turn", llm.Usage{}, nil
	}})
	batch := func(body string) *httptest.ResponseRecorder {
		return retestRequest(s.startDefenseExecutions, "POST", 0, body)
	}
	for _, body := range []string{`{"ids":[],"source_id":"1"}`, `{`, fmt.Sprintf(`{"ids":[%d],"source_id":"999999999"}`, planned)} {
		if w := batch(body); w.Code != 400 {
			t.Errorf("%s answered %d %s", body, w.Code, w.Body)
		}
	}
	state, err := s.m.pg.GetFindingDefense(t.Context(), unplanned)
	if err != nil || state.Plan != nil {
		t.Fatalf("a refused batch left a plan: %+v %v", state, err)
	}
	body := fmt.Sprintf(`{"ids":[%d,%d,%d,999999999],"source_id":"%d"}`, planned, unplanned, planned, source.ID)
	if w := batch(body); w.Code != 202 || strings.TrimSpace(w.Body.String()) != `{"missing":1,"skipped":0,"started":2}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := batch(body); w.Code != 202 || !strings.Contains(w.Body.String(), `"skipped":2`) {
		t.Errorf("running findings were started twice: %s", w.Body)
	}
	for _, id := range []int64{planned, unplanned} {
		runs, err := s.m.pg.ListDefenseExecutions(t.Context(), id)
		if err != nil || len(runs) != 1 || runs[0].SourceID != source.ID || runs[0].State != "current" {
			t.Errorf("runs of %d: %+v %v", id, runs, err)
		}
	}
	state, err = s.m.pg.GetFindingDefense(t.Context(), unplanned)
	if err != nil || state.Plan == nil || state.Plan.Hypothesis != state.SuggestedHypothesis || state.Plan.Revision != 1 {
		t.Errorf("the plan of a finding without one: %+v %v", state.Plan, err)
	}
	if state, err = s.m.pg.GetFindingDefense(t.Context(), planned); err != nil || state.Plan.Revision != 1 || !strings.HasPrefix(state.Plan.Hypothesis, "Original ARTEX") {
		t.Errorf("the plan the user wrote changed: %+v %v", state.Plan, err)
	}
	close(turn)
	waitRetestIdle(t, s)
}

// A finding with an interval is verified when its time comes, and says why when it cannot.
func TestScheduledDefenseRuns(t *testing.T) {
	s, fid := newRetestServer(t)
	s.jwtKey = []byte("purple-test-only-signing-key-32-bytes")
	_, source := executionAPISource(t, s, fid, securitysource.Config{BaseURL: "https://siem.invalid", Index: "main", AuditSourcetype: "audit", AlertSourcetype: "alert", CorrelationField: "verification_id", ActionField: "action"})
	turn := make(chan struct{})
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		select {
		case <-turn:
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("끝")}}, "end_turn", llm.Usage{}, nil
	}})
	put := func(body string) *httptest.ResponseRecorder {
		return retestRequest(s.putDefenseSchedule, "PUT", fid, body)
	}
	for _, body := range []string{`{"every_days":30,"source_id":"999999999"}`, fmt.Sprintf(`{"every_days":3,"source_id":"%d"}`, source.ID), `{`} {
		if w := put(body); w.Code != 400 {
			t.Errorf("%s answered %d %s", body, w.Code, w.Body)
		}
	}
	if w := put(fmt.Sprintf(`{"every_days":7,"source_id":"%d"}`, source.ID)); w.Code != 200 || !strings.Contains(w.Body.String(), `"every_days":7`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	runs := func() int {
		t.Helper()
		list, err := s.m.pg.ListDefenseExecutions(t.Context(), fid)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	schedule := func() *db.DefenseSchedule {
		t.Helper()
		out, err := s.m.pg.GetFindingDefense(t.Context(), fid)
		if err != nil || out.Schedule == nil {
			t.Fatal(out, err)
		}
		return out.Schedule
	}
	pass := func() *db.DefenseSchedule { // its time has come
		t.Helper()
		if _, err := s.m.pg.Exec(`UPDATE finding_defense_schedules SET next_at=now() WHERE finding_id=$1`, fid); err != nil {
			t.Fatal(err)
		}
		s.startScheduledDefenseRuns(t.Context())
		return schedule()
	}
	before := runs()
	s.startScheduledDefenseRuns(t.Context())
	if runs() != before {
		t.Fatal("started before its time")
	}
	if got := pass(); runs() != before+1 || got.Note != "" || time.Until(got.NextAt) < 6*24*time.Hour {
		t.Fatalf("%d runs, %+v", runs()-before, got)
	}
	// While that one runs, the next waits an hour. With the connection off it waits a day.
	if got := pass(); runs() != before+1 || !strings.Contains(got.Note, "진행 중") || time.Until(got.NextAt) > time.Hour {
		t.Errorf("over a running one: %d runs, %+v", runs()-before, got)
	}
	close(turn)
	waitRetestIdle(t, s)
	if _, err := s.m.pg.SaveSecuritySource(t.Context(), source.ID, source.Revision, source.Name, source.Config, false, nil); err != nil {
		t.Fatal(err)
	}
	if got := pass(); runs() != before+1 || !strings.Contains(got.Note, "로그 연결") || time.Until(got.NextAt) < 23*time.Hour {
		t.Errorf("without its connection: %d runs, %+v", runs()-before, got)
	}
	if w := put(`{"every_days":0,"source_id":"0"}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"schedule":null`) {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
