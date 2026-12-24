package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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
	var fail atomic.Bool
	var correlation string
	var at time.Time
	remote := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if fail.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"preview": false, "lastrow": true, "result": map[string]any{"_time": at.Format(time.RFC3339Nano), "verification_id": correlation, "action": "allowed", "_cd": "evidence-1"}})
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
		correlation = execution.CorrelationID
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
	tries := map[int64]int{}

	early := run("completed", 2*time.Minute)
	s.collectDueDefenseRuns(t.Context(), tries)
	if n := calls.Load(); n != 0 || len(assessments(early)) != 0 {
		t.Fatalf("asked %d times two minutes after the run", n)
	}
	stopped := run("stopped", 5*time.Minute)
	s.collectDueDefenseRuns(t.Context(), tries)
	if len(assessments(stopped)) != 0 {
		t.Fatal("a run the user stopped was judged")
	}

	due := run("completed", 5*time.Minute)
	s.collectDueDefenseRuns(t.Context(), tries)
	got := assessments(due)
	if len(got) != 1 || got[0].Detection != "detected" || got[0].Prevention != "not_blocked" || !got[0].Evidence.Complete {
		t.Fatalf("assessments %+v", got)
	}
	before := calls.Load()
	s.collectDueDefenseRuns(t.Context(), tries)
	if calls.Load() != before {
		t.Error("a judged run was asked again")
	}

	// A source that stays down is given up on; the button still works later.
	fail.Store(true)
	down := run("completed", 5*time.Minute)
	for range defenseCollectTries {
		s.collectDueDefenseRuns(t.Context(), tries)
	}
	before = calls.Load()
	s.collectDueDefenseRuns(t.Context(), tries)
	if calls.Load() != before || tries[down.ID] != defenseCollectTries {
		t.Errorf("asked again after %d failures", tries[down.ID])
	}
	fail.Store(false)
	if a, err := s.collectDefenseEvidence(t.Context(), s.m.pg, fid, down.ID); err != nil || a.Detection != "detected" {
		t.Errorf("by hand: %+v %v", a, err)
	}

	// A changed connection cannot start to fit again.
	changed := run("completed", 5*time.Minute)
	if _, err := s.m.pg.SaveSecuritySource(t.Context(), source.ID, source.Revision, "changed", source.Config, true, nil); err != nil {
		t.Fatal(err)
	}
	s.collectDueDefenseRuns(t.Context(), tries)
	if tries[changed.ID] != defenseCollectTries || len(assessments(changed)) != 0 {
		t.Errorf("a changed source: %d tries", tries[changed.ID])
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
