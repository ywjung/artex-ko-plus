package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// The chosen findings are tested one at a time, in order. Stopping one that waits ends
// it at once and does not let the next one start early.
func TestRetestBatchRunsOneAtATime(t *testing.T) {
	s, first := newRetestServer(t)
	ids := []int64{first}
	for range 3 {
		id, err := s.m.pg.AddFinding(0, 0, "retest-server", "일괄 재검증", "high", "summary", "proof", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		defer func() {
			_, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id IN (SELECT conversation_id FROM finding_retests WHERE finding_id=$1)`, id)
			_, _ = s.m.pg.DeleteFinding(id)
		}()
	}
	var running, most atomic.Int32
	turn := make(chan struct{})
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		if n := running.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer running.Add(-1)
		select {
		case <-turn:
		case <-ctx.Done():
			return llm.Message{}, "", llm.Usage{}, ctx.Err()
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("끝")}}, "end_turn", llm.Usage{}, nil
	}})
	batch := func(body string) *httptest.ResponseRecorder {
		return retestRequest(s.startFindingRetests, "POST", 0, body)
	}
	for _, body := range []string{`{"ids":[]}`, `{`, fmt.Sprintf(`{"ids":[%d],"notes":"%s"}`, first, strings.Repeat("가", 4001))} {
		if w := batch(body); w.Code != 400 {
			t.Errorf("%.40s answered %d", body, w.Code)
		}
	}
	state := func(id int64) (string, *int64) {
		t.Helper()
		rows, err := s.m.pg.ListFindingRetests(id)
		if err != nil || len(rows) != 1 {
			t.Fatalf("retests of %d: %+v %v", id, rows, err)
		}
		return rows[0].Status, rows[0].ConversationID
	}
	want := func(states ...string) {
		t.Helper()
		var got []string
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			got = got[:0]
			for _, id := range ids {
				st, _ := state(id)
				got = append(got, st)
			}
			if fmt.Sprint(got) == fmt.Sprint(states) {
				return
			}
		}
		t.Fatalf("states %v, want %v", got, states)
	}

	w := batch(fmt.Sprintf(`{"ids":[%d,%d,%d,%d,%d,999999999]}`, ids[0], ids[1], ids[2], ids[3], ids[0]))
	var out map[string]int
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 202 || out["started"] != 4 || out["missing"] != 1 || out["already_running"] != 0 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	want("running", "pending", "pending", "pending")
	if w := batch(fmt.Sprintf(`{"ids":[%d]}`, ids[3])); !strings.Contains(w.Body.String(), `"already_running":1`) {
		t.Errorf("a waiting finding was queued twice: %s", w.Body)
	}
	_, conv := state(ids[1])
	if w := retestRequest(s.pgStopConversation, "POST", *conv, `{}`); !strings.Contains(w.Body.String(), "stopping") {
		t.Fatalf("stop: %s", w.Body)
	}
	want("running", "stopped", "pending", "pending")
	turn <- struct{}{}
	want("failed", "stopped", "running", "pending") // no verdict was saved
	turn <- struct{}{}
	want("failed", "stopped", "failed", "running")
	turn <- struct{}{}
	waitRetestIdle(t, s)
	want("failed", "stopped", "failed", "failed")
	if most.Load() != 1 {
		t.Errorf("%d retests ran at once", most.Load())
	}

	rows := []FindingDTO{{FindingID: i64s(ids[1])}, {FindingID: ""}, {FindingID: "999999999"}}
	if err := s.addLastRetests(httptest.NewRequest("GET", "/", nil), rows); err != nil {
		t.Fatal(err)
	}
	if rows[0].LastRetest == nil || rows[0].LastRetest.Status != "stopped" || rows[1].LastRetest != nil || rows[2].LastRetest != nil {
		t.Errorf("last results: %+v", rows)
	}
}

// An unedited Chinese default becomes the Korean one, as a new version.
func TestLocalizeRetesterPrompt(t *testing.T) {
	old, err := os.ReadFile("testdata/retester-prompt-zh.txt")
	if err != nil {
		t.Fatal(err)
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(old)); sum != retesterPromptZhSum {
		t.Fatalf("the older default has the sum %s", sum)
	}
	s, _ := newRetestServer(t)
	a, err := s.m.pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || a == nil {
		t.Fatal(a, err)
	}
	defer s.m.pg.SavePrompt(a.ID, agent.RetesterDefaultPrompt, "", "test")
	for stored, want := range map[string]string{string(old): agent.RetesterDefaultPrompt, "내가 고친 프롬프트": "내가 고친 프롬프트"} {
		if _, err := s.m.pg.SavePrompt(a.ID, stored, "", "test"); err != nil {
			t.Fatal(err)
		}
		if err := s.m.pg.SetSetting(retesterPromptKoFlag, ""); err != nil {
			t.Fatal(err)
		}
		s.localizeRetesterPrompt()
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err != nil || cur != want {
			t.Errorf("stored %.20q became %.40q (%v)", stored, cur, err)
		}
	}
}
