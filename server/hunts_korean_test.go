package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/hunting"
	"github.com/Autumn-27/artex/investigation"
	"github.com/Autumn-27/norma/llm"
)

// huntMixedProvider plays a hunt whose model mixes Chinese into what it writes.
// A request to correct a sentence goes to correct.
type huntMixedProvider struct {
	huntStageProvider
	correct   func(ctx context.Context, sentence string) (string, error)
	sentences []string
}

func (p *huntMixedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if !strings.Contains(req.System[0], "한국어 교정자") {
		return p.huntStageProvider.Complete(ctx, req)
	}
	sentence, _, _ := strings.Cut(strings.TrimPrefix(req.Messages[0].Content[0].Text, "문장: "), "\n")
	p.mu.Lock()
	p.sentences = append(p.sentences, sentence)
	p.mu.Unlock()
	out, err := p.correct(ctx, sentence)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(out)}}, "end_turn", llm.Usage{InputTokens: 1000, OutputTokens: 1000}, err
}

func huntMixed(correct func(context.Context, string) (string, error)) *huntMixedProvider {
	stage := huntWebStage
	stage.DetectionQuestion = "SQL 구문이 든可疑 요청이 있는가?"
	seen := huntUse("record_observation", `{"kind":"observed","summary":"/search 요청에 SQL 구문이没有다.","evidence_refs":["REF"],"matching_refs":[],"alternatives":["정상浏览 요청"],"next_steps":["请求 본문 로그 확인"]}`)
	return &huntMixedProvider{correct: correct, huntStageProvider: huntStageProvider{stages: []hunting.Stage{stage}, replies: []func(string) []llm.ContentBlock{huntPlan, seen, huntSay("기록했습니다."), huntComplete}}}
}

func huntCorrected(_ context.Context, sentence string) (string, error) {
	return strings.NewReplacer("든可疑 ", "든 수상한 ", "구문이没有다", "구문이 없다", "정상浏览", "정상 열람", "请求 ", "요청 ").Replace(sentence), nil
}

func TestHuntResultIsInKorean(t *testing.T) {
	provider := huntMixed(huntCorrected)
	done, result, _ := runOpenSearchHunt(t, provider, huntLogs{})
	if done.Status != "completed" || len(result.Verification.Stages) != 1 || len(result.Investigation.Observations) != 1 {
		t.Fatalf("%s (%s): %.900s", done.Status, done.Error, done.Result)
	}
	seen, verdict := result.Investigation.Observations[0], result.Verification.Stages[0]
	for got, want := range map[string]string{
		result.Design.Stages[0].DetectionQuestion: "SQL 구문이 든 수상한 요청이 있는가?",
		seen.Summary: "/search 요청에 SQL 구문이 없다.",
		strings.Join(seen.Alternatives, "|") + "|" + strings.Join(seen.NextSteps, "|"): "정상 열람 요청|요청 본문 로그 확인",
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if left := mustJSON([]any{result.Design, result.Investigation.Observations, result.Investigation.Gaps, result.Investigation.NextSteps, result.Verification}); strings.ContainsAny(string(left), "可疑没有浏览请求") {
		t.Errorf("left in the result: %s", left)
	}
	if len(seen.EvidenceRefs) != 1 || seen.EvidenceRefs[0] != result.Investigation.Collections[0].Events[0].Ref || verdict.Status != "not_observed" {
		t.Errorf("the verdict or its records changed: %+v %+v", seen, verdict)
	}
	// The corrections are neither part of the hunt's calls nor asked for twice.
	if usage := result.Investigation.Usage; usage.ModelCalls != int64(provider.calls) || usage.InputTokens != int64(5*provider.calls) || len(provider.sentences) != 4 {
		t.Errorf("usage %+v for %d calls; corrected %q", usage, provider.calls, provider.sentences)
	}
	kinds, events := map[string]string{}, ""
	for _, e := range done.Events {
		kinds[e.Kind] += string(e.Payload)
		events += string(e.Payload)
	}
	if !strings.Contains(kinds["design_completed"], "可疑") || !strings.Contains(events, "没有") || !strings.Contains(events, "请求") {
		t.Errorf("the record does not say what was changed: %q", events)
	}
	// The screen's record of the run shows the summaries of these events, which have only some of
	// the sentences. All of them are in the export.
	if note := kinds["wording"]; !strings.Contains(note, "JSON 내보내기에 모두 남습니다") || strings.Contains(note, "실행 기록") {
		t.Errorf("the note says the sentences of before are where they are not: %q", note)
	}
}

func TestHuntEndsAsItWouldWhenTheWordingCannotBeCorrected(t *testing.T) {
	for name, correct := range map[string]func(context.Context, string) (string, error){
		"the model fails":     func(context.Context, string) (string, error) { return "", errors.New("down") },
		"the answer is wrong": func(context.Context, string) (string, error) { return "요청이 있었습니다", nil },
	} {
		t.Run(name, func(t *testing.T) {
			provider := huntMixed(correct)
			done, result, _ := runOpenSearchHunt(t, provider, huntLogs{})
			if done.Status != "completed" || done.Error != "" || len(provider.sentences) == 0 {
				t.Fatalf("%s (%s) after %q", done.Status, done.Error, provider.sentences)
			}
			seen := result.Investigation.Observations[0]
			if got := strings.Join(slices.Concat([]string{seen.Summary}, seen.Alternatives, seen.NextSteps), "|"); got != "/search 요청에 SQL 구문이没有다.|정상浏览 요청|请求 본문 로그 확인" {
				t.Errorf("got %q", got)
			}
		})
	}
}

// A hunt whose model wrote Korean only makes no further call and no note.
func TestHuntInKoreanNeedsNoCorrection(t *testing.T) {
	provider := huntMixed(huntCorrected)
	provider.stages[0].DetectionQuestion = huntWebStage.DetectionQuestion
	provider.replies[1] = huntNoneSeen
	done, _, _ := runOpenSearchHunt(t, provider, huntLogs{})
	for _, e := range done.Events {
		if e.Kind == "wording" {
			t.Errorf("noted %s", e.Payload)
		}
	}
	if done.Status != "completed" || len(provider.sentences) != 0 {
		t.Errorf("%s, corrected %q", done.Status, provider.sentences)
	}
}

// What the person wrote stays in the result, and a hunt that was stopped asks for
// nothing more.
func TestHuntInKoreanLeavesTheQuestion(t *testing.T) {
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for name, c := range map[string]struct {
		ctx context.Context
		in  hunting.Request
	}{
		"term":          {t.Context(), hunting.Request{Term: "没有 요청"}},
		"research term": {t.Context(), hunting.Request{ResearchTerm: "没有"}},
		"target":        {t.Context(), hunting.Request{Scope: investigation.Scope{Target: "没有.example"}}},
		"path":          {t.Context(), hunting.Request{Scope: investigation.Scope{PathPrefix: "/没有"}}},
		"stopped":       {stopped, hunting.Request{}},
	} {
		provider, result := huntMixed(huntCorrected), hunting.Result{Investigation: hunting.InvestigationResult{Summary: "'没有'을 찾았다"}}
		(&Server{}).huntInKorean(c.ctx, 1, c.in, &result, provider)
		if got := result.Investigation.Summary; got != "'没有'을 찾았다" || len(provider.sentences) != 0 {
			t.Errorf("%s: %q after %q", name, got, provider.sentences)
		}
	}
}

// A hunt that ran out of time and was stopped before its correction began does
// not keep the model busy.
func TestHuntInKoreanEndsWithTheHunt(t *testing.T) {
	s, _ := defensiveAPIFixture(t)
	h, _, err := s.m.pg.CreateHunt(t.Context(), json.RawMessage(`{"term":"php2shell","scope_confirmed":true}`))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM defensive_hunts WHERE id=$1`, h.ID) })
	if _, err = s.m.pg.StartHunt(t.Context(), h.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.CancelHunt(t.Context(), h.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	provider, result := huntMixed(huntCorrected), hunting.Result{Investigation: hunting.InvestigationResult{Summary: "没有"}}
	if s.huntInKorean(ctx, h.ID, hunting.Request{}, &result, provider); len(provider.sentences) != 0 {
		t.Errorf("a stopped hunt asked for %q", provider.sentences)
	}
}

// Whoever stops a hunt while its wording is being corrected keeps what it found.
func TestHuntStoppedDuringTheCorrectionKeepsItsResult(t *testing.T) {
	s, request := defensiveAPIFixture(t)
	h, _, err := s.m.pg.CreateHunt(t.Context(), json.RawMessage(`{"term":"php2shell","scope_confirmed":true}`))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM defensive_hunts WHERE id=$1`, h.ID) })
	if _, err = s.m.pg.StartHunt(t.Context(), h.ID); err != nil {
		t.Fatal(err)
	}
	asked, ended := make(chan struct{}, 9), make(chan struct{})
	provider := huntMixed(func(ctx context.Context, _ string) (string, error) {
		asked <- struct{}{}
		<-ctx.Done()
		return "", ctx.Err()
	})
	result := hunting.Result{EngineVersion: hunting.EngineVersion, Status: "completed", Stage: "verification", Investigation: hunting.InvestigationResult{Summary: "没有"}}
	// The hunt itself ran out of its time: the correction has its own.
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	go func() {
		defer close(ended)
		s.huntInKorean(ctx, h.ID, hunting.Request{}, &result, provider)
		s.finishHunt(h.ID, "completed", result, "")
	}()
	for _, step := range []chan struct{}{asked, nil, ended} {
		if step == nil {
			if w := request("POST", fmt.Sprintf("/api/defensive/hunts/%d/cancel", h.ID), ""); w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			continue
		}
		select {
		case <-step:
		case <-time.After(5 * time.Second):
			t.Fatal("the correction was not started or did not stop")
		}
	}
	stopped, err := s.m.pg.GetHunt(t.Context(), h.ID)
	if err != nil || stopped.Status != "cancelled" || !strings.Contains(string(stopped.Result), "没有") || len(asked) != 0 {
		t.Fatalf("%+v %v", stopped, err)
	}
}
