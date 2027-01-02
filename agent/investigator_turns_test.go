package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/investigation"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// A worker has three replies to a plan and a planner has one. None of them may
// be lost to a rule that the model could not know.

type askedProvider struct {
	certScriptProvider
	asked []string
}

func (p *askedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	body, _ := json.Marshal(req.Messages)
	p.asked = append(p.asked, string(body))
	return p.certScriptProvider.Complete(ctx, req)
}

// PostgreSQL refuses U+0000, and with it the progress that quotes a request.
func TestProgressHasNoNULLetter(t *testing.T) {
	opts := certFixture()
	provider := &certScriptProvider{t: t, script: append([]certScriptCall{{"", "/ftp/passwd\x00.png 요청을 봅니다.", nil}}, certHappyScript()...)}
	opts.Provider = provider
	quoted := false
	opts.Emit = func(p InvestigatorProgress) {
		quoted = quoted || strings.Contains(p.Summary+p.Detail, "/ftp/passwd\uFFFD.png")
		if strings.ContainsRune(p.Summary+p.Detail, 0) {
			t.Errorf("%s: %q %q", p.Kind, p.Summary, p.Detail)
		}
	}
	report, err := RunInvestigation(t.Context(), opts)
	if err != nil || report.Status != "completed" || !quoted {
		t.Errorf("%s %v, the words were reported: %v", report.Status, err, quoted)
	}
}

func TestTextLimitsCountCharactersAndAreTold(t *testing.T) {
	r := certTestRun(t)
	r.seen["ref-one"], r.rawSeen["ref-one"] = true, true
	korean := func(n int) string { return strings.Repeat("가", n) }
	observation := func(summary, alternative string) string {
		return fmt.Sprintf(`{"kind":"observed","summary":%q,"evidence_refs":["ref-one"],"alternatives":[%q]}`, summary, alternative)
	}
	if out := certCall(t, r.observationTool(), observation(korean(700), korean(300))); out.IsError {
		t.Errorf("700 characters are lost: %s", out.Flatten())
	}
	if out := certCall(t, r.observationTool(), observation(korean(1601), korean(501))); out.IsError {
		t.Errorf("a long text is lost: %s", out.Flatten())
	} else if o := r.report.Observations[1]; o.Summary != korean(1599)+"…" || o.Alternatives[0] != korean(499)+"…" {
		t.Errorf("there is no limit: %d and %d characters", len([]rune(o.Summary)), len([]rune(o.Alternatives[0])))
	}
	plan := fmt.Sprintf(`{"action":"investigate","reason":%q,"hypothesis":%q,"objective":%q}`, korean(700), korean(500), korean(500))
	if out := certCall(t, r.planTool(), plan); out.IsError {
		t.Errorf("the plan is lost: %s", out.Flatten())
	}
	for _, tool := range []actool.CoreTool{r.observationTool(), r.planTool()} {
		schema, _ := json.Marshal(tool.InputSchema())
		for _, limit := range []string{"500자", "최대 10개"} {
			if !strings.Contains(string(schema), limit) {
				t.Errorf("%s does not say %s", tool.Name(), limit)
			}
		}
	}
}

func TestARefusedPlanMayBeCorrectedOnce(t *testing.T) {
	refused := certScriptCall{"plan_investigation", `{"action":"investigate","reason":"확인","hypothesis":"있을 수 있다","objective":"기록 읽기","evidence_refs":["never-read"]}`, nil}
	for _, test := range []struct {
		name   string
		script []certScriptCall
		status string
		plans  int
	}{
		{"corrected", append([]certScriptCall{refused}, certHappyScript()...), "completed", 3},
		{"a remark instead of a plan", append([]certScriptCall{{}}, certHappyScript()...), "completed", 3},
		{"refused again", []certScriptCall{refused, refused}, "insufficient_data", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := certFixture()
			provider := &askedProvider{certScriptProvider: certScriptProvider{t: t, script: test.script}}
			opts.Provider = provider
			report, err := RunInvestigation(t.Context(), opts)
			if err != nil || report.Status != test.status || len(report.Decisions) != test.plans || provider.calls != len(test.script) {
				t.Fatalf("%s %v: %d plans, %d calls", report.Status, err, len(report.Decisions), provider.calls)
			}
			if test.script[0].tool != "" && !strings.Contains(provider.asked[1], "읽지 않은 근거 ref입니다") {
				t.Error("the planner is not told what was wrong")
			}
		})
	}
}

// A round is a new conversation: it cannot look at what an earlier one found.
func TestALaterRoundMayRepeatASearch(t *testing.T) {
	r := certTestRun(t)
	remote := 0
	r.opts.Search = func(_ context.Context, q InvestigationSearch) (investigation.Collection, error) {
		remote++
		return investigation.Collection{Scope: q.Scope, Complete: true}, nil
	}
	for _, input := range []string{`{"path_contains":"a.txt"}`, `{"remote":true}`} {
		for i, refused := range []bool{false, true} {
			if out := certCall(t, r.searchTool(), input); out.IsError != refused {
				t.Fatalf("%s, time %d: %s", input, i+1, out.Flatten())
			}
		}
	}
	r.round++
	if out := certCall(t, r.searchTool(), `{"path_contains":"a.txt"}`); out.IsError || !strings.Contains(out.Flatten(), "ref-one") {
		t.Fatalf("the worker cannot get the records of an earlier round: %s", out.Flatten())
	}
	if out := certCall(t, r.searchTool(), `{"path_contains":"nowhere"}`); out.IsError {
		t.Fatal(out.Flatten())
	}
	r.round++
	if out := certCall(t, r.searchTool(), `{"path_contains":"nowhere"}`); out.IsError || !strings.Contains(out.Flatten(), `"total_matches":0`) {
		t.Fatalf("a later round is not told that there is nothing: %s", out.Flatten())
	}
	if n := r.provider.snapshot().Queries; n != 3 {
		t.Errorf("a repeated look at kept records was charged: %d", n)
	}
	// What a remote search brought is kept, so the source is not asked again.
	if out := certCall(t, r.searchTool(), `{"remote":true}`); !out.IsError || !strings.Contains(out.Flatten(), "remote 없이") || remote != 1 {
		t.Fatalf("%d remote searches: %s", remote, out.Flatten())
	}
}

// What a remote search brought is kept, also when the round has no room left to show it. The log
// source is not asked for it again.
func TestARemoteSearchWithoutRoomIsNotRepeated(t *testing.T) {
	r := certTestRun(t)
	remote := 0
	r.opts.Search = func(_ context.Context, q InvestigationSearch) (investigation.Collection, error) {
		remote++
		return investigation.Collection{Scope: q.Scope, Events: r.opts.Collection.Events, Complete: true}, nil
	}
	r.provider.size = investigatorRequestBytes - investigatorRequestSpare // the round has read all it can
	if out := certCall(t, r.searchTool(), `{"remote":true,"path_contains":"a.txt"}`); remote != 1 || strings.Contains(out.Flatten(), `"ref-one"`) {
		t.Fatalf("%d remote searches: %s", remote, out.Flatten())
	}
	r.round, r.provider.size, r.provider.given = r.round+1, 0, 0
	if out := certCall(t, r.searchTool(), `{"remote":true,"path_contains":"a.txt"}`); !out.IsError || !strings.Contains(out.Flatten(), "remote 없이") || remote != 1 || len(r.report.Collections) != 1 {
		t.Errorf("%d remote searches, %d collections: %s", remote, len(r.report.Collections), out.Flatten())
	}
	if out := certCall(t, r.searchTool(), `{"path_contains":"a.txt"}`); out.IsError || !strings.Contains(out.Flatten(), "ref-one") {
		t.Errorf("what was kept is not shown: %s", out.Flatten())
	}
}

// A search that the log source did not answer brought nothing. It may be made again, and
// the report says that it failed.
func TestAFailedSearchMayBeMadeAgain(t *testing.T) {
	r := certTestRun(t)
	answers := []struct {
		err       error
		elsewhere bool
		told      string
	}{
		{err: errors.New("connection refused"), told: "조회에 실패했습니다"},
		{elsewhere: true, told: "범위를 벗어났습니다"},
		{},
	}
	asked := 0
	r.opts.Search = func(_ context.Context, q InvestigationSearch) (investigation.Collection, error) {
		answer := answers[asked]
		asked++
		if answer.elsewhere {
			q.Scope.Target = "elsewhere.local"
		}
		return investigation.Collection{Scope: q.Scope, Complete: true, Events: []investigation.Event{{Ref: "late", Timestamp: q.Scope.Start.Add(time.Minute), Target: q.Scope.Target, Path: "/ftp/late"}}}, answer.err
	}
	const search = `{"remote":true,"path_contains":"/ftp/late"}`
	for i, answer := range answers {
		out := certCall(t, r.searchTool(), search)
		if out.IsError != (answer.told != "") || !strings.Contains(out.Flatten(), answer.told) {
			t.Fatalf("time %d: %s", i+1, out.Flatten())
		}
		if gaps := strings.Join(r.report.Gaps, "\n"); strings.Count(gaps, "조회가 실패") != 1 {
			t.Errorf("time %d: gaps %q", i+1, gaps)
		}
	}
	if out := certCall(t, r.searchTool(), search); asked != 3 || !out.IsError || !strings.Contains(out.Flatten(), "이미 저장") || r.events["late"].Ref == "" {
		t.Errorf("%d searches: %s", asked, out.Flatten())
	}
}

// A hunt allows only so many searches of its log source in all. That is no failure.
func TestAHuntsLastSearchIsNamed(t *testing.T) {
	r := certTestRun(t)
	r.opts.Search = func(context.Context, InvestigationSearch) (investigation.Collection, error) {
		return investigation.Collection{}, ErrInvestigationBudget
	}
	out := certCall(t, r.searchTool(), `{"remote":true}`)
	if gaps := strings.Join(r.report.Gaps, "\n"); !out.IsError || !strings.Contains(out.Flatten(), "한도") || !strings.Contains(gaps, "한도") || strings.Contains(gaps, "실패") {
		t.Errorf("%s, gaps %q", out.Flatten(), gaps)
	}
}

func TestReadingMoreThanTenReturnsTheFirstTen(t *testing.T) {
	opts := certFixture()
	refs := outsideRecords(&opts, 12, `{"path":"/ftp/a.txt"}`)
	r := newInvestigatorRun(opts, investigatorBudget(InvestigatorBudget{}))
	r.provider = &investigatorProvider{budget: r.report.Budget, maxOutput: 2048}
	for _, e := range opts.Collection.Events {
		r.events[e.Ref], r.seen[e.Ref] = e, true
	}
	out := certCall(t, r.readTool(), refsInput(refs))
	var rows []struct {
		Ref     string   `json:"ref"`
		Omitted []string `json:"omitted_refs"`
	}
	if err := json.Unmarshal([]byte(out.Flatten()), &rows); err != nil || len(rows) != 11 || !slices.Equal(rows[10].Omitted, refs[10:]) {
		t.Fatalf("%v: %s", err, out.Flatten())
	}
	r.delivered()
	for i, ref := range refs {
		if r.fullSeen[ref] != (i < 10) {
			t.Errorf("%s: read=%v", ref, r.fullSeen[ref])
		}
	}
	if out := certCall(t, r.readTool(), `{"refs":[]}`); !out.IsError {
		t.Error("nothing to read")
	}
}

// TestOnlyTheLastPlanSaysWhatIsLeft: a plan also names the logs it is about to read, and what
// to do with them. Both were reported as left to do although they had been done since, and
// pushed what was really left off the end of the lists.
func TestOnlyTheLastPlanSaysWhatIsLeft(t *testing.T) {
	planned := []string{"첫 파일을 읽는다", "둘째 파일을 읽는다"}
	script := certHappyScript()
	for i, what := range planned {
		plan := &script[i*4]
		plan.input = strings.Replace(plan.input, "{", fmt.Sprintf(`{"needed_logs":[%q],"next_steps":[%q],`, what, what), 1)
	}
	const fromFirst, fromSecond = "같은 출발지의 추가 파일 접근 확인", "인증 로그가 필요함"
	for _, c := range []struct {
		calls      int
		status     string
		logs, todo []string
	}{
		{9, "completed", []string{"인증 감사 로그"}, []string{fromFirst, fromSecond, "별도 인증 경로 범위로 조사"}},
		{4, "budget_exhausted", nil, []string{fromFirst}},
		// No call is left for the second plan, or it ends before anything is recorded.
		{5, "budget_exhausted", planned[1:], []string{fromFirst, planned[1]}},
		{7, "budget_exhausted", planned[1:], []string{fromFirst, planned[1]}},
		{8, "budget_exhausted", nil, []string{fromFirst, fromSecond}},
	} {
		opts := certFixture()
		opts.Provider, opts.Budget.MaxModelCalls = &certScriptProvider{t: t, script: script}, c.calls
		report, _ := RunInvestigation(t.Context(), opts)
		logs := slices.DeleteFunc(slices.Clone(report.Gaps), func(gap string) bool { return !slices.Contains(append(planned, "인증 감사 로그"), gap) })
		if report.Status != c.status || !slices.Equal(logs, c.logs) || !slices.Equal(report.NextSteps, c.todo) {
			t.Errorf("%s: missing %q, left to do %q; want %s, %q, %q", report.Status, logs, report.NextSteps, c.status, c.logs, c.todo)
		}
	}
}

// TestAPlanWithoutAListIsLeft: what such a plan was to find out is all that says what is left.
func TestAPlanWithoutAListIsLeft(t *testing.T) {
	for name, fail := range map[string]bool{"no call left": false, "the model failed": true} {
		opts := certFixture()
		script := certHappyScript()
		opts.Budget.MaxModelCalls = 5
		if fail {
			opts.Budget.MaxModelCalls = 9
			script[5] = certScriptCall{err: errors.New("no answer")}
		}
		opts.Provider = &certScriptProvider{t: t, script: script}
		report, _ := RunInvestigation(t.Context(), opts)
		if !slices.Contains(report.NextSteps, "추가 파일 요청의 재현 트래픽 여부 확인") || slices.Contains(report.NextSteps, "첫 파일 접근 확인") {
			t.Errorf("%s: %s, left to do: %q", name, report.Status, report.NextSteps)
		}
	}
}

// The planner said that there was no such field: the samples had an empty raw,
// and a log it had wished for itself came back as a gap of the collection.
func TestPlannerIsToldWhatTheRecordsHold(t *testing.T) {
	r := certTestRun(t)
	r.opts.Logged = &investigation.LoggedFields{Records: 2, Fields: map[string]int{"path": 2, "query": 1}}
	r.report.Gaps = []string{"수집이 한도에서 잘렸습니다"}
	if out := certCall(t, r.planTool(), `{"action":"investigate","reason":"x","hypothesis":"x","objective":"x","needed_logs":["요청 본문 로그"]}`); out.IsError {
		t.Fatal(out.Flatten())
	}
	var in struct {
		Inventory struct {
			Samples []map[string]any            `json:"samples"`
			Logged  *investigation.LoggedFields `json:"logged_fields"`
		} `json:"evidence_inventory"`
		Gaps []string `json:"collection_gaps"`
	}
	if err := json.Unmarshal([]byte(r.plannerInput()), &in); err != nil {
		t.Fatal(err)
	}
	if in.Inventory.Logged == nil || in.Inventory.Logged.Fields["query"] != 1 {
		t.Errorf("logged fields: %+v", in.Inventory.Logged)
	}
	if len(in.Inventory.Samples) != 2 || in.Inventory.Samples[0]["ref"] == nil {
		t.Fatalf("samples: %+v", in.Inventory.Samples)
	}
	if _, ok := in.Inventory.Samples[0]["raw"]; ok {
		t.Error("a sample looks like a record without an original")
	}
	if !slices.Equal(in.Gaps, []string{"수집이 한도에서 잘렸습니다"}) {
		t.Errorf("gaps: %q", in.Gaps)
	}
	r.opts.Logged = nil
	if strings.Contains(r.plannerInput(), "logged_fields") {
		t.Error("an investigation that did not count the fields names them")
	}
}

// The last reply of a round can only record. Refused for its form, it would lose
// all that the round has read.
func TestAnObservationIsNotLostToItsForm(t *testing.T) {
	refs := func(from, to int) (out []string) {
		for i := from; i < to; i++ {
			out = append(out, fmt.Sprintf("read-%02d", i))
		}
		return out
	}
	for _, test := range []struct {
		name            string
		cited, matching []string
		evidence, match []string // nil: refused
	}{
		{"ten of the records read, and matches after them", refs(0, 10), []string{"read-10", "read-11", "read-00"}, append([]string{"read-10", "read-11", "read-00"}, refs(1, 8)...), []string{"read-10", "read-11", "read-00"}},
		{"only matches", nil, refs(0, 2), refs(0, 2), refs(0, 2)},
		{"more than ten", refs(0, 12), nil, refs(0, 10), []string{}},
		{"more than ten matches", nil, refs(0, 12), refs(0, 10), refs(0, 10)},
		{"a record it has only seen listed", []string{"read-00", "listed", "read-01"}, nil, refs(0, 2), []string{}},
		{"a match it has only seen listed", refs(0, 1), []string{"listed", "read-01"}, []string{"read-01", "read-00"}, refs(1, 2)},
		{"a record it only knows the name of", []string{"read-00", "named", "read-01"}, nil, refs(0, 2), []string{}},
		{"a match it only knows the name of", refs(0, 1), []string{"named", "read-01"}, []string{"read-01", "read-00"}, refs(1, 2)},
		{"nothing read", []string{"listed"}, nil, nil, nil},
		{"only a name", []string{"named"}, nil, nil, nil},
		{"no match read", refs(0, 1), []string{"listed"}, nil, nil},
		{"an invented record", []string{"read-00", "invented"}, nil, nil, nil},
		{"an invented match", refs(0, 1), []string{"read-00", "invented"}, nil, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := certTestRun(t)
			r.opts.AskMatching = true
			for _, ref := range append(refs(0, 12), "listed", "named") {
				r.events[ref] = investigation.Event{Ref: ref}
				r.seen[ref], r.rawSeen[ref] = ref != "named", strings.HasPrefix(ref, "read-")
			}
			input, _ := json.Marshal(map[string]any{"kind": "observed", "summary": "읽은 기록입니다.", "evidence_refs": test.cited, "behavior_shown": len(test.matching) > 0, "matching_refs": test.matching,
				"alternatives": []string{"1", "2", "3", "4", "5", "6", "7"}, "next_steps": []string{"1", " ", "2"}})
			out := certCall(t, r.observationTool(), string(input))
			if test.evidence == nil {
				if !out.IsError || len(r.report.Observations) != 0 {
					t.Fatalf("accepted: %s", out.Flatten())
				}
				if read := !slices.Contains(append(test.cited, test.matching...), "invented"); strings.Contains(out.Flatten(), "read_evidence로 먼저") != read {
					t.Errorf("the model is told: %s", out.Flatten())
				}
				return
			}
			if out.IsError {
				t.Fatal(out.Flatten())
			}
			o := r.report.Observations[0]
			if !slices.Equal(o.EvidenceRefs, test.evidence) || o.MatchingRefs == nil || !slices.Equal(o.MatchingRefs, test.match) {
				t.Errorf("evidence %q, matching %q", o.EvidenceRefs, o.MatchingRefs)
			}
			if !slices.Equal(o.Alternatives, []string{"1", "2", "3", "4", "5", "6"}) || !slices.Equal(o.NextSteps, []string{"1", "2"}) {
				t.Errorf("alternatives %q, next steps %q", o.Alternatives, o.NextSteps)
			}
			cites := append(slices.Clone(test.cited), test.matching...)
			if left := slices.Contains(cites, "listed") || slices.Contains(cites, "named"); strings.Contains(out.Flatten(), "읽지 않은 ref 1건") != left {
				t.Errorf("the model is told: %s", out.Flatten())
			}
		})
	}
}

// A guess and a note on what is missing are kept as well, without the records
// whose names are all that the model was given.
func TestAGuessIsNotLostToANameInTheList(t *testing.T) {
	for _, test := range []struct {
		kind  string
		cited []string
		want  []string // nil: refused
	}{
		{"inferred", []string{"ref-one", "ref-named"}, []string{"ref-one"}},
		{"inferred", []string{"ref-named"}, nil},
		{"insufficient_data", []string{"ref-one", "ref-named"}, []string{"ref-one"}},
		{"insufficient_data", []string{"ref-named"}, []string{}},
		{"insufficient_data", []string{"ref-invented"}, nil},
	} {
		r := certTestRun(t)
		r.opts.AskMatching = true
		r.events["ref-named"] = investigation.Event{Ref: "ref-named"}
		r.seen["ref-one"] = true
		input, _ := json.Marshal(map[string]any{"kind": test.kind, "summary": "요청이 이어진다.", "evidence_refs": test.cited, "behavior_shown": false, "matching_refs": []string{}, "alternatives": []string{"정상 요청"}, "next_steps": []string{"인증 로그"}})
		out := certCall(t, r.observationTool(), string(input))
		if out.IsError != (test.want == nil) {
			t.Errorf("%s %v: %s", test.kind, test.cited, out.Flatten())
		} else if !out.IsError && !slices.Equal(r.report.Observations[0].EvidenceRefs, test.want) {
			t.Errorf("%s %v: kept %v", test.kind, test.cited, r.report.Observations[0].EvidenceRefs)
		}
	}
}

// "The behaviour is not in these records", said of records that it then lists as
// showing the behaviour, would be judged as evidence.
func TestRecordsMatchOnlyWhenTheBehaviourIsShown(t *testing.T) {
	for _, test := range []struct {
		answer string
		match  []string // nil: refused
	}{
		{`"behavior_shown":false,"matching_refs":["ref-one"]`, []string{}},
		{`"behavior_shown":false,"matching_refs":[]`, []string{}},
		{`"behavior_shown":false`, []string{}},
		{`"behavior_shown":true,"matching_refs":["ref-one"]`, []string{"ref-one"}},
		{`"behavior_shown":true,"matching_refs":[]`, nil},
		{`"behavior_shown":true,"matching_refs":[""," "]`, nil},
		{`"behavior_shown":false,"matching_refs":[""]`, []string{}},
		{`"behavior_shown":true`, nil},
		{`"matching_refs":["ref-one"]`, []string{"ref-one"}},
	} {
		r := certTestRun(t)
		r.opts.AskMatching = true
		r.seen["ref-one"], r.rawSeen["ref-one"] = true, true
		out := certCall(t, r.observationTool(), `{"kind":"observed","summary":"요청 한 건을 읽었습니다.","evidence_refs":["ref-one"],`+test.answer+`}`)
		if test.match == nil {
			if !out.IsError || len(r.report.Observations) != 0 {
				t.Errorf("%s: %s", test.answer, out.Flatten())
			}
			continue
		}
		if out.IsError || len(r.report.Observations) != 1 || r.report.Observations[0].MatchingRefs == nil || !slices.Equal(r.report.Observations[0].MatchingRefs, test.match) {
			t.Errorf("%s: %s %+v", test.answer, out.Flatten(), r.report.Observations)
		}
		if dropped := strings.Contains(test.answer, "false") && strings.Contains(test.answer, "ref-one"); strings.Contains(out.Flatten(), "비워") != dropped {
			t.Errorf("%s: %s", test.answer, out.Flatten())
		}
	}
	r := certTestRun(t)
	r.opts.AskMatching = true
	if !slices.Contains(toolRequires(t, r), "behavior_shown") {
		t.Error("the model is not asked whether the behaviour is shown")
	}
}

func TestALaterRoundPreviewsRecordsNotShownYet(t *testing.T) {
	r := certTestRun(t)
	opts := certFixture()
	outsideRecords(&opts, 5, `{"path":"/ftp/a.txt"}`)
	for _, e := range opts.Collection.Events {
		r.events[e.Ref] = e
	}
	shown := map[string]bool{}
	for round, want := range []int{3, 3, 1, 0} {
		r.round = round + 1
		var in struct {
			Previews []struct {
				Ref string `json:"ref"`
			} `json:"raw_previews"`
		}
		if err := json.Unmarshal([]byte(r.workerInput(t.Context(), InvestigatorIntent{})), &in); err != nil {
			t.Fatal(err)
		}
		if len(in.Previews) != want {
			t.Errorf("round %d: %d previews", r.round, len(in.Previews))
		}
		for _, preview := range in.Previews {
			if shown[preview.Ref] {
				t.Errorf("round %d shows %s again", r.round, preview.Ref)
			}
			shown[preview.Ref] = true
		}
		r.delivered()
	}
	if len(shown) != len(r.events) {
		t.Errorf("%d of %d shown", len(shown), len(r.events))
	}
}

func TestPreviewsBeginWithTheRecordsAQuestionIsAbout(t *testing.T) {
	r := certTestRun(t)
	opts := certFixture()
	refs := outsideRecords(&opts, 9, `{"path":"/ftp/a.txt"}`)
	for _, e := range opts.Collection.Events {
		r.events[e.Ref] = e
	}
	r.opts.Fits = func(e investigation.Event) bool { return e.Ref == refs[8] }
	r.workerInput(t.Context(), InvestigatorIntent{})
	if _, shown := r.pending[refs[8]]; !shown || len(r.pending) != 3 {
		t.Errorf("shown: %v", r.pending)
	}
}

// cutProvider thinks away its first reply, and notes which calls were to go
// without thinking.
type cutProvider struct {
	certScriptProvider
	after int // replies that come before the one that is cut
	cut   bool
	quiet []bool
}

func (p *cutProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	off, _ := ctx.Value(withoutThinkingKey{}).(bool)
	p.quiet = append(p.quiet, off)
	if !p.cut && len(p.quiet) > p.after {
		p.cut = true
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("")}}, "max_tokens", llm.Usage{InputTokens: 10, OutputTokens: 2048}, nil
	}
	return p.certScriptProvider.Complete(ctx, req)
}

func (p *cutProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.cut {
			off, _ := ctx.Value(withoutThinkingKey{}).(bool)
			p.quiet = append(p.quiet, off)
			p.certScriptProvider.Stream(ctx, req)(yield)
			return
		}
		_, stop, _, _ := p.Complete(ctx, req)
		for _, ev := range []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SETextDelta}, {Type: llm.SEMessageDelta, StopReason: stop}, {Type: llm.SEMessageStop}} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

// A local model can spend a whole reply on thinking. Asked the same way again it
// does the same again, so the reply after such a one has to come without it.
func TestAReplySpentOnThinkingIsAskedForWithoutIt(t *testing.T) {
	for _, nonStreaming := range []bool{true, false} {
		t.Run(fmt.Sprintf("non-streaming %v", nonStreaming), func(t *testing.T) {
			opts := certFixture()
			p := &cutProvider{certScriptProvider: certScriptProvider{t: t, script: []certScriptCall{
				{"plan_investigation", `{"action":"investigate","reason":"확인","hypothesis":"있을 수 있다","objective":"기록 읽기"}`, nil},
				{"read_evidence", `{"refs":["ref-one"]}`, nil},
				{"record_observation", `{"kind":"observed","summary":"요청이 있다","evidence_refs":["ref-one"]}`, nil},
				{},
				{"plan_investigation", `{"action":"complete","reason":"확인함"}`, nil},
			}}}
			opts.Provider, opts.NonStreaming = p, nonStreaming
			report, err := RunInvestigation(t.Context(), opts)
			if err != nil || report.Status != "completed" || report.Usage.ModelCalls != 6 {
				t.Fatalf("%s %v after %d calls", report.Status, err, report.Usage.ModelCalls)
			}
			if want := []bool{false, true, false, false, false, false}; !slices.Equal(p.quiet, want) {
				t.Errorf("without thinking: %v, want %v", p.quiet, want)
			}
		})
	}
}

// A question may get fewer calls than three rounds take. What it has answered by
// then is an answer, and the planner has to know which round is its last.
func TestAQuestionWithFewCallsLeft(t *testing.T) {
	const absent = `{"kind":"observed","summary":"묻는 행동이 없습니다.","evidence_refs":["ref-00"],"matching_refs":[]}`
	for _, test := range []struct {
		calls, records int
		status         string
		rounds         []string
	}{
		{3, 5, "completed", []string{`"remaining_rounds":1`}},
		{4, 10, "completed", []string{`"remaining_rounds":1`}},
		{4, 11, "budget_exhausted", []string{`"remaining_rounds":1`}},
		{8, 20, "completed", []string{`"remaining_rounds":2`, `"remaining_rounds":1`}},
		{5, 10, "completed", []string{`"remaining_rounds":1`, `"remaining_rounds":0`}},
		{6, 15, "budget_exhausted", []string{`"remaining_rounds":2`, `"remaining_rounds":1`}},
		{18, 30, "completed", []string{`"remaining_rounds":3`, `"remaining_rounds":2`, `"remaining_rounds":1`}},
	} {
		t.Run(fmt.Sprintf("%d calls for %d records", test.calls, test.records), func(t *testing.T) {
			opts := certFixture()
			opts.AskMatching, opts.Budget = true, InvestigatorBudget{MaxRounds: 3, MaxModelCalls: test.calls}
			refs := outsideRecords(&opts, test.records, `{"path":"/ftp/a.txt"}`)
			opts.Collection.Events = opts.Collection.Events[2:]
			script := readingScript(refs, absent, absent, absent)
			if test.calls == 5 { // the call that is left is the planner's
				script = append(script[:4:4], certScriptCall{"plan_investigation", `{"action":"complete","reason":"모두 읽음"}`, nil})
			}
			p := &askedProvider{certScriptProvider: certScriptProvider{t: t, script: script}}
			opts.Provider = p
			report, err := RunInvestigation(t.Context(), opts)
			if spent := test.status == "budget_exhausted"; errors.Is(err, ErrInvestigationBudget) != spent || report.Status != test.status || report.Usage.ModelCalls > test.calls {
				t.Fatalf("%s %v after %d calls: %s", report.Status, err, report.Usage.ModelCalls, report.Summary)
			}
			asked := strings.ReplaceAll(strings.Join(p.asked, "\n"), `\"`, `"`)
			for _, want := range test.rounds {
				if !strings.Contains(asked, want) {
					t.Errorf("the planner was not told %s", want)
				}
			}
			if n := strings.Count(asked, `"remaining_rounds":3`); n > 0 && test.calls < 9 {
				t.Errorf("three rounds were promised with %d calls", test.calls)
			}
		})
	}
}

// What a tool returns to the last reply of a round, no reply sees. A worker that
// would have read on has to keep what it has read so far instead.
func TestTheLastReplyOfARoundKeepsTheResults(t *testing.T) {
	const record = `{"kind":"observed","summary":"요청이 있다","evidence_refs":["ref-one"]}`
	plan := func(objective string) certScriptCall {
		return certScriptCall{"plan_investigation", fmt.Sprintf(`{"action":"investigate","reason":"확인","hypothesis":"있을 수 있다","objective":%q}`, objective), nil}
	}
	read := func(ref string) certScriptCall {
		return certScriptCall{"read_evidence", fmt.Sprintf(`{"refs":[%q]}`, ref), nil}
	}
	done := certScriptCall{"plan_investigation", `{"action":"complete","reason":"확인함"}`, nil}
	for _, test := range []struct {
		name   string
		script []certScriptCall
		cut    int // this reply was spent on thinking; it does not count
		calls  int
		want   []string
	}{
		{"", []certScriptCall{plan("기록 읽기"), read("ref-one"), read("ref-two"), {"record_observation", record, nil}, plan("남은 기록 읽기"), read("ref-two"), read("ref-one"), {"record_observation", record, nil}, done}, 0, 0,
			[]string{"plan", "all", "all", "record", "plan", "all", "all", "record", "plan"}},
		{"after a cut plan", []certScriptCall{plan("기록 읽기"), read("ref-one"), read("ref-two"), {"record_observation", record, nil}, done}, 1, 0,
			[]string{"plan", "plan", "all", "all", "record", "plan"}},
		{"after a cut reply", []certScriptCall{plan("기록 읽기"), read("ref-one"), read("ref-two"), {"record_observation", record, nil}, done}, 2, 0,
			[]string{"plan", "all", "all", "all", "record", "plan"}},
		{"after a cut reply with few calls left", []certScriptCall{plan("기록 읽기"), read("ref-one"), {"record_observation", record, nil}}, 2, 4,
			[]string{"plan", "all", "all", "record"}},
		// It has said what it has to say, and may leave it at that.
		{"after a record", []certScriptCall{plan("기록 읽기"), read("ref-one"), {"record_observation", record, nil}, {}, done}, 0, 0,
			[]string{"plan", "all", "all", "record if any", "plan"}},
		{"after a record and another read", []certScriptCall{plan("기록 읽기"), {"record_observation", record, nil}, read("ref-two"), {"record_observation", record, nil}, done}, 0, 0,
			[]string{"plan", "all", "all", "record", "plan"}},
		// The calls of the question end before the round does.
		{"with few calls left", []certScriptCall{plan("기록 읽기"), read("ref-one"), {"record_observation", record, nil}}, 0, 3,
			[]string{"plan", "all", "record"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := certFixture()
			opts.Budget.MaxModelCalls = test.calls
			p := &toolsProvider{cutProvider: cutProvider{certScriptProvider: certScriptProvider{t: t, script: test.script}, after: test.cut - 1, cut: test.cut == 0}}
			opts.Provider = p
			report, err := RunInvestigation(t.Context(), opts)
			if spent := test.calls > 0; errors.Is(err, ErrInvestigationBudget) != spent || (report.Status == "completed") == spent || len(report.Observations) == 0 {
				t.Fatalf("%s %v with %d observations", report.Status, err, len(report.Observations))
			}
			if !slices.Equal(p.offered, test.want) {
				t.Errorf("offered %q, want %q", p.offered, test.want)
			}
		})
	}
}

// toolsProvider notes which tools every reply could use, and whether the model
// was told that a reply is its last.
type toolsProvider struct {
	cutProvider
	offered []string
}

func (p *toolsProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	names := []string{}
	for _, tool := range req.Tools {
		names = append(names, tool.Name)
	}
	offered := map[string]string{"plan_investigation": "plan", "record_observation": "record", "search_evidence read_evidence record_observation": "all"}[strings.Join(names, " ")]
	last := req.Messages[len(req.Messages)-1]
	said := last.Content[len(last.Content)-1].Text
	if strings.Contains(said, "마지막 답") != (offered == "record") {
		offered += " but told otherwise"
	}
	if last.Role != llm.RoleUser || offered == "record" && last.Content[0].Type != llm.BlockToolResult {
		offered += " without the results"
	}
	if strings.Contains(said, "끝내세요") {
		offered += " if any"
	}
	p.offered = append(p.offered, offered)
	return p.cutProvider.Complete(ctx, req)
}

// A model that has seen lines 20 to 25 of a log asks for line 26. The record is
// there, so it gets it. A name that no record has costs the others nothing.
func TestAnyKeptRecordCanBeRead(t *testing.T) {
	opts := certFixture()
	refs := outsideRecords(&opts, 3, `{"path":"/ftp/a.txt"}`)
	r := newInvestigatorRun(opts, investigatorBudget(InvestigatorBudget{}))
	r.provider = &investigatorProvider{budget: r.report.Budget, maxOutput: 2048}
	for _, e := range opts.Collection.Events {
		r.events[e.Ref] = e
	}
	out := certCall(t, r.readTool(), refsInput([]string{refs[0], "no-such-record", refs[2]}))
	var rows []struct {
		Ref     string   `json:"ref"`
		Unknown []string `json:"unknown_refs"`
	}
	if err := json.Unmarshal([]byte(out.Flatten()), &rows); err != nil || len(rows) != 3 || rows[0].Ref != refs[0] || rows[1].Ref != refs[2] || !slices.Equal(rows[2].Unknown, []string{"no-such-record"}) {
		t.Fatalf("%v: %s", err, out.Flatten())
	}
	r.delivered()
	if !r.fullSeen[refs[0]] || r.fullSeen[refs[1]] || !r.fullSeen[refs[2]] {
		t.Errorf("read: %v", r.fullSeen)
	}
	if out := certCall(t, r.readTool(), refsInput([]string{"no-such-record"})); !out.IsError {
		t.Errorf("a record that does not exist was read: %s", out.Flatten())
	}
}
