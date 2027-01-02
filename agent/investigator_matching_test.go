package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/investigation"
	"github.com/Autumn-27/norma/llm"
)

func toolRequires(t *testing.T, r *investigatorRun) []string {
	t.Helper()
	raw, _ := json.Marshal(r.observationTool().InputSchema())
	var schema struct {
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	return schema.Required
}

func TestObservationNamesTheRecordsThatShowTheBehaviour(t *testing.T) {
	r := certTestRun(t)
	r.opts.AskMatching = true
	if !slices.Contains(toolRequires(t, r), "matching_refs") {
		t.Fatal("the model is not told to name the matching records")
	}
	if out := certCall(t, r.searchTool(), `{}`); out.IsError {
		t.Fatal(out.Flatten())
	}
	if out := certCall(t, r.readTool(), `{"refs":["ref-one","ref-two"]}`); out.IsError {
		t.Fatal(out.Flatten())
	}
	r.delivered()
	if out := certCall(t, r.observationTool(), `{"kind":"observed","summary":"SQL 구문이 없습니다.","evidence_refs":["ref-one"]}`); !out.IsError || !strings.Contains(out.Flatten(), "matching_refs") {
		t.Fatalf("not stated: %s", out.Flatten())
	}
	for _, input := range []string{
		`{"kind":"observed","summary":"SQL 구문이 없습니다.","evidence_refs":["ref-one"],"matching_refs":[]}`,
		`{"kind":"observed","summary":"파일 요청","evidence_refs":["ref-one","ref-two"],"matching_refs":["ref-one"]}`,
		`{"kind":"insufficient_data","summary":"인증 로그가 없습니다.","next_steps":["인증 로그 수집"]}`,
	} {
		if out := certCall(t, r.observationTool(), input); out.IsError {
			t.Fatal(out.Flatten())
		}
	}
	got := r.report.Observations
	if len(got) != 3 || len(got[0].MatchingRefs) != 0 || !slices.Equal(got[1].MatchingRefs, []string{"ref-one"}) {
		t.Fatalf("%+v", got)
	}
	// The next round reads the observations as JSON. "Looked and found none"
	// must not read like "found".
	if raw, _ := json.Marshal(got[0]); !strings.Contains(string(raw), `"matching_refs":[]`) {
		t.Errorf("the empty answer is lost: %s", raw)
	}
	if raw, _ := json.Marshal(got[2]); strings.Contains(string(raw), "matching_refs") {
		t.Errorf("a gap answers no question: %s", raw)
	}
}

func TestOtherInvestigationsKeepTheirObservationContract(t *testing.T) {
	if r := certTestRun(t); slices.Contains(toolRequires(t, r), "matching_refs") {
		t.Fatal("finding investigations changed")
	}
}

func TestReviewedCountsOnlyWholeOriginals(t *testing.T) {
	opts := certFixture()
	opts.AskMatching = true
	long := opts.Collection.Events[0]
	long.Ref, long.ID, long.Raw = "ref-long", "event-long", `{"path":"/ftp/a.txt","body":"`+strings.Repeat("x", 5000)+`"}`
	opts.Collection.Events = append(opts.Collection.Events, long)
	script := certHappyScript()[:4]
	script[2].input = `{"refs":["ref-one","ref-long"]}`
	script[3].input = `{"kind":"observed","summary":"파일 요청","evidence_refs":["ref-one"],"matching_refs":["ref-one"]}`
	script = append(script, certScriptCall{"plan_investigation", `{"action":"complete","reason":"확인을 마쳤습니다.","evidence_refs":["ref-one"]}`, nil})
	opts.Provider = &certScriptProvider{t: t, script: script}
	report, err := RunInvestigation(t.Context(), opts)
	if err != nil || report.Status != "completed" {
		t.Fatalf("%+v %v", report, err)
	}
	if slices.Contains(report.ReviewedRefs, "ref-long") || !slices.Contains(report.ReviewedRefs, "ref-one") {
		t.Fatalf("reviewed=%v", report.ReviewedRefs)
	}
}

// Without the list the model stops after the three previews, and "not seen"
// can never be concluded.
func TestWorkerIsToldWhichOutsideRecordsAreStillUnread(t *testing.T) {
	r := certTestRun(t)
	r.opts.AskMatching = true
	for i := range 24 {
		e := r.opts.Collection.Events[0]
		e.Ref, e.Raw, e.KnownARTEX = fmt.Sprintf("ref-more-%02d", i), `{"path":"/ftp/more"}`, i == 0
		r.events[e.Ref] = e
	}
	var in struct {
		Unread struct {
			Count int      `json:"count"`
			Refs  []string `json:"refs"`
		} `json:"unread_outside_records"`
	}
	if err := json.Unmarshal([]byte(r.workerInput(t.Context(), InvestigatorIntent{ID: "intent-1"})), &in); err != nil {
		t.Fatal(err)
	}
	unread := 0
	for ref, e := range r.events {
		if !e.KnownARTEX && !r.fullSeen[ref] {
			unread++
		}
	}
	if in.Unread.Count != unread || len(in.Unread.Refs) != 20 || slices.Contains(in.Unread.Refs, "ref-more-00") {
		t.Fatalf("%+v want %d", in.Unread, unread)
	}
	// Without a sample of it, a listed record is only a name until it is read.
	named := slices.IndexFunc(in.Unread.Refs, func(ref string) bool { return !r.seen[ref] })
	if named < 0 {
		t.Fatal("every listed record was shown as a sample")
	}
	ref := in.Unread.Refs[named]
	if out := certCall(t, r.observationTool(), fmt.Sprintf(`{"kind":"inferred","summary":"x","evidence_refs":[%q],"matching_refs":[],"alternatives":["y"]}`, ref)); !out.IsError {
		t.Fatal("a record nobody read was cited")
	}
	if out := certCall(t, r.readTool(), refsInput([]string{ref})); out.IsError {
		t.Fatal("a listed record cannot be read: " + out.Flatten())
	}
	r.delivered()
	if !r.fullSeen[ref] {
		t.Fatal("reading a whole original did not count")
	}
}

func TestSearchFindsAnEncodedPath(t *testing.T) {
	r := certTestRun(t)
	e := r.events["ref-one"]
	e.Path = "/ftp/..%2f..%2fetc/passwd"
	r.events[e.Ref] = e
	if out := certCall(t, r.searchTool(), `{"path_contains":"../../ETC/passwd"}`); out.IsError || !strings.Contains(out.Flatten(), "ref-one") || strings.Contains(out.Flatten(), "ref-two") {
		t.Fatal(out.Flatten())
	}
}

// A record may keep its path under a name the mapping does not know.
func TestSearchFindsAPathThatOnlyTheOriginalShows(t *testing.T) {
	r := certTestRun(t)
	r.opts.Collection.Scope.PathPrefix, r.report.Scope.PathPrefix = "", ""
	e := r.events["ref-one"]
	e.Path, e.Raw = "", `{"request_uri":"/%61dmin/export?all=1"}`
	r.events[e.Ref] = e
	if out := certCall(t, r.searchTool(), `{"path_contains":"/admin"}`); out.IsError || !strings.Contains(out.Flatten(), "ref-one") || strings.Contains(out.Flatten(), "ref-two") {
		t.Fatal(out.Flatten())
	}
}

// A scope names a path the ordinary way; the client did not have to.
func TestRecordsOfAScopeAreKeptHoweverTheyAreSpelled(t *testing.T) {
	r := certTestRun(t)
	e := r.events["ref-one"]
	for path, want := range map[string]bool{"//ftp/a": true, "/FTP/a": true, "/%2566tp/a": true, "/x/../ftp/a": true, "/ftpx": false, "": false} {
		e.Path = path
		if r.inScope(e, r.report.Scope) != want {
			t.Errorf("%q in scope: %v", path, !want)
		}
	}
}

// outsideRecords adds n outside records with the given original to a fixture.
func outsideRecords(opts *InvestigatorOptions, n int, raw string) []string {
	refs := []string{}
	for i := range n {
		e := opts.Collection.Events[0]
		e.Ref, e.ID, e.Raw, e.Timestamp = fmt.Sprintf("ref-%02d", i), fmt.Sprintf("event-%02d", i), raw, e.Timestamp.Add(time.Duration(i)*time.Second)
		opts.Collection.Events = append(opts.Collection.Events, e)
		refs = append(refs, e.Ref)
	}
	return refs
}

func refsInput(refs []string) string {
	raw, _ := json.Marshal(map[string]any{"refs": refs})
	return string(raw)
}

// readingScript plays rounds in which the worker reads the next ten records and
// then says what observation holds; an empty one leaves it at a remark.
func readingScript(refs []string, observations ...string) []certScriptCall {
	script := []certScriptCall{}
	for i, observation := range observations {
		script = append(script, certScriptCall{"plan_investigation", fmt.Sprintf(`{"action":"investigate","reason":"남은 기록","hypothesis":"있을 수 있다","objective":"기록 읽기 %d"}`, i), nil})
		for _, from := range []int{i * 10, i*10 + 5} {
			if from < len(refs) {
				script = append(script, certScriptCall{"read_evidence", refsInput(refs[from:min(from+5, len(refs))]), nil})
			}
		}
		if observation != "" {
			script = append(script, certScriptCall{"record_observation", observation, nil})
		}
		if observation == "" || i*10+5 >= len(refs) {
			script = append(script, certScriptCall{}) // turns are left: it stops by itself
		}
	}
	return script
}

// The last round leaves no turn for the planner. When everything was read by
// then and the worker has said what it shows, the question is answered.
func TestTheLastRoundCanAnswerTheQuestion(t *testing.T) {
	const absent = `{"kind":"observed","summary":"묻는 행동이 없습니다.","evidence_refs":["ref-00"],"matching_refs":[]}`
	const missing = `{"kind":"insufficient_data","summary":"본문이 로그에 없습니다.","next_steps":["본문 로그"]}`
	for _, test := range []struct {
		name    string
		records int
		last    string
		status  string
	}{
		{"all read", 30, absent, "completed"},
		{"one left", 31, absent, "budget_exhausted"},
		{"data missing", 30, missing, "budget_exhausted"},
		{"all read before the data was missed", 20, missing, "budget_exhausted"},
		{"all read before a round without an answer", 20, "", "budget_exhausted"},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := certFixture()
			opts.AskMatching, opts.Budget = true, InvestigatorBudget{MaxRounds: 3, MaxModelCalls: 24}
			refs := outsideRecords(&opts, test.records, `{"path":"/ftp/a.txt"}`)
			opts.Collection.Events = opts.Collection.Events[2:] // only the numbered ones
			opts.Provider = &certScriptProvider{t: t, script: readingScript(refs, absent, absent, test.last)}
			report, err := RunInvestigation(t.Context(), opts)
			if err != nil || report.Status != test.status || len(report.Intents) != 3 {
				t.Fatalf("%s %v: %d rounds, %d of %d read", report.Status, err, len(report.Intents), len(report.ReviewedRefs), test.records)
			}
		})
	}
}

// The planner decides whether to go on, so it has to know what is still unread.
func TestPlannerKnowsHowManyRecordsAreUnread(t *testing.T) {
	r := certTestRun(t)
	for i := range 14 {
		e := r.opts.Collection.Events[0]
		e.Ref = fmt.Sprintf("ref-more-%02d", i)
		r.events[e.Ref] = e
	}
	r.fullSeen["ref-more-00"], r.rawSeen["ref-more-01"], r.clipped["ref-more-01"] = true, true, true
	if strings.Contains(r.plannerInput(), "unread_outside_records") {
		t.Fatal("an investigation that asks for no matching records counts them")
	}
	r.opts.AskMatching = true
	var in struct {
		Unread map[string]int `json:"unread_outside_records"`
	}
	if err := json.Unmarshal([]byte(r.plannerInput()), &in); err != nil || in.Unread["count"] != 13 || in.Unread["too_long"] != 1 {
		t.Fatalf("%+v %v", in.Unread, err)
	}
}

// A round reads ten records at most, so reading on is the same task again. It is
// refused only when it has nothing left to read: a planner gets one try.
func TestReadingOnIsNotARepeatedTask(t *testing.T) {
	const plan = `{"action":"investigate","reason":"확인","hypothesis":"있을 수 있다","objective":"남은 기록 읽기"}`
	r := certTestRun(t)
	r.opts.AskMatching = true
	r.report.Intents = []InvestigatorIntent{{ID: "intent-1", Objective: "남은 기록 읽기"}}
	if out := certCall(t, r.planTool(), plan); out.IsError {
		t.Fatalf("a record is still unread: %s", out.Flatten())
	}
	r.decision, r.fullSeen["ref-one"] = nil, true
	if out := certCall(t, r.planTool(), plan); !out.IsError {
		t.Fatal("the same task was accepted with nothing left to read")
	}
	r.opts.AskMatching = false
	delete(r.fullSeen, "ref-one")
	if out := certCall(t, r.planTool(), plan); !out.IsError {
		t.Fatal("other investigations do not read record by record")
	}
}

// What an observation says is in the request already, as the call that made it.
func TestObservationResultDoesNotRepeatTheObservation(t *testing.T) {
	r := certTestRun(t)
	r.rawSeen["ref-one"], r.seen["ref-one"] = true, true
	text := strings.Repeat("가", 160)
	out := certCall(t, r.observationTool(), fmt.Sprintf(`{"kind":"observed","summary":%q,"evidence_refs":["ref-one"],"alternatives":[%q],"next_steps":[%q]}`, text, text, text))
	if out.IsError || strings.Contains(out.Flatten(), text) || !strings.Contains(out.Flatten(), "observation-1") {
		t.Fatal(out.Flatten())
	}
}

// Only what the logs show about others is an answer that may rest on everything
// read so far: a guess is none, and ARTEX's own requests say nothing.
func TestOnlyAnObservationOfOthersCountsAsReviewed(t *testing.T) {
	for input, want := range map[string]int{
		`{"kind":"observed","summary":"x","evidence_refs":["ref-one"],"matching_refs":[]}`:                      2,
		`{"kind":"observed","summary":"x","evidence_refs":["ref-two"],"matching_refs":[]}`:                      0,
		`{"kind":"inferred","summary":"x","evidence_refs":["ref-one"],"matching_refs":[],"alternatives":["y"]}`: 0,
	} {
		r := certTestRun(t)
		r.opts.AskMatching = true
		for ref := range r.events {
			r.seen[ref], r.rawSeen[ref], r.fullSeen[ref] = true, true, true
		}
		if out := certCall(t, r.observationTool(), input); out.IsError {
			t.Fatal(out.Flatten())
		}
		if len(r.report.ReviewedRefs) != want {
			t.Errorf("%s: %v", input, r.report.ReviewedRefs)
		}
	}
}

// The tools of a session's last turn still run, but nobody reads their result.
// And what is read after "it is not there" was said does not support it.
func TestReviewedCountsOnlyWhatTheModelReceivedBeforeItSpoke(t *testing.T) {
	const absent = `{"kind":"observed","summary":"묻는 행동이 없습니다.","evidence_refs":["ref-00"],"matching_refs":[]}`
	for _, test := range []struct {
		name   string
		script []certScriptCall
	}{
		{"last turn", []certScriptCall{
			{"read_evidence", `{"refs":["ref-00"]}`, nil}, {"record_observation", absent, nil}, {"read_evidence", `{"refs":["ref-01"]}`, nil},
		}},
		{"later round", []certScriptCall{
			{"read_evidence", `{"refs":["ref-00"]}`, nil}, {"record_observation", absent, nil}, {},
			{"plan_investigation", `{"action":"investigate","reason":"남은 기록","hypothesis":"더 있을 수 있다","objective":"남은 기록 읽기"}`, nil},
			{"read_evidence", `{"refs":["ref-01"]}`, nil}, {},
		}},
		{"asked for in a last turn, said again in a later round", []certScriptCall{
			{"read_evidence", `{"refs":["ref-00"]}`, nil}, {"record_observation", absent, nil}, {"read_evidence", `{"refs":["ref-01"]}`, nil},
			{"plan_investigation", `{"action":"investigate","reason":"남은 기록","hypothesis":"더 있을 수 있다","objective":"남은 기록 읽기"}`, nil},
			{"record_observation", absent, nil}, {},
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := certFixture()
			opts.AskMatching = true
			outsideRecords(&opts, 2, `{"path":"/ftp/a.txt","body":"`+strings.Repeat("x", 1300)+`"}`) // too long for a preview
			script := append(certHappyScript()[:1:1], test.script...)
			script = append(script, certScriptCall{"plan_investigation", `{"action":"complete","reason":"확인을 마쳤습니다."}`, nil})
			opts.Provider = &certScriptProvider{t: t, script: script}
			// The list of unread records names them, so the script can read them at once.
			report, err := RunInvestigation(t.Context(), opts)
			if err != nil || report.Status != "completed" || len(report.Observations) == 0 {
				t.Fatalf("%+v %v", report, err)
			}
			if !slices.Contains(report.ReviewedRefs, "ref-00") || slices.Contains(report.ReviewedRefs, "ref-01") {
				t.Fatalf("reviewed=%v", report.ReviewedRefs)
			}
		})
	}
}

// A round is a conversation of its own. What the one before read and then said
// nothing about has to be given again: "it is not there" would otherwise rest on
// records that the model saying so has never seen.
func TestWhatARoundSaysNothingAboutIsReadAgain(t *testing.T) {
	const absent = `{"kind":"observed","summary":"묻는 행동이 없습니다.","evidence_refs":["ref-00"],"behavior_shown":false,"matching_refs":[]}`
	all := []string{}
	for i := range 10 {
		all = append(all, fmt.Sprintf("ref-%02d", i))
	}
	read := func(from, to int) certScriptCall {
		return certScriptCall{"read_evidence", refsInput(all[from:to]), nil}
	}
	record := certScriptCall{"record_observation", absent, nil}
	for _, test := range []struct {
		name          string
		first, second []certScriptCall // the two rounds, after their plans
		together      int              // this reply makes the call after it too
		left          int              // unread when the second round begins
		reviewed      []string
	}{
		{"a remark", []certScriptCall{read(0, 10), {}}, []certScriptCall{read(0, 5), record, {}}, 0, 10, all[:5]},
		{"a refused observation", []certScriptCall{read(0, 10), {}, {"record_observation", `{"kind":"observed","summary":""}`, nil}}, []certScriptCall{read(0, 5), record, {}}, 0, 10, all[:5]},
		{"read after the observation", []certScriptCall{read(0, 5), record, read(5, 10)}, []certScriptCall{record, {}}, 0, 5, all[:5]},
		{"read and seen after the observation", []certScriptCall{read(0, 5), read(5, 10), record, {}}, []certScriptCall{record, {}}, 3, 5, all[:5]},
		{"read again without a word", []certScriptCall{read(0, 10), record, {}}, []certScriptCall{read(0, 5), {}}, 0, 0, all},
		{"all said", []certScriptCall{read(0, 5), read(5, 10), record}, []certScriptCall{record, {}}, 0, 0, all},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := certFixture()
			opts.AskMatching = true
			outsideRecords(&opts, 10, `{"path":"/ftp/a.txt","body":"`+strings.Repeat("x", 1300)+`"}`) // too long for a preview
			opts.Collection.Events = opts.Collection.Events[2:]
			plan := func(n int) certScriptCall {
				return certScriptCall{"plan_investigation", fmt.Sprintf(`{"action":"investigate","reason":"남은 기록","hypothesis":"있을 수 있다","objective":"기록 읽기 %d"}`, n), nil}
			}
			script := append(append([]certScriptCall{plan(1)}, test.first...), plan(2))
			script = append(append(script, test.second...), certScriptCall{"plan_investigation", `{"action":"complete","reason":"확인을 마쳤습니다."}`, nil})
			p := &togetherProvider{askedProvider: askedProvider{certScriptProvider: certScriptProvider{t: t, script: script}}, at: test.together}
			opts.Provider = p
			report, err := RunInvestigation(t.Context(), opts)
			if err != nil || report.Status != "completed" {
				t.Fatalf("%+v %v", report, err)
			}
			second := slices.IndexFunc(p.asked, func(asked string) bool {
				return strings.Contains(asked, "raw_previews") && strings.Contains(asked, "기록 읽기 2")
			})
			if want := fmt.Sprintf(`unread_outside_records\":{\"count\":%d,`, test.left); second < 0 || !strings.Contains(p.asked[second], want) {
				t.Errorf("the second round is not told %s", want)
			}
			if !slices.Equal(report.ReviewedRefs, test.reviewed) {
				t.Errorf("reviewed=%v", report.ReviewedRefs)
			}
		})
	}
}

// The same goes for a record that is too long to be given whole. It only counts as
// read as far as it goes once something has been said after it.
func TestALongRecordIsOfferedUntilSomethingIsSaid(t *testing.T) {
	r := certTestRun(t)
	r.opts.AskMatching = true
	long := r.events["ref-one"]
	long.Raw = `{"path":"/ftp/a.txt","body":"` + strings.Repeat("x", 5000) + `"}`
	r.events = map[string]investigation.Event{"ref-one": long}
	for _, said := range []bool{false, true} {
		if left, cut := r.unread(); len(left) != 1 || cut != 0 {
			t.Fatalf("before the round that says something: %d left, %d too long", len(left), cut)
		}
		if out := certCall(t, r.readTool(), `{"refs":["ref-one"]}`); out.IsError {
			t.Fatal(out.Flatten())
		}
		r.delivered()
		if said {
			if out := certCall(t, r.observationTool(), `{"kind":"observed","summary":"앞부분에는 없습니다.","evidence_refs":["ref-one"],"behavior_shown":false,"matching_refs":[]}`); out.IsError {
				t.Fatal(out.Flatten())
			}
		}
		r.forget()
	}
	if left, cut := r.unread(); len(left) != 0 || cut != 1 {
		t.Fatalf("%d left, %d too long", len(left), cut)
	}
}

// togetherProvider makes two calls of its script in one reply.
type togetherProvider struct {
	askedProvider
	at int // the reply, counted from one
}

func (p *togetherProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	m, stop, u, err := p.askedProvider.Complete(ctx, req)
	if err == nil && p.calls == p.at {
		c := p.script[p.calls]
		p.calls++
		m.Content = append(m.Content, llm.ContentBlock{Type: llm.BlockToolUse, ID: fmt.Sprintf("call-%d", p.calls), Name: c.tool, Input: json.RawMessage(c.input)})
	}
	return m, stop, u, err
}

// Reading the next records and recording the ones before in one reply leaves the
// next ones to be recorded. The last reply of the round must not be told that it
// may end.
func TestReadingOnWhileRecordingIsNotDone(t *testing.T) {
	const record = `{"kind":"observed","summary":"요청이 있다","evidence_refs":["ref-one"]}`
	for _, test := range []struct {
		name string
		two  []certScriptCall
	}{
		{"read first", []certScriptCall{{"read_evidence", `{"refs":["ref-two"]}`, nil}, {"record_observation", record, nil}}},
		{"record first", []certScriptCall{{"record_observation", record, nil}, {"read_evidence", `{"refs":["ref-two"]}`, nil}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := certFixture()
			script := []certScriptCall{{"plan_investigation", `{"action":"investigate","reason":"확인","hypothesis":"있을 수 있다","objective":"기록 읽기"}`, nil}, {"read_evidence", `{"refs":["ref-one"]}`, nil}}
			script = append(append(script, test.two...), certScriptCall{"record_observation", record, nil}, certScriptCall{"plan_investigation", `{"action":"complete","reason":"확인함"}`, nil})
			p := &togetherProvider{askedProvider: askedProvider{certScriptProvider: certScriptProvider{t: t, script: script}}, at: 3}
			opts.Provider = p
			if report, err := RunInvestigation(t.Context(), opts); err != nil || len(report.Observations) != 2 || len(p.asked) != 5 {
				t.Fatalf("%+v %v", report, err)
			}
			if last := p.asked[3]; !strings.Contains(last, "지금까지 읽은 내용으로 record_observation") {
				t.Errorf("the last reply is told: %s", last[strings.LastIndex(last, "이번 회차의 마지막"):])
			}
		})
	}
}

// The harness cuts a tool result of more than 30,000 bytes in the middle. A
// record that did not fit was not read.
func TestReadingReturnsOnlyTheRecordsThatFit(t *testing.T) {
	// The first original fills the next request, the second the tool result.
	for _, raw := range []string{strings.Repeat(`\"q\"`, 650), strings.Repeat(`x"`, investigation.MaxReadBytes/2)} {
		readingFits(t, raw)
	}
}

func readingFits(t *testing.T, raw string) {
	t.Helper()
	opts := certFixture()
	refs := outsideRecords(&opts, 5, raw)
	r := newInvestigatorRun(opts, investigatorBudget(InvestigatorBudget{}))
	r.provider = &investigatorProvider{budget: r.report.Budget, maxOutput: 2048}
	for _, e := range opts.Collection.Events {
		r.events[e.Ref], r.seen[e.Ref] = e, true
	}
	out := certCall(t, r.readTool(), refsInput(refs)).Flatten()
	var rows []struct {
		Ref     string   `json:"ref"`
		Omitted []string `json:"omitted_refs"`
	}
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(out) > 30000 {
		t.Fatalf("%d bytes: %v", len(out), err)
	}
	last := rows[len(rows)-1]
	if len(rows) < 2 || len(last.Omitted) == 0 || len(rows)-1+len(last.Omitted) != len(refs) {
		t.Fatalf("%d rows, omitted %v", len(rows), last.Omitted)
	}
	r.delivered()
	for i, ref := range refs {
		if r.fullSeen[ref] != (i < len(rows)-1) {
			t.Errorf("%s: read=%v", ref, r.fullSeen[ref])
		}
	}
}

// Ordinary records of 3 to 4 KB must not push a request over its limit, which
// ends the whole hunt.
func TestReadingLongRecordsDoesNotEndTheRun(t *testing.T) {
	opts := certFixture()
	opts.AskMatching = true
	refs := outsideRecords(&opts, 12, `{"path":"/ftp/a.txt","http":{`+strings.Repeat(`"header":"value: text",`, 160)+`"version":"1.1"}}`)
	script := append(certHappyScript()[:1:1],
		certScriptCall{"read_evidence", refsInput(refs[:5]), nil},
		certScriptCall{"read_evidence", refsInput(refs[5:10]), nil},
		certScriptCall{"record_observation", `{"kind":"observed","summary":"묻는 행동이 없습니다.","evidence_refs":["ref-00"],"matching_refs":[]}`, nil},
		certScriptCall{"plan_investigation", `{"action":"complete","reason":"확인을 마쳤습니다."}`, nil})
	opts.Provider = &certScriptProvider{t: t, script: script}
	report, err := RunInvestigation(t.Context(), opts)
	if err != nil || report.Status != "completed" || len(report.Observations) != 1 {
		t.Fatalf("%s %v %d", report.Status, err, len(report.Observations))
	}
	if !slices.Contains(report.ReviewedRefs, "ref-04") {
		t.Fatalf("reviewed=%v", report.ReviewedRefs)
	}
}

// playedProvider answers with what the test makes of a request.
type playedProvider struct {
	certScriptProvider
	play func(llm.CompletionRequest) (tool, input string)
}

func (p *playedProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	tool, input := p.play(req)
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("call-%d", p.calls), Name: tool, Input: json.RawMessage(input)}}}, "tool_use", llm.Usage{InputTokens: 5, OutputTokens: 5}, nil
}

// An investigation ends when its tokens do. What a round reads has to leave it
// enough of them to say what was in there.
func TestReadingLeavesTokensToRecordIt(t *testing.T) {
	for _, order := range [][2]string{{"search", "read"}, {"read", "read"}, {"read", "search"}} {
		t.Run(order[0]+" and "+order[1], func(t *testing.T) { testReadingLeavesTokens(t, order) })
	}
}

func testReadingLeavesTokens(t *testing.T, order [2]string) {
	t.Helper()
	opts := certFixture()
	refs := outsideRecords(&opts, 40, `{"path":"/ftp/a.txt","body":"`+strings.Repeat("x", 1960)+`"}`)
	given := regexp.MustCompile(`\\"ref\\":\\"(ref-\d+)\\"`)
	round, step, at := 0, 0, 0
	asked := []string{}
	opts.Provider = &playedProvider{play: func(req llm.CompletionRequest) (string, string) {
		if slices.ContainsFunc(req.Tools, func(tool llm.ToolSchema) bool { return tool.Name == "plan_investigation" }) {
			round, step = round+1, 0
			return "plan_investigation", fmt.Sprintf(`{"action":"investigate","reason":"남은 기록","hypothesis":"있을 수 있다","objective":"기록 읽기 %d"}`, round)
		}
		page := 20 * ((round - 1) % 2)
		if step++; step <= 2 && len(req.Tools) > 1 {
			if order[step-1] == "search" {
				return "search_evidence", fmt.Sprintf(`{"offset":%d}`, page)
			}
			asked, at = refs[at%len(refs):][:10], at+10
			return "read_evidence", refsInput(asked)
		}
		// A search lists records too, but only what was read may be cited.
		body, _ := json.Marshal(req.Messages)
		cited := []string{}
		for _, found := range given.FindAllSubmatch(body, -1) {
			if ref := string(found[1]); slices.Contains(asked, ref) && !slices.Contains(cited, ref) {
				cited = append(cited, ref)
			}
		}
		raw, _ := json.Marshal(map[string]any{"kind": "observed", "summary": "평범한 요청입니다.", "evidence_refs": cited[:min(len(cited), 5)]})
		return "record_observation", string(raw)
	}}
	report, _ := RunInvestigation(t.Context(), opts)
	if len(report.Intents) < 2 || len(report.Observations) != len(report.Intents) {
		t.Errorf("%d rounds have read something and %d have said so, with %d of %d tokens", len(report.Intents), len(report.Observations), report.Usage.ReservedTokens, report.Budget.MaxTokens)
	}
}

// A round can read twice. It is offered what it can read, and nothing of it is
// lost when ten long records do not fit one result.
func TestARoundIsOfferedWhatItCanRead(t *testing.T) {
	r := certTestRun(t)
	r.opts.AskMatching = true
	r.events = map[string]investigation.Event{}
	opts := certFixture()
	outsideRecords(&opts, 25, `{"path":"/ftp/a.txt","body":"`+strings.Repeat("x", 3900)+`"}`)
	for _, e := range opts.Collection.Events[2:] {
		r.events[e.Ref] = e
	}
	offered := r.unreadOutside()["refs"].([]string)
	if len(offered) != 20 {
		t.Fatalf("%d records are offered", len(offered))
	}
	r.provider = &investigatorProvider{budget: r.report.Budget, maxOutput: 2048}
	out := certCall(t, r.readTool(), refsInput(offered[:10]))
	var rows []struct {
		Ref     string   `json:"ref"`
		Omitted []string `json:"omitted_refs"`
	}
	if err := json.Unmarshal([]byte(out.Flatten()), &rows); err != nil || len(out.Flatten()) > investigatorResultBytes {
		t.Fatalf("%v, %d bytes", err, len(out.Flatten()))
	}
	given := []string{}
	for _, row := range rows {
		if row.Ref != "" {
			given = append(given, row.Ref)
		}
		given = append(given, row.Omitted...)
	}
	if !slices.Equal(given, offered[:10]) || len(rows) < 5 || len(rows) > 9 {
		t.Errorf("%d rows: %v", len(rows), given)
	}
}

// A page that does not fit is cut where the next one starts.
func TestSearchPagesFitTheNextRequest(t *testing.T) {
	r := certTestRun(t)
	opts := certFixture()
	outsideRecords(&opts, 20, `{"path":"/ftp/a.txt"}`)
	for _, e := range opts.Collection.Events {
		r.events[e.Ref] = e
	}
	r.provider.size = investigatorRequestBytes - investigatorRequestSpare - 6000
	seen := map[string]bool{}
	page := struct {
		Events []investigation.Event `json:"events"`
		Next   int                   `json:"next_offset"`
		More   bool                  `json:"has_more"`
	}{More: true}
	for page.More {
		out := certCall(t, r.searchTool(), fmt.Sprintf(`{"offset":%d}`, page.Next))
		if out.IsError {
			t.Fatal(out.Flatten())
		}
		if json.Unmarshal([]byte(out.Flatten()), &page) != nil || len(page.Events) == 0 {
			t.Fatal(out.Flatten())
		}
		if escaped, _ := json.Marshal(out.Flatten()); len(escaped) > 6000 {
			t.Fatalf("%d bytes do not fit", len(escaped))
		}
		for _, e := range page.Events {
			seen[e.Ref] = true
		}
		r.provider.given = 0 // the next request takes them along
	}
	if len(seen) != len(r.events) {
		t.Fatalf("%d of %d records", len(seen), len(r.events))
	}
	// With no room left the page is not used up.
	r.provider.given = 6000
	if out := certCall(t, r.searchTool(), `{"path_contains":"a.txt"}`); !strings.Contains(out.Flatten(), "record_observation") {
		t.Fatal(out.Flatten())
	}
	r.provider.given = 0
	if out := certCall(t, r.searchTool(), `{"path_contains":"a.txt"}`); out.IsError || !strings.Contains(out.Flatten(), "ref-one") {
		t.Fatal(out.Flatten())
	}
}

// What a question does not ask about, and what cannot be read further, must not
// take the places of the records that still have to be read.
func TestUnreadListHoldsTheRecordsWorthReading(t *testing.T) {
	r := certTestRun(t)
	r.opts.AskMatching = true
	r.opts.Fits = func(e investigation.Event) bool { return strings.HasSuffix(e.Path, ".php") }
	r.events = map[string]investigation.Event{}
	opts := certFixture()
	refs := outsideRecords(&opts, 12, `{"path":"/ftp/index.php","body":"`+strings.Repeat("x", investigation.MaxReadBytes)+`"}`)
	for i, e := range opts.Collection.Events[2:] {
		e.Path = "/ftp/index.php"
		if i == 11 {
			e.Raw = `{"path":"/ftp/index.php"}`
		}
		r.events[e.Ref] = e
	}
	other := opts.Collection.Events[0]
	r.events[other.Ref] = other // earlier, but not a .php request
	unread := r.unreadOutside()
	if unread["count"] != 12 || slices.Contains(unread["refs"].([]string), other.Ref) {
		t.Fatalf("%v", unread)
	}
	for _, chunk := range [][]string{refs[:5], refs[5:10]} {
		if out := certCall(t, r.readTool(), refsInput(chunk)); out.IsError {
			t.Fatal(out.Flatten())
		}
		r.provider.given = 0
		r.delivered()
	}
	unread = r.unreadOutside()
	if unread["count"] != 2 || !slices.Contains(unread["refs"].([]string), "ref-11") || unread["too_long"] != 10 {
		t.Fatalf("%v", unread)
	}
}

// The planner knows which logs are missing; a verdict on the question needs it.
func TestDecisionKeepsTheLogsItNeeds(t *testing.T) {
	opts := certFixture()
	opts.AskMatching = true
	script := certHappyScript()[:4]
	script[3].input = `{"kind":"observed","summary":"파일 요청","evidence_refs":["ref-one"],"matching_refs":[]}`
	script = append(script, certScriptCall{"plan_investigation", `{"action":"insufficient_data","reason":"업로드 원문이 없습니다","needed_logs":["업로드 본문 로그"]}`, nil})
	provider := &certScriptProvider{t: t, script: script}
	opts.Provider = provider
	report, err := RunInvestigation(t.Context(), opts)
	if err != nil || len(report.Decisions) != 2 || !slices.Equal(report.Decisions[1].NeededLogs, []string{"업로드 본문 로그"}) {
		t.Fatalf("%+v %v", report.Decisions, err)
	}
	r := certTestRun(t)
	plain := r.plannerInput()
	r.opts.AskMatching = true
	if asked := r.plannerInput(); strings.Contains(plain, "matching_instructions") || !strings.Contains(asked, "matching_instructions") {
		t.Fatal("the planner is not told when a confirmed absence is complete")
	}
}

// A record of a search engine holds its log line in a field as text. Given as it is stored,
// it takes five times the room of the line, and a round ends after a few of them.
func TestARoundTakesInRecordsOfASearchEngine(t *testing.T) {
	line := `{"time":"2026-12-20T13:02:14+09:00","remote_addr":"203.0.113.24","http_host":"www.example.test","request_method":"GET","request_uri":"/ftp/list.php?cmd=list&cate=linux&sort=newest&page=1","status":200,"body_bytes_sent":27640,"http_referer":"https://www.example.test/index.php","http_user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"}`
	document, _ := json.Marshal(map[string]any{"message": line, "method": "GET", "path": "/ftp/list.php", "path_norm": "/ftp/list.php", "path_sql": "/ftp/list.php",
		"query": "cmd=list&cate=linux&sort=newest&page=1", "query_norm": "cmd=list&cate=linux&sort=newest&page=1", "query_sql": "cmd=list&cate=linux&sort=newest&page=1", "source_ip": "203.0.113.24", "status": 200, "response_bytes": 27640,
		"user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36", "event": map[string]any{"dataset": "web.access"}})
	stored, _ := json.Marshal(map[string]any{"_id": "line-6", "_raw": string(document), "_time": "2026-12-20T04:02:14.000Z", "index": "web-access", "sourcetype": "web.access"})
	opts := certFixture()
	opts.AskMatching, opts.Budget = true, InvestigatorBudget{MaxRounds: 2, MaxModelCalls: 24, MaxTokens: 512 << 10}
	opts.Collection.Events = opts.Collection.Events[:1]
	refs := outsideRecords(&opts, 40, string(stored))
	opts.Collection.Events = opts.Collection.Events[1:]
	const absent = `{"kind":"observed","summary":"묻는 행동이 없습니다.","evidence_refs":["ref-00"],"behavior_shown":false,"matching_refs":[]}`
	opts.Provider = &certScriptProvider{t: t, script: []certScriptCall{
		{"plan_investigation", `{"action":"investigate","reason":"기록","hypothesis":"있을 수 있다","objective":"앞의 기록 읽기"}`, nil},
		{"read_evidence", refsInput(refs[:10]), nil}, {"read_evidence", refsInput(refs[10:20]), nil}, {"record_observation", absent, nil},
		{"plan_investigation", `{"action":"investigate","reason":"남은 기록","hypothesis":"있을 수 있다","objective":"뒤의 기록 읽기"}`, nil},
		{"read_evidence", refsInput(refs[20:30]), nil}, {"read_evidence", refsInput(refs[30:]), nil}, {"record_observation", absent, nil},
	}}
	report, err := RunInvestigation(t.Context(), opts)
	if err != nil || report.Status != "completed" || len(report.ReviewedRefs) != len(refs) {
		t.Fatalf("%s %v: %d of %d read", report.Status, err, len(report.ReviewedRefs), len(refs))
	}

	r := newInvestigatorRun(opts, investigatorBudget(opts.Budget))
	r.opts.Collection.Events, r.events[refs[0]] = nil, opts.Collection.Events[0]
	r.workerInput(t.Context(), InvestigatorIntent{})
	if whole := r.pending[refs[0]]; !whole || len(stored) <= 1200 {
		t.Errorf("a preview of %d bytes is whole: %v", len(stored), whole)
	}
}

// A reference is the hash of a source and a line, and a model spells out every character of
// it. With ten records of evidence that show the behaviour, the names alone took most of a
// reply, which was cut before the observation was complete.
func TestAModelIsGivenShortReferences(t *testing.T) {
	first, second := strings.Repeat("a1b2c3d4", 8), strings.Repeat("0f9e8d7c", 8)
	digest := strings.Repeat("5a6b7c8d", 8) + ":9"
	opts := certFixture()
	opts.AskMatching, opts.Budget = true, InvestigatorBudget{MaxRounds: 2, MaxModelCalls: 24, MaxTokens: 512 << 10}
	event := opts.Collection.Events[0]
	opts.Collection.Events = nil
	for i, ref := range []string{first + ":1", first + ":2", second + ":1", second + ":2"} {
		event.Ref, event.ID, event.Raw = ref, fmt.Sprint("event-", i), `{"path":"/ftp/a.txt","image":"`+digest+`"}`
		opts.Collection.Events = append(opts.Collection.Events, event)
	}
	observed := func(matching string) string {
		return `{"kind":"observed","summary":"요청이 있습니다.","evidence_refs":[" 0f9e8d7c:2","a1b2c3d4:1\n"],"behavior_shown":true,"matching_refs":["` + matching + `","` + second + `:2"]}`
	}
	p := &askedProvider{certScriptProvider: certScriptProvider{t: t, script: []certScriptCall{
		{"plan_investigation", `{"action":"investigate","reason":"기록","hypothesis":"있을 수 있다","objective":"읽기","evidence_refs":["a1b2c3d4:1"]}`, nil},
		{"search_evidence", `{"path_contains":"a.txt"}`, nil},
		{"read_evidence", `{"refs":["a1b2c3d4:1","a1b2c3d4:2","0f9e8d7c:1","` + second + `:2"]}`, nil},
		{"record_observation", observed("0f9e8d7c:2 "), nil},
		{"plan_investigation", `{"action":"complete","reason":"끝","evidence_refs":["0f9e8d7c:2"]}`, nil},
	}}}
	opts.Provider = p
	report, err := RunInvestigation(t.Context(), opts)
	if err != nil || report.Status != "completed" || len(report.Observations) != 1 || len(report.Decisions) != 2 {
		t.Fatalf("%s %v: %+v", report.Status, err, report.Observations)
	}
	saved := report.Observations[0]
	if !slices.Equal(saved.MatchingRefs, []string{second + ":2"}) || !slices.Equal(saved.EvidenceRefs, []string{second + ":2", first + ":1"}) ||
		!slices.Equal(report.Intents[0].EvidenceRefs, []string{first + ":1"}) || !slices.Equal(report.Decisions[1].EvidenceRefs, []string{second + ":2"}) || len(report.ReviewedRefs) != 4 {
		t.Errorf("saved %+v, reviewed %v", saved, report.ReviewedRefs)
	}
	for i, asked := range p.asked {
		if i != 3 && (strings.Contains(asked, first) || strings.Contains(asked, second)) { // the fourth repeats what the model has written
			t.Errorf("request %d spells out a hash", i+1)
		}
		if i == 3 && !strings.Contains(asked, digest) {
			t.Errorf("an original was changed: %s", asked)
		}
	}
	if !strings.Contains(p.asked[1], "a1b2c3d4:1") || !strings.Contains(p.asked[4], "0f9e8d7c:2") {
		t.Error("the model is not told the references")
	}

	r := newInvestigatorRun(opts, investigatorBudget(opts.Budget))
	r.events[first+":1"], r.events[first[:8]+strings.Repeat("0", 56)+":1"] = event, event
	if refs := r.full([]string{"a1b2c3d4:1", first + ":1"}); !slices.Equal(refs, []string{"a1b2c3d4:1", first + ":1"}) {
		t.Errorf("one of two records was chosen: %v", refs)
	}
}

// What is cut off a long record is content, not the wrapping of its text. An & in a request
// stays one letter, and a field that was left out is not missing in the log.
func TestTheModelReadsWhatWasLogged(t *testing.T) {
	stored := func(body string) string {
		document := `{"path":"/ftp/a.txt","path_norm":"/ftp/a.txt","query":"a=1&b=<2>","message":"{\"uri\":\"/ftp/a.txt?a=1&b=<2>\",\"body\":\"` + body + `\"}"}`
		raw, _ := json.Marshal(map[string]string{"_id": "line-6", "_raw": document})
		return string(raw)
	}
	const content = `{"_id":"line-6","_raw":{"path":"/ftp/a.txt","query":"a=1&b=<2>","message":{"uri":"/ftp/a.txt?a=1&b=<2>","body":"`
	r := certTestRun(t)
	r.opts.Logged = &investigation.LoggedFields{Records: 2, Fields: map[string]int{"path": 2, "path_norm": 2}}
	short, long := r.events["ref-one"], r.events["ref-two"]
	short.Raw, long.Raw = stored("short"), stored(strings.Repeat("x", 5000))
	r.events = map[string]investigation.Event{"ref-one": short, "ref-two": long}

	worker := r.workerInput(t.Context(), InvestigatorIntent{Objective: "a=1&b=<2> 읽기"})
	if !strings.Contains(worker, `"raw_excerpt":`+content+`short"`) || !strings.Contains(worker, `"objective":"a=1&b=<2> 읽기"`) {
		t.Errorf("the preview is not what was logged: %s", worker)
	}
	read := certCall(t, r.readTool(), `{"refs":["ref-two"]}`).Flatten()
	var rows []struct {
		Raw       string `json:"raw_excerpt"`
		Truncated bool   `json:"raw_truncated"`
	}
	if err := json.Unmarshal([]byte(read), &rows); err != nil || len(rows) != 1 || !rows[0].Truncated || !strings.HasPrefix(rows[0].Raw, content+"xxx") {
		t.Errorf("the beginning of a long record: %v %.300s", err, read)
	}
	for stage, text := range map[string]string{"planner": r.plannerInput(), "worker": worker} {
		if !strings.Contains(text, "path_norm처럼") {
			t.Errorf("the %s is not told which fields are left out", stage)
		}
	}
}
