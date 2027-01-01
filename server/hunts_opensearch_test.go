package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/hunting"
	"github.com/Autumn-27/artex/investigation"
	"github.com/Autumn-27/artex/securitysource"
	"github.com/Autumn-27/norma/llm"
)

// huntAbsenceProvider designs two questions, finds nothing for the first and
// says the second needs a log that does not exist.
type huntAbsenceProvider struct {
	calls   atomic.Int32
	mapping investigation.Mapping
	logged  investigation.LoggedFields
}

var huntRefPattern = regexp.MustCompile(`"ref":"([^"]+)"`)

func (p *huntAbsenceProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	usage := llm.Usage{InputTokens: 5, OutputTokens: 5}
	text := req.Messages[len(req.Messages)-1].Content[0].Text
	use := func(tool, input string) (llm.Message, string, llm.Usage, error) {
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("call-%d", p.calls.Load()), Name: tool, Input: json.RawMessage(input)}}}, "tool_use", usage, nil
	}
	switch p.calls.Add(1) {
	case 1:
		var in struct {
			Research hunting.Research           `json:"research"`
			Mapping  investigation.Mapping      `json:"available_mapping"`
			Logged   investigation.LoggedFields `json:"logged_fields"`
		}
		if err := json.Unmarshal([]byte(text), &in); err != nil {
			return llm.Message{}, "", usage, err
		}
		p.mapping, p.logged = in.Mapping, in.Logged
		source := []string{in.Research.Sources[0].ID}
		raw, _ := json.Marshal(hunting.Design{Title: "검색 요청 헌팅", Summary: "웹 요청과 실행 기록을 나눠 봅니다", Stages: []hunting.Stage{
			{ID: "web", AttackDescription: "가정: SQL 구문이 든 요청이 왔을 수 있습니다", DetectionQuestion: "SQL 구문이 든 검색 요청이 있는가?", RequiredFields: []string{"timestamp", "target", "path", "bytes"}, SuccessCriteria: "원문의 검색어에서 확인합니다", BenignAlternatives: []string{"정상 검색"}, SourceIDs: source},
			{ID: "db", AttackDescription: "가정: 데이터베이스에서 실행됐을 수 있습니다", DetectionQuestion: "바뀐 SQL이 실행됐는가?", RequiredFields: []string{"timestamp", "db.statement"}, SuccessCriteria: "데이터베이스 원문이 필요합니다", BenignAlternatives: []string{"정상 조회"}, SourceIDs: source},
		}})
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(string(raw))}}, "end_turn", usage, nil
	case 2:
		return use("plan_investigation", `{"action":"investigate","reason":"저장된 요청을 확인합니다","hypothesis":"검색어에 SQL 구문이 있을 수 있습니다","objective":"검색 요청의 원문을 확인합니다"}`)
	case 3:
		ref := huntRefPattern.FindStringSubmatch(text)
		if ref == nil {
			return llm.Message{}, "", usage, fmt.Errorf("the worker got no record")
		}
		return use("record_observation", fmt.Sprintf(`{"kind":"observed","summary":"검색 요청의 원문에 SQL 구문이 없습니다.","evidence_refs":[%q],"matching_refs":[]}`, ref[1]))
	case 4, 5:
		if strings.Contains(string(mustJSON(req.Tools)), "record_observation") {
			return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("기록했습니다.")}}, "end_turn", usage, nil
		}
		return use("plan_investigation", `{"action":"complete","reason":"조회한 요청을 모두 확인했습니다"}`)
	default:
		return use("plan_investigation", `{"action":"insufficient_data","reason":"데이터베이스 로그가 없습니다","needed_logs":["데이터베이스 실행 기록"]}`)
	}
}

func (p *huntAbsenceProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, fmt.Errorf("non-streaming fixture"))
	}
}

// huntLogs is what differs between the log connections of the hunt tests.
type huntLogs struct {
	hideFields bool     // the reader may not list fields
	waf        bool     // a second log, which has no target field
	findings   bool     // what a detector reported about the first log
	more       []string // further records of the first log, as they are stored
}

// huntOpenSearch answers the reads a hunt makes: field list, target names and
// the scoped records. It counts the searches for records.
func huntOpenSearch(t *testing.T, at time.Time, logs huntLogs, searches *atomic.Int32) *httptest.Server {
	t.Helper()
	const shards = `"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0}`
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case strings.Contains(r.URL.Path, "/_field_caps") && logs.hideFields:
			w.WriteHeader(http.StatusForbidden)
		case strings.Contains(r.URL.Path, "/waf-*/_field_caps"):
			fmt.Fprint(w, `{"indices":["waf-1"],"fields":{"site":{"keyword":{"aggregatable":true}}}}`)
		case strings.Contains(r.URL.Path, "/_field_caps"):
			fmt.Fprint(w, `{"indices":["web-1"],"fields":{"target":{"keyword":{"aggregatable":true}},"response_bytes":{"long":{"aggregatable":true}}}}`)
		case r.URL.Path == "/_plugins/_security_analytics/findings/_search":
			document := fmt.Sprintf(`{"@timestamp":%q,"target":"app.example","path":"/search","event_kind":"audit"}`, at.Format(time.RFC3339Nano))
			fmt.Fprintf(w, `{"total_findings":1,"findings":[{"id":"finding-1","detectorId":"detector-1","timestamp":%d,"queries":[{"id":"rule-1","name":"SQL 구문","tags":["high"]}],"related_doc_ids":["doc-1"],"document_list":[{"index":"web-1","id":"doc-1","found":true,"document":%q}]}]}`, at.UnixMilli(), document)
		case strings.HasSuffix(r.URL.Path, "/_search") && body["aggs"] != nil:
			fmt.Fprintf(w, `{%s,"hits":{"hits":[]},"aggregations":{"scoped":{"buckets":{"returned":{"doc_count":1,"targets":{"buckets":[{"key":"app.example","doc_count":1}]}},"left":{"doc_count":8,"targets":{"buckets":[{"key":"http://old-name:3000/","doc_count":8}]}}}},"unnamed":{"doc_count":3}}}`, shards)
		case strings.HasSuffix(r.URL.Path, "/waf-*/_search"):
			fmt.Fprintf(w, `{%s,"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`, shards)
		case strings.HasSuffix(r.URL.Path, "/_search"):
			when := at.Format(time.RFC3339Nano)
			hits := fmt.Sprintf(`{"_index":"web-1","_id":"doc-1","_source":{"target":"app.example","path":"/search","query":"q=apple","user":"","response_bytes":321,"event_kind":"audit"},"fields":{"@timestamp":[%q]}}`, when)
			if searches.Add(1) > 1 { // a later result is another file, so its records get other references
				hits = fmt.Sprintf(`{"_index":"web-1","_id":"doc-2","_source":{"target":"app.example","path":"/other","event_kind":"audit"},"fields":{"@timestamp":[%q]}},`, when) + hits
			}
			for i, source := range logs.more {
				hits += fmt.Sprintf(`,{"_index":"web-1","_id":"more-%d","_source":%s,"fields":{"@timestamp":[%q]}}`, i, source, at.Add(time.Duration(i+1)*time.Second).Format(time.RFC3339Nano))
			}
			fmt.Fprintf(w, `{%s,"hits":{"total":{"value":%d,"relation":"eq"},"hits":[%s]}}`, shards, strings.Count(hits, "_index"), hits)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// runOpenSearchHunt starts a hunt through the API and waits for its record.
func runOpenSearchHunt(t *testing.T, provider llm.Provider, logs huntLogs) (*db.Hunt, hunting.Result, int32) {
	t.Helper()
	s, request := defensiveAPIFixture(t)
	s.huntResearch = huntTestResearcher()
	s.huntResearch.Search = func(context.Context, string) ([]string, error) {
		return []string{"https://research.example.com/php2shell"}, nil
	}
	s.m.webSearchOn = true
	scope := investigation.Scope{Target: "app.example", Start: time.Now().UTC().Add(-time.Hour), End: time.Now().UTC().Add(-time.Minute)}
	var searches atomic.Int32
	endpoint := huntOpenSearch(t, scope.Start.Add(time.Minute), logs, &searches)
	pin := sha256.Sum256(endpoint.Certificate().Raw)
	config := securitysource.Config{Type: securitysource.TypeOpenSearch, BaseURL: endpoint.URL, Streams: []securitysource.LogStream{{Index: "web-*", Kind: "audit"}}, TLSFingerprint: hex.EncodeToString(pin[:])}
	if logs.waf {
		config.Streams = append(config.Streams, securitysource.LogStream{Index: "waf-*", Kind: "alert"})
	}
	if logs.findings {
		config.Streams = append(config.Streams, securitysource.LogStream{Index: "web-*", Kind: "alert", Findings: "artex_web"})
	}
	cipher, err := s.encryptSourceCredentials(securitysource.Credentials{Username: "reader", Password: "hunting-fixture-only"})
	if err != nil {
		t.Fatal(err)
	}
	source, err := s.m.pg.SaveSecuritySource(t.Context(), 0, 0, "hunting opensearch fixture", config, true, cipher)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM security_sources WHERE id=$1`, source.ID) })
	s.llmOn, s.llmProv, s.llmCfg = true, provider, agent.Config{Model: "scripted-mock", Stream: false}
	mapping := investigation.DefaultMapping()
	mapping.EventID = "_cd" // the Splunk default the form used to send
	raw := mustJSON(huntRequest{Request: hunting.Request{Term: "php2shell", SourceID: source.ID, ExpectedSourceRevision: source.Revision, Scope: scope, Mapping: mapping}, ScopeConfirmed: true})
	w := request("POST", "/api/defensive/hunts", string(raw))
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var started db.Hunt
	if err = json.Unmarshal(w.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM defensive_hunts WHERE id=$1`, started.ID) })
	done := waitHunt(t, s, started.ID)
	var result hunting.Result
	if err = json.Unmarshal(done.Result, &result); err != nil {
		t.Fatal(err)
	}
	return done, result, searches.Load()
}

func TestHuntOpenSearchAnswersWhatTheLogsCanAnswer(t *testing.T) {
	provider := &huntAbsenceProvider{}
	done, result, searches := runOpenSearchHunt(t, provider, huntLogs{})
	if done.Status != "partial" || result.Verification.Status != "partial" {
		t.Fatalf("status %s/%s %s: %s", done.Status, result.Verification.Status, done.Error, done.Result)
	}
	web, database := result.Verification.Stages[0], result.Verification.Stages[1]
	if web.Status != "not_observed" || len(web.MissingFields) != 0 {
		t.Errorf("answered question: %+v", web)
	}
	if database.Status != "insufficient_data" || strings.Join(database.MissingFields, ",") != "db.statement" {
		t.Errorf("question without logs: %+v", database)
	}
	if provider.mapping.EventID != "_id" || provider.mapping.Bytes != "response_bytes" {
		t.Errorf("the design saw fields the logs do not have: %+v", provider.mapping)
	}
	if fields := provider.logged.Fields; provider.logged.Records != 1 || fields["bytes"] != 1 || fields["target"] != 1 || fields["query"] != 1 || fields["user"] != 0 {
		t.Errorf("the design was not told what the logs record: %+v", provider.logged)
	}
	if searches != 1 || result.Investigation.Usage.RemoteQueries != 1 {
		t.Errorf("the records the design was told about were read again: %d searches, %+v", searches, result.Investigation.Usage)
	}
	event := result.Investigation.Collections[0].Events[0]
	if event.ID != "doc-1" || event.Bytes == nil || *event.Bytes != 321 {
		t.Errorf("record read without its ID or size: %+v", event)
	}
	other := result.Investigation.OtherTargets
	if other == nil || other.Events != 8 || len(other.Names) != 1 || other.Names[0].Name != "old-name:3000" || other.Unnamed != 3 {
		t.Errorf("records under another name were left out silently: %+v", other)
	}
	kinds := map[string]bool{}
	for _, e := range done.Events {
		kinds[e.Kind] = true
	}
	if !kinds["mapping_resolved"] || !kinds["other_targets"] || !kinds["investigator_usage"] {
		t.Errorf("the run record does not say what was changed and left out: %v", kinds)
	}
	for _, e := range done.Events {
		var said struct{ Summary string }
		if json.Unmarshal(e.Payload, &said); strings.HasPrefix(said.Summary, "조사 진행: ") {
			t.Errorf("the run record names an event as the code does: %s", said.Summary)
		}
	}
}

// A reader without the right to list fields must not turn into a claim that a
// field is missing from the logs.
func TestHuntOpenSearchSaysWhenFieldsCouldNotBeChecked(t *testing.T) {
	provider := &huntAbsenceProvider{}
	done, result, _ := runOpenSearchHunt(t, provider, huntLogs{hideFields: true})
	if provider.mapping.EventID != "_cd" {
		t.Errorf("mapping changed without a field list: %+v", provider.mapping)
	}
	said := false
	for _, e := range done.Events {
		said = said || e.Kind == "mapping_unchecked"
	}
	if !said {
		t.Errorf("the run record hides that the field names were not checked: %s", mustJSON(done.Events))
	}
	if gaps := strings.Join(result.Investigation.Gaps, " "); !strings.Contains(gaps, "필드 이름") || !strings.Contains(gaps, "다른 대상 이름") {
		t.Errorf("gaps %q", gaps)
	}
}

// huntStageProvider designs the given questions and then plays one reply after
// another; the last one repeats.
type huntStageProvider struct {
	mu      sync.Mutex
	stages  []hunting.Stage
	replies []func(ref string) []llm.ContentBlock // ref is a record the session was given
	calls   int
	asked   []string // what every request ended with
}

func (p *huntStageProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	text := req.Messages[len(req.Messages)-1].Content[0].Text
	usage := llm.Usage{InputTokens: 5, OutputTokens: 5}
	p.asked = append(p.asked, text)
	if p.calls++; p.calls == 1 {
		var in struct {
			Research hunting.Research `json:"research"`
		}
		if err := json.Unmarshal([]byte(text), &in); err != nil {
			return llm.Message{}, "", usage, err
		}
		design := hunting.Design{Title: "요청 헌팅", Summary: "웹 요청을 봅니다"}
		for _, stage := range p.stages {
			stage.AttackDescription, stage.SuccessCriteria, stage.BenignAlternatives, stage.SourceIDs = "가정: 요청이 왔을 수 있습니다", "원문에서 확인합니다", []string{"정상 요청"}, []string{in.Research.Sources[0].ID}
			design.Stages = append(design.Stages, stage)
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(string(mustJSON(design)))}}, "end_turn", usage, nil
	}
	ref := ""
	for _, message := range req.Messages {
		for _, block := range message.Content {
			if found := huntRefPattern.FindStringSubmatch(block.Text); ref == "" && found != nil {
				ref = found[1]
			}
		}
	}
	content := p.replies[min(p.calls-2, len(p.replies)-1)](ref)
	if content[len(content)-1].Type == llm.BlockToolUse {
		return llm.Message{Role: llm.RoleAssistant, Content: content}, "tool_use", usage, nil
	}
	return llm.Message{Role: llm.RoleAssistant, Content: content}, "end_turn", usage, nil
}

func (p *huntStageProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, fmt.Errorf("non-streaming fixture"))
	}
}

var huntToolCalls atomic.Int32

func huntUse(tool, input string) func(string) []llm.ContentBlock {
	return func(ref string) []llm.ContentBlock {
		return []llm.ContentBlock{{Type: llm.BlockToolUse, ID: fmt.Sprintf("use-%d", huntToolCalls.Add(1)), Name: tool, Input: json.RawMessage(strings.ReplaceAll(input, "REF", ref))}}
	}
}

func huntSay(text string) func(string) []llm.ContentBlock {
	return func(string) []llm.ContentBlock { return []llm.ContentBlock{llm.TextBlock(text)} }
}

var (
	huntPlan     = huntUse("plan_investigation", `{"action":"investigate","reason":"저장된 요청을 확인합니다","hypothesis":"요청이 있을 수 있습니다","objective":"요청의 원문을 확인합니다"}`)
	huntNoneSeen = huntUse("record_observation", `{"kind":"observed","summary":"요청의 원문에 SQL 구문이 없습니다.","evidence_refs":["REF"],"matching_refs":[]}`)
	huntComplete = huntUse("plan_investigation", `{"action":"complete","reason":"조회한 요청을 모두 확인했습니다"}`)
	huntNoLogs   = huntUse("plan_investigation", `{"action":"insufficient_data","reason":"요청 본문이 로그에 없습니다","needed_logs":["요청 본문 로그","요청 본문 로그"]}`)
	huntWebStage = hunting.Stage{ID: "web", DetectionQuestion: "SQL 구문이 든 요청이 있는가?", RequiredFields: []string{"path"}}
)

// "The records do not show it" is no answer once the planner has said that the
// logs which would show it are missing.
func TestHuntPlannerWithoutLogsLeavesTheQuestionOpen(t *testing.T) {
	provider := &huntStageProvider{stages: []hunting.Stage{huntWebStage}, replies: []func(string) []llm.ContentBlock{huntPlan, huntNoneSeen, huntSay("기록했습니다."), huntNoLogs}}
	done, result, _ := runOpenSearchHunt(t, provider, huntLogs{})
	if provider.calls != 5 || len(result.Verification.Stages) != 1 {
		t.Fatalf("%d calls: %s", provider.calls, done.Result)
	}
	web := result.Verification.Stages[0]
	if web.Status != "insufficient_data" || web.RejectedObservations != 0 || strings.Count(strings.Join(web.NextSteps, "\n"), "요청 본문 로그") != 1 {
		t.Errorf("%+v", web)
	}
}

// One question that has used up its own share must not cost the others theirs.
func TestHuntGoesOnAfterOneStageUsesUpItsBudget(t *testing.T) {
	second := huntWebStage
	second.ID = "second"
	tooLong := func(ref string) []llm.ContentBlock {
		return append([]llm.ContentBlock{llm.TextBlock(strings.Repeat("x", 70000))}, huntNoneSeen(ref)...)
	}
	provider := &huntStageProvider{stages: []hunting.Stage{huntWebStage, second}, replies: []func(string) []llm.ContentBlock{huntPlan, tooLong, huntPlan, huntNoneSeen, huntSay("기록했습니다."), huntComplete}}
	done, result, _ := runOpenSearchHunt(t, provider, huntLogs{})
	if len(result.Verification.Stages) != 2 {
		t.Fatalf("%s: %s", done.Status, done.Result)
	}
	if first, second := result.Verification.Stages[0], result.Verification.Stages[1]; done.Status != "partial" || first.Status != "insufficient_data" || second.Status != "not_observed" {
		t.Errorf("%s (%s): %+v\n%+v", done.Status, done.Error, first, second)
	}
}

// A question for which the design names no field is told as open, without a call for it.
func TestHuntAsksNothingWithoutFields(t *testing.T) {
	open := huntWebStage
	open.ID, open.RequiredFields = "open", nil
	provider := &huntStageProvider{stages: []hunting.Stage{open, huntWebStage}, replies: []func(string) []llm.ContentBlock{huntPlan, huntNoneSeen, huntSay("기록했습니다."), huntComplete}}
	done, result, _ := runOpenSearchHunt(t, provider, huntLogs{})
	if len(result.Verification.Stages) != 2 {
		t.Fatalf("%s (%s): %.600s", done.Status, done.Error, done.Result)
	}
	first, second := result.Verification.Stages[0], result.Verification.Stages[1]
	if done.Status != "partial" || provider.calls != 5 || first.Status != "insufficient_data" || second.Status != "not_observed" {
		t.Errorf("%s (%s) after %d calls: %+v\n%+v", done.Status, done.Error, provider.calls, first, second)
	}
	if o := result.Investigation.Observations[0]; o.StageID != "open" || !strings.Contains(o.Summary, "필드를 정하지 못") {
		t.Errorf("nobody says why: %+v", o)
	}
	if strings.Contains(strings.Join(provider.asked, "\n"), "필드를 정하지 못") {
		t.Error("the next question is told of it as if it had been looked into")
	}
}

// huntReader designs four questions and never stops reading for any of them, or looking
// for other paths, if it is given a number of searches to make in a reply.
type huntReader struct {
	huntStageProvider
	plans, searches int
}

func (p *huntReader) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	if p.calls > 0 && strings.Contains(string(mustJSON(req.Tools)), "plan_investigation") {
		p.plans++
		p.replies = []func(string) []llm.ContentBlock{huntUse("plan_investigation", fmt.Sprintf(`{"action":"investigate","reason":"남은 기록을 확인합니다","hypothesis":"요청이 있을 수 있습니다","objective":"%d번째로 읽기"}`, p.plans))}
	} else if p.searches > 0 && strings.Contains(string(mustJSON(req.Tools)), "search_evidence") {
		p.replies = []func(string) []llm.ContentBlock{func(ref string) (uses []llm.ContentBlock) {
			for i := range p.searches {
				uses = append(uses, huntUse("search_evidence", fmt.Sprintf(`{"path_contains":"/shop/%d-%d"}`, p.calls, i))(ref)...)
			}
			return uses
		}}
	} else {
		p.replies = []func(string) []llm.ContentBlock{huntUse("read_evidence", `{"refs":["REF"]}`)}
	}
	return p.huntStageProvider.Complete(ctx, req)
}

// The calls of a hunt are shared by its questions. The first one that has many
// records to read must not leave the last one without a single call. Nor must one
// that looks for many things: what the hunt has can be searched as often as needed.
func TestHuntGivesEveryQuestionItsShareOfTheCalls(t *testing.T) {
	for _, searches := range []int{0, 3} {
		testHuntShares(t, &huntReader{searches: searches})
	}
}

func testHuntShares(t *testing.T, provider *huntReader) {
	t.Helper()
	for i := range 4 {
		stage := huntWebStage
		stage.ID = fmt.Sprintf("web-%d", i+1)
		provider.stages = append(provider.stages, stage)
	}
	logs := huntLogs{}
	for i := range 60 {
		logs.more = append(logs.more, fmt.Sprintf(`{"target":"app.example","path":"/shop/%d","event_kind":"audit"}`, i))
	}
	done, result, _ := runOpenSearchHunt(t, provider, logs)
	started := map[string]bool{}
	for _, event := range done.Events {
		var step hunting.Event
		if event.Kind == "stage_started" && json.Unmarshal(event.Payload, &step) == nil {
			started[step.Detail] = true
		}
	}
	if len(started) != 4 || result.Investigation.Usage.ModelCalls > huntProviderMaxCalls {
		t.Errorf("%d searches in a reply: questions that got a turn: %v with %d calls", provider.searches, started, result.Investigation.Usage.ModelCalls)
	}
	if text := strings.Join(result.Investigation.Gaps, "\n"); !strings.Contains(text, "web-1: 단계별 조사 한도") {
		t.Errorf("nobody says that the first question was cut short: %s", text)
	}
}

// A question about one path is answered by the requests for it: nobody has to
// read the others, and the worker is not sent to them.
func TestHuntOffersOnlyTheRecordsAQuestionIsAbout(t *testing.T) {
	stage := huntWebStage
	stage.PathContains = []string{"/admin"}
	read := huntUse("read_evidence", `{"refs":["REF"]}`)
	provider := &huntStageProvider{stages: []hunting.Stage{stage}, replies: []func(string) []llm.ContentBlock{huntPlan, read, huntNoneSeen, huntSay("기록했습니다."), huntComplete}}
	_, result, _ := runOpenSearchHunt(t, provider, huntLogs{more: []string{`{"target":"app.example","path":"//ADMIN/login","event_kind":"audit"}`}})
	if len(provider.asked) < 3 || !strings.Contains(provider.asked[1], `"unread_outside_records":{"count":1,`) || !strings.Contains(provider.asked[2], `"unread_outside_records":{"count":1,`) {
		t.Errorf("planner and worker were not told that one record is left: %.1500s", provider.asked)
	}
	for _, asked := range provider.asked[1:3] {
		if !strings.Contains(asked, `"logged_fields":{"records":2,`) {
			t.Errorf("not told which fields hold values: %.1500s", asked)
		}
	}
	if len(result.Investigation.Collections[0].Events) != 2 || len(result.Verification.Stages) != 1 {
		t.Fatalf("%+v", result)
	}
}

// One request with a NUL letter in it must not cost the run its evidence: the
// database refuses that letter.
func TestHuntKeepsItsEvidenceDespiteANULLetter(t *testing.T) {
	provider := &huntStageProvider{stages: []hunting.Stage{huntWebStage}, replies: []func(string) []llm.ContentBlock{huntPlan, huntNoneSeen, huntSay("기록했습니다."), huntComplete}}
	done, result, _ := runOpenSearchHunt(t, provider, huntLogs{more: []string{`{"target":"app.example","path":"/login","user":"admin\u0000x","event_kind":"audit"}`}})
	if done.Status != "completed" || len(result.Investigation.Collections) != 1 || len(result.Investigation.Collections[0].Events) != 2 {
		t.Fatalf("%s (%s): %.600s", done.Status, done.Error, done.Result)
	}
	if e := result.Investigation.Collections[0].Events[1]; e.User != "admin\uFFFDx" {
		t.Errorf("user %q", e.User)
	}
}

// Asking the logs again for records the hunt already read adds nothing unread.
func TestHuntFollowUpSearchAddsNoUnreadCopies(t *testing.T) {
	again := huntUse("search_evidence", `{"remote":true,"path_contains":"/search"}`)
	provider := &huntStageProvider{stages: []hunting.Stage{huntWebStage}, replies: []func(string) []llm.ContentBlock{huntPlan, again, huntNoneSeen, huntSay("기록했습니다."), huntComplete}}
	done, result, searches := runOpenSearchHunt(t, provider, huntLogs{})
	if searches != 2 || len(result.Investigation.Collections) != 2 {
		t.Fatalf("%d searches: %s", searches, done.Result)
	}
	if web := result.Verification.Stages[0]; web.Status != "not_observed" || !strings.Contains(web.Summary, "외부 기록 1건") {
		t.Errorf("%+v", web)
	}
}

// What could be counted is shown, next to the log in which nothing could.
func TestHuntNamesTheLogsWithoutATargetField(t *testing.T) {
	provider := &huntStageProvider{stages: []hunting.Stage{huntWebStage}, replies: []func(string) []llm.ContentBlock{huntPlan, huntNoneSeen, huntSay("기록했습니다."), huntComplete}}
	done, result, _ := runOpenSearchHunt(t, provider, huntLogs{waf: true})
	if other := result.Investigation.OtherTargets; other == nil || other.Events != 8 {
		t.Errorf("names of the other log were dropped: %+v", other)
	}
	if gaps := strings.Join(result.Investigation.Gaps, "\n"); !strings.Contains(gaps, "waf-*") || !strings.Contains(gaps, "대상 필드(target)") {
		t.Errorf("gaps %q", gaps)
	}
	if !strings.Contains(string(mustJSON(done.Events)), "other_targets") {
		t.Error("the run record does not say what was left out")
	}
}

// What a detector reported is read like any other record, so a design must not
// be told that rule names and severities are nowhere in the logs.
func TestHuntDesignKnowsTheFieldsOfDetections(t *testing.T) {
	provider := &huntAbsenceProvider{}
	_, result, _ := runOpenSearchHunt(t, provider, huntLogs{findings: true})
	if fields := provider.logged.Fields; provider.logged.Records != 2 || fields["path"] != 2 || fields["rule_name"] != 1 || fields["severity"] != 1 {
		t.Errorf("the design was not told what detections record: %+v (%v)", provider.logged, result.Investigation.Gaps)
	}
}
