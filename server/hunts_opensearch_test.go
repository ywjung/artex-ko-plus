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

// huntOpenSearch answers the reads a hunt makes: field list, target names and
// the scoped records.
func huntOpenSearch(t *testing.T, at time.Time, fieldList bool) *httptest.Server {
	t.Helper()
	const shards = `"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0}`
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch {
		case strings.Contains(r.URL.Path, "/_field_caps") && !fieldList:
			w.WriteHeader(http.StatusForbidden)
		case strings.Contains(r.URL.Path, "/_field_caps"):
			fmt.Fprint(w, `{"indices":["web-1"],"fields":{"target":{"keyword":{"aggregatable":true}},"response_bytes":{"long":{"aggregatable":true}}}}`)
		case strings.HasSuffix(r.URL.Path, "/_search") && body["aggs"] != nil && !strings.Contains(string(mustJSON(body["aggs"])), "targets"):
			filled := map[string]any{}
			for id := range body["aggs"].(map[string]any) {
				filled[id] = map[string]any{"doc_count": 1}
			}
			fmt.Fprintf(w, `{%s,"hits":{"total":{"value":1,"relation":"eq"},"hits":[]},"aggregations":%s}`, shards, mustJSON(filled))
		case strings.HasSuffix(r.URL.Path, "/_search") && body["aggs"] != nil:
			fmt.Fprintf(w, `{%s,"hits":{"hits":[]},"aggregations":{"targets":{"sum_other_doc_count":0,"buckets":[{"key":"app.example","doc_count":1},{"key":"old-name:3000","doc_count":8}]},"unnamed":{"doc_count":3}}}`, shards)
		case strings.HasSuffix(r.URL.Path, "/_search"):
			fmt.Fprintf(w, `{%s,"hits":{"total":{"value":1,"relation":"eq"},"hits":[{"_index":"web-1","_id":"doc-1","_source":{"target":"app.example","path":"/search","query":"q=apple","response_bytes":321,"event_kind":"audit"},"fields":{"@timestamp":[%q]}}]}}`, shards, at.Format(time.RFC3339Nano))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// runOpenSearchHunt starts a hunt through the API and waits for its record.
func runOpenSearchHunt(t *testing.T, fieldList bool) (*huntAbsenceProvider, *db.Hunt, hunting.Result) {
	t.Helper()
	s, request := defensiveAPIFixture(t)
	s.huntResearch = huntTestResearcher()
	s.huntResearch.Search = func(context.Context, string) ([]string, error) {
		return []string{"https://research.example.com/php2shell"}, nil
	}
	s.m.webSearchOn = true
	scope := investigation.Scope{Target: "app.example", Start: time.Now().UTC().Add(-time.Hour), End: time.Now().UTC().Add(-time.Minute)}
	endpoint := huntOpenSearch(t, scope.Start.Add(time.Minute), fieldList)
	pin := sha256.Sum256(endpoint.Certificate().Raw)
	config := securitysource.Config{Type: securitysource.TypeOpenSearch, BaseURL: endpoint.URL, Streams: []securitysource.LogStream{{Index: "web-*", Kind: "audit"}}, TLSFingerprint: hex.EncodeToString(pin[:])}
	cipher, err := s.encryptSourceCredentials(securitysource.Credentials{Username: "reader", Password: "hunting-fixture-only"})
	if err != nil {
		t.Fatal(err)
	}
	source, err := s.m.pg.SaveSecuritySource(t.Context(), 0, 0, "hunting opensearch fixture", config, true, cipher)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM security_sources WHERE id=$1`, source.ID) })
	provider := &huntAbsenceProvider{}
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
	return provider, done, result
}

func TestHuntOpenSearchAnswersWhatTheLogsCanAnswer(t *testing.T) {
	provider, done, result := runOpenSearchHunt(t, true)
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
	if provider.logged.Records != 1 || provider.logged.Fields["bytes"] != 1 || provider.logged.Fields["target"] != 1 {
		t.Errorf("the design was not told what the logs record: %+v", provider.logged)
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
	if !kinds["mapping_resolved"] || !kinds["other_targets"] {
		t.Errorf("the run record does not say what was changed and left out: %v", kinds)
	}
}

// A reader without the right to list fields must not turn into a claim that a
// field is missing from the logs.
func TestHuntOpenSearchSaysWhenFieldsCouldNotBeChecked(t *testing.T) {
	provider, done, result := runOpenSearchHunt(t, false)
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
