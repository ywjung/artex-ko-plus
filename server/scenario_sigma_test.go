package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

const sigmaDraftFixture = `"rule_draft":{"format":"sigma","filter":{"name":"모델이 붙인 이름","any":[
  {"all":[{"field":"path","op":"contains","value":"/rest/products/search"},{"field":"query_norm","op":"contains","value":"union select"},{"field":"query_norm","op":"contains","value":"' or 1=1*"}]},
  {"all":[{"field":"path","op":"equals","value":"/rest/user/login"},{"field":"method","op":"equals","value":"POST"}]}]},"rationale":"검색어에 SQL 구문이 들어간 요청"}`

func sigmaScenarioFixture(draft string) string {
	const spl = `"rule_draft":{"format":"spl","query":"index=<index> | stats count by uri_path, status","rationale":"동일 경로의 오류 요청 집계"}`
	return strings.Replace(scenarioModelFixture, spl, draft, 1)
}

// The rule is written by the server from checked conditions, never by the model.
func TestScenarioSigmaDraftIsWrittenFromCheckedConditions(t *testing.T) {
	in := &db.DefenseScenarioInput{Severity: "high", LogCategory: "artex_web"}
	got, err := normalizeDefenseScenario(sigmaScenarioFixture(sigmaDraftFixture), in, "sigma")
	if err != nil {
		t.Fatal(err)
	}
	draft := got.Stages[0].RuleDraft
	rule := regexp.MustCompile(`(?m)^id: [0-9a-f-]{36}$`).ReplaceAllString(draft.Query, "id: 00000000-0000-4000-8000-000000000000")
	rule = regexp.MustCompile(`(?m)^date: \d{4}/\d{2}/\d{2}$`).ReplaceAllString(rule, "date: 2026/12/24")
	want, err := os.ReadFile("testdata/scenario_sigma.yml")
	if err != nil {
		t.Fatal(err)
	}
	if rule != string(want) {
		t.Errorf("rule:\n%s\nwant:\n%s", rule, want)
	}
	if draft.Filter == nil || draft.Filter.Name != "HTTP 경계 관찰" || len(draft.Filter.Any) != 2 {
		t.Errorf("the conditions must stay with the rule, for the closed loop: %+v", draft.Filter)
	}
	if !slices.ContainsFunc(got.Stages[0].Limitations, func(s string) bool { return strings.Contains(s, "logsource.category") }) {
		t.Errorf("the draft must say what to adapt: %v", got.Stages[0].Limitations)
	}
	if spl, err := normalizeDefenseScenario(scenarioModelFixture, in, "spl"); err != nil || spl.Stages[0].RuleDraft.Filter != nil {
		t.Errorf("a Splunk draft has no conditions: %+v (%v)", spl.Stages, err)
	}

	for name, bad := range map[string]string{
		"another form than asked for": `"rule_draft":{"format":"spl","query":"index=<index> | head 1","rationale":"r"}`,
		"no conditions":               `"rule_draft":{"format":"sigma","query":"title: x","rationale":"r"}`,
		"an unknown field":            strings.Replace(sigmaDraftFixture, `"method"`, `"artex_verification_id"`, 1),
		"an unknown operator":         strings.Replace(sigmaDraftFixture, `"equals"`, `"re"`, 1),
		"a line break in a value":     strings.Replace(sigmaDraftFixture, `"POST"`, `"POST\nlevel: low"`, 1),
		"an empty value":              strings.Replace(sigmaDraftFixture, `"POST"`, `" "`, 1),
		"no rationale":                strings.Replace(sigmaDraftFixture, `"검색어에 SQL 구문이 들어간 요청"`, `""`, 1),
	} {
		if _, err := normalizeDefenseScenario(sigmaScenarioFixture(bad), in, "sigma"); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestScenarioFormatFollowsTheLogConnection(t *testing.T) {
	s, id, request := purpleAPIFixture(t)
	s.llmOn = true
	var prompts []string
	s.llmProv = retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		prompts = append(prompts, req.System[0])
		answer := scenarioModelFixture
		if strings.Contains(req.System[0], `정확히 "sigma"`) {
			answer = sigmaScenarioFixture(sigmaDraftFixture)
		}
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(answer)}}, "end_turn", llm.Usage{}, nil
	}}
	path := fmt.Sprintf("/api/exploration/findings/%d/defense", id)
	read := func(method, path string) (out db.FindingDefense) {
		t.Helper()
		w := request(method, path, "")
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return
	}
	// Connections of other tests in this database would answer for this one.
	var others string
	if err := s.m.pg.QueryRow(`WITH off AS (UPDATE security_sources SET enabled=false WHERE enabled RETURNING id) SELECT COALESCE(array_agg(id),'{}')::text FROM off`).Scan(&others); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.Exec(`UPDATE security_sources SET enabled=true WHERE id=ANY($1::bigint[])`, others) })
	add := func(kind string) {
		var source int64
		if err := s.m.pg.QueryRow(`INSERT INTO security_sources(name,config) VALUES($1,jsonb_strip_nulls(jsonb_build_object('type',NULLIF($2,'')))) RETURNING id`,
			fmt.Sprintf("format-%s-%d", kind, time.Now().UnixNano()), kind).Scan(&source); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.m.pg.Exec(`DELETE FROM security_sources WHERE id=$1`, source) })
	}
	if got := read("GET", path).SuggestedRuleFormat; got != "spl" {
		t.Errorf("without a connection: %q", got)
	}
	add("opensearch")
	if got := read("GET", path).SuggestedRuleFormat; got != "sigma" {
		t.Errorf("with OpenSearch only: %q", got)
	}

	generate := path + "/scenario/generate"
	if got := read("POST", generate).Scenario; got.RuleFormat() != "sigma" || got.State != "current" ||
		!strings.Contains(got.Stages[0].RuleDraft.Query, "\n  category: others_web\n") {
		t.Errorf("the default form: %+v", got)
	}
	read("POST", generate+"?format=sigma")
	if len(prompts) != 1 {
		t.Errorf("the same form was paid for again: %d calls", len(prompts))
	}
	if got := read("POST", generate+"?format=spl").Scenario; got.RuleFormat() != "spl" || len(prompts) != 2 {
		t.Errorf("another form is another draft: %+v, %d calls", got, len(prompts))
	}
	if w := request("POST", generate+"?format=yaml", ""); w.Code != 400 {
		t.Errorf("an unknown form: %d %s", w.Code, w.Body)
	}
	for _, format := range []string{"spl", "sigma"} {
		for _, prompt := range append(prompts, scenarioPrompt(format, true)) {
			if strings.Contains(prompt, "%!") || strings.Contains(prompt, "%s") {
				t.Errorf("the prompt was not filled in: %s", prompt)
			}
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE security_sources SET config=config||'{"streams":[{"kind":"audit"},{"kind":"alert","findings":"artex_web"}]}' WHERE enabled`); err != nil {
		t.Fatal(err)
	}
	if got := read("POST", generate+"?format=sigma").Scenario; !strings.Contains(got.Stages[0].RuleDraft.Query, "\n  category: artex_web\n") {
		t.Errorf("the log type of the connection: %s", got.Stages[0].RuleDraft.Query)
	}
	add("") // a Splunk connection, as saved before there were types
	if got := read("GET", path).SuggestedRuleFormat; got != "spl" {
		t.Errorf("with both: %q", got)
	}
}

// A copy of a field is worth nothing to a model that is not told what it holds.
func TestSigmaPromptExplainsTheCopies(t *testing.T) {
	_, explained, _ := strings.Cut(scenarioPrompt("sigma", false), "중에서만 고르세요.")
	copies := 0
	for _, field := range scenarioLogFields {
		if strings.HasSuffix(field, "_norm") || strings.HasSuffix(field, "_sql") {
			copies++
			if !strings.Contains(explained, field) {
				t.Errorf("the prompt does not say what %s holds", field)
			}
		}
	}
	if copies != 6 {
		t.Errorf("%d copies to choose from", copies)
	}
}
