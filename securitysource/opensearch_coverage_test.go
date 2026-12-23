package securitysource

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// coverageFixture answers the detector and rule searches: one enabled
// detector with four custom rules and a pre-packaged one, and a disabled
// detector whose own rule is left out. rules answers the rule searches.
func coverageFixture(t *testing.T, rules func(w http.ResponseWriter, r *http.Request)) (Config, Credentials) {
	t.Helper()
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/_plugins/_security_analytics/detectors/_search":
			body := decodeSearchBody(t, r)
			if fmt.Sprint(jsonAt(body, "query", "nested", "query", "terms", "detector.detector_type")) != "[artex_web]" ||
				jsonAt(body, "query", "nested", "path") != "detector" {
				raw, _ := json.Marshal(body)
				t.Errorf("detector search = %s", raw)
			}
			detector := func(enabled bool, custom ...string) map[string]any {
				refs := []map[string]any{}
				for _, id := range custom {
					refs = append(refs, map[string]any{"id": id})
				}
				packaged := []map[string]any{}
				if enabled {
					packaged = append(packaged, map[string]any{"id": "p1"})
				}
				return map[string]any{"_id": "d", "_source": map[string]any{"name": "web", "detector_type": "artex_web", "enabled": enabled,
					"inputs": []map[string]any{{"detector_input": map[string]any{"custom_rules": refs, "pre_packaged_rules": packaged}}}}}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"hits": map[string]any{"hits": []map[string]any{
				detector(true, "r1", "r2", "r3", "r4"), detector(false, "r5")}}})
		case r.Method == http.MethodPost && r.URL.Path == "/_plugins/_security_analytics/rules/_search":
			rules(w, r)
		default:
			t.Errorf("unexpected request %s %s", r.Method, r.URL)
			http.NotFound(w, r)
		}
	})
	c, err := validateOpenSearch(c)
	if err != nil {
		t.Fatal(err)
	}
	return c, auth
}

func coverageRules(t *testing.T) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		body := decodeSearchBody(t, r)
		if fmt.Sprint(body["_source"]) != "[rule.title rule.level rule.tags rule.queries.value rule.aggregationQueries rule.description rule.false_positives]" {
			t.Errorf("rule search fields = %v", body["_source"])
		}
		// Asked for by field, a rule comes under "rule" as stored; the
		// pre-packaged one here comes lifted, as a whole rule would.
		def := func(id, title, level string, tags ...string) map[string]any {
			values := []map[string]any{}
			for _, tag := range tags {
				values = append(values, map[string]any{"value": tag})
			}
			rule := map[string]any{"title": title, "level": level, "tags": values, "description": " About " + title + "\n",
				"false_positives": []map[string]any{{"value": "Testing " + title}, {"value": " "}}}
			if id == "r2" {
				delete(rule, "description")
				delete(rule, "false_positives")
			}
			if strings.HasPrefix(id, "p") {
				return map[string]any{"_id": id, "_source": rule}
			}
			return map[string]any{"_id": id, "_source": map[string]any{"rule": rule}}
		}
		var hits []map[string]any
		switch r.URL.Query().Get("pre_packaged") {
		case "false":
			if fmt.Sprint(jsonAt(body, "query", "ids", "values")) != "[r1 r2 r3 r4]" {
				t.Errorf("custom rule search = %v", body)
			}
			hits = []map[string]any{
				def("r1", "SQL injection", "high", "attack.initial_access", "attack.t1190"),
				def("r2", "XSS", "high", "attack.initial_access", "attack.T1190"),
				def("r3", "Admin API", "medium", "attack.discovery", "attack.t1087"),
				def("r4", "Odd header", "low", "attack.discovery"),
			}
		case "true":
			if fmt.Sprint(jsonAt(body, "query", "ids", "values")) != "[p1]" {
				t.Errorf("pre-packaged rule search = %v", body)
			}
			hits = []map[string]any{def("p1", "Scanner", "medium", "attack.reconnaissance", "attack.t1595.002")}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"hits": map[string]any{"hits": hits}})
	}
}

// fired is what the findings in the range showed: SQL injection three times,
// once from ARTEX; XSS twice; and a rule of no enabled detector once.
func coverageFiredRules() map[string]*firedRule {
	fired := map[string]*firedRule{}
	for i := range 3 {
		coverageFired(fired, "r1", "SQL injection", "high", []string{"attack.initial_access", "attack.t1190"}, i == 0)
	}
	coverageFired(fired, "r2", "XSS", "high", []string{"attack.t1190"}, false)
	coverageFired(fired, "r2", "XSS", "high", []string{"attack.t1190"}, false)
	coverageFired(fired, "x9", "Login failure", "low", []string{"attack.credential_access", "attack.t1110"}, false)
	coverageFired(fired, "", "nameless", "low", nil, false) // no id: not placed
	return fired
}

func coverageIDs(list []CoverageTechnique) []string {
	var out []string
	for _, t := range list {
		out = append(out, t.ID+"/"+t.Status+"/"+strings.Join(t.Tactics, "+"))
	}
	return out
}

func TestOverviewCoverage(t *testing.T) {
	c, auth := coverageFixture(t, coverageRules(t))
	got := overviewCoverage(readRuleBook(t.Context(), c, auth, []string{"artex_web"}, nil), coverageFiredRules())
	if !got.Read || got.Note != "" || got.Detectors != 1 || got.Rules != 6 {
		t.Fatalf("coverage = %+v", got)
	}
	// In ATT&CK order; a technique ARTEX's own attack set off is validated.
	want := []string{"T1595.002/rule/reconnaissance", "T1190/validated/initial_access", "T1110/detected/credential_access",
		"T1087/rule/discovery"}
	if ids := coverageIDs(got.Techniques); !reflect.DeepEqual(ids, want) {
		t.Fatalf("techniques = %v, want %v", ids, want)
	}
	if rules := got.Techniques[1].Rules; !reflect.DeepEqual(rules, []CoverageRule{
		{ID: "r1", Name: "SQL injection", Level: "high", Count: 3, Artex: 1}, {ID: "r2", Name: "XSS", Level: "high", Count: 2}}) {
		t.Fatalf("T1190 rules = %+v", rules)
	}
	if !reflect.DeepEqual(got.Untagged, []CoverageRule{{ID: "r4", Name: "Odd header", Level: "low"}}) {
		t.Fatalf("untagged = %+v", got.Untagged)
	}
}

// What the authors wrote comes for the incidents' rules only, by title.
func TestRuleBookAbout(t *testing.T) {
	c, auth := coverageFixture(t, coverageRules(t))
	book := readRuleBook(t.Context(), c, auth, []string{"artex_web"}, nil)
	incident := func(rules ...string) OverviewIncident {
		var out OverviewIncident
		for _, rule := range rules {
			out.Rules = append(out.Rules, IncidentRule{Rule: rule})
		}
		return out
	}
	// XSS says nothing of itself; the last rule is of no enabled detector.
	got := book.about([]OverviewIncident{incident("SQL injection", "XSS"), incident("Scanner", "SQL injection", "Login failure")})
	want := map[string]RuleAbout{
		"SQL injection": {Description: "About SQL injection", FalsePositives: []string{"Testing SQL injection"}},
		"Scanner":       {Description: "About Scanner", FalsePositives: []string{"Testing Scanner"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("about = %+v, want %+v", got, want)
	}
	if got := (&ruleBook{}).about([]OverviewIncident{incident("SQL injection")}); len(got) != 0 {
		t.Fatalf("about without rules = %+v", got)
	}
}

// Without leave to read rule definitions only the rules that matched are
// placed, and the note says which permission is missing.
func TestOverviewCoverageWithoutRules(t *testing.T) {
	c, auth := coverageFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":{"type":"security_exception","reason":"no permissions"}}`, http.StatusForbidden)
	})
	got := overviewCoverage(readRuleBook(t.Context(), c, auth, []string{"artex_web"}, nil), coverageFiredRules())
	if got.Read || !strings.Contains(got.Note, "rule/search") || got.Detectors != 1 || got.Rules != 3 {
		t.Fatalf("coverage = %+v", got)
	}
	want := []string{"T1190/validated/initial_access", "T1110/detected/credential_access"}
	if ids := coverageIDs(got.Techniques); !reflect.DeepEqual(ids, want) {
		t.Fatalf("techniques = %v, want %v", ids, want)
	}
}

func TestOverviewCoverageWithoutDetectors(t *testing.T) {
	c, auth := openSearchFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":{"type":"illegal_argument_exception","reason":"bad query"}}`, http.StatusBadRequest)
	})
	c, err := validateOpenSearch(c)
	if err != nil {
		t.Fatal(err)
	}
	got := overviewCoverage(readRuleBook(t.Context(), c, auth, []string{"artex_web"}, nil), coverageFiredRules())
	if got.Read || !strings.HasPrefix(got.Note, "탐지기 목록을 읽지 못했습니다") || !strings.Contains(got.Note, "bad query") || got.Rules != 3 ||
		len(got.Techniques) != 2 {
		t.Fatalf("coverage = %+v", got)
	}
}

// Rules left with the app stand in for the ones the account may not read,
// but only when they are the detectors' own, every one of them.
func TestOverviewCoverageKeptRules(t *testing.T) {
	c, auth := coverageFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":{"type":"security_exception","reason":"no permissions"}}`, http.StatusForbidden)
	})
	kept := []RuleDefinition{{ID: "other", Title: "Another cluster's"}, {ID: "p1", Title: "Scanner", Level: "medium", Tags: []string{"attack.t1595"}}}
	for _, id := range []string{"r1", "r2", "r3", "r4"} {
		kept = append(kept, RuleDefinition{ID: id, Title: "rule " + id, Level: "high", Tags: []string{"attack.t1190"}})
	}
	read := func() ([]RuleDefinition, error) { return kept, nil }
	got := overviewCoverage(readRuleBook(t.Context(), c, auth, []string{"artex_web"}, read), nil)
	if !got.Read || got.Note != "" || got.Rules != 5 || !reflect.DeepEqual(coverageIDs(got.Techniques), []string{"T1190/rule/", "T1595/rule/"}) {
		t.Fatalf("coverage = %+v", got)
	}
	kept = kept[:len(kept)-1] // r4 is the detector's and not among them
	if got := overviewCoverage(readRuleBook(t.Context(), c, auth, []string{"artex_web"}, read), nil); got.Read || !strings.Contains(got.Note, "rule/search") || got.Rules != 0 {
		t.Fatalf("coverage with a rule missing = %+v", got)
	}
}
