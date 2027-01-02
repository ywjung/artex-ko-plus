package hunting

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/investigation"
)

func TestVerifyRejectsMissingRequiredFieldsEvenWithObservedClaim(t *testing.T) {
	req, design := testRequest(), testDesign()
	design.Stages[0].RequiredFields = append(design.Stages[0].RequiredFields, "process.Image")
	result, err := Verify(req, design, testInvestigation(req))
	if err != nil || result.Stages[0].Status != "insufficient_data" || len(result.Stages[0].MissingFields) != 1 || result.Stages[0].MissingFields[0] != "process.Image" || result.ImpactConfirmed {
		t.Fatalf("%+v %v", result, err)
	}
}

func TestVerifyPartialInvestigationDoesNotBecomeComplete(t *testing.T) {
	req, design := testRequest(), testDesign()
	in := testInvestigation(req)
	in.Status = "insufficient_data"
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "evidence_observed" || out.Status != "partial" || out.ImpactConfirmed {
		t.Fatalf("partial investigation was upgraded: %+v %v", out, err)
	}
}

func TestVerifyRejectsUncollectedOutOfScopeAndContradictoryRefs(t *testing.T) {
	for _, kind := range []string{"invented_ref", "match_not_cited", "wrong_source_kind", "wrong_target", "outside_time", "widened_scope", "wrong_mapping", "conflicting_ref", "unknown_stage", "wrong_stage_selector", "missing_raw"} {
		t.Run(kind, func(t *testing.T) {
			req, design := testRequest(), testDesign()
			in := testInvestigation(req)
			switch kind {
			case "invented_ref":
				in.Observations[0].EvidenceRefs, in.Observations[0].MatchingRefs = []string{"invented"}, []string{"invented"}
			case "match_not_cited":
				in.Observations[0].MatchingRefs = []string{"elsewhere"}
			case "wrong_source_kind":
				in.Collections[0].SourceKind = "file"
			case "wrong_target":
				in.Collections[0].Events[0].Target = "outside.example"
			case "outside_time":
				in.Collections[0].Events[0].Timestamp = req.Scope.End
			case "widened_scope":
				in.Collections[0].Scope.Start = req.Scope.Start.Add(-time.Hour)
			case "wrong_mapping":
				in.Collections[0].Mapping.Target = "other_host"
			case "unknown_stage":
				in.Observations[0].StageID = "not-in-design"
			case "wrong_stage_selector":
				in.Collections[0].Events[0].EventKind = "host"
			case "missing_raw":
				in.Collections[0].Events[0].Raw = ""
			case "conflicting_ref":
				other := in.Collections[0]
				other.Events = append([]investigation.Event{}, other.Events...)
				other.Events[0].Raw = `{"target":"lab.example","path":"/other.php"}`
				in.Collections = append(in.Collections, other)
			}
			out, err := Verify(req, design, in)
			if err != nil || out.Stages[0].Status != "insufficient_data" || out.ImpactConfirmed {
				t.Fatalf("%+v %v", out, err)
			}
		})
	}
}

func TestVerifyKnownVerificationIsNotExternalIntrusionEvidence(t *testing.T) {
	req := testRequest()
	in := testInvestigation(req)
	in.Collections[0].Events[0].KnownARTEX = true
	out, err := Verify(req, testDesign(), in)
	if err != nil || out.Stages[0].Status != "insufficient_data" || len(out.Stages[0].EvidenceRefs) != 0 || len(out.Stages[0].KnownVerificationRefs) != 1 {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestVerifyInferredRequiresNormalAlternativeAndNeverConfirmsImpact(t *testing.T) {
	req := testRequest()
	in := testInvestigation(req)
	in.Observations[0].Kind = "inferred"
	out, err := Verify(req, testDesign(), in)
	if err != nil || out.Stages[0].Status != "insufficient_data" || out.Stages[0].RejectedObservations != 1 {
		t.Fatalf("%+v %v", out, err)
	}
	in.Observations[0].Alternatives = []string{"정상 페이지 접근"}
	out, err = Verify(req, testDesign(), in)
	if err != nil || out.Stages[0].Status != "inferred" || out.ImpactConfirmed {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestVerifyAbsenceRequiresWholeScopeAndAvailableFields(t *testing.T) {
	req := testRequest()
	in := testInvestigation(req)
	in.Observations = nil
	in.Collections[0].Events[0].Path = "/help.html"
	in.Collections[0].Events[0].Raw = `{"target":"lab.example","path":"/help.html","event_kind":"web"}`
	out, err := Verify(req, testDesign(), in)
	if err != nil || out.Stages[0].Status != "not_observed" {
		t.Fatalf("%+v %v", out, err)
	}
	in.ScopeCoverageConfirmed = false
	out, err = Verify(req, testDesign(), in)
	if err != nil || out.Stages[0].Status != "insufficient_data" {
		t.Fatalf("filtered search yielded absence: %+v %v", out, err)
	}
	in.ScopeCoverageConfirmed = true
	in.Collections[0].Scope.Start = req.Scope.Start.Add(time.Second)
	out, err = Verify(req, testDesign(), in)
	if err != nil || out.Stages[0].Status != "insufficient_data" {
		t.Fatalf("narrowed search yielded absence: %+v %v", out, err)
	}
	in.Collections[0].Scope = req.Scope
	in.Collections[0].Events = nil
	out, err = Verify(req, testDesign(), in)
	if err != nil || out.Stages[0].Status != "insufficient_data" {
		t.Fatalf("zero logs yielded a clean result: %+v %v", out, err)
	}
}

func TestVerifyRawNestedFieldsAndSplunkFallbackUseLiteralKeyPrecedence(t *testing.T) {
	for _, test := range []struct{ name, raw, status string }{
		{"nested", `{"process":{"Image":"php"}}`, "evidence_observed"},
		{"literal", `{"process.Image":"php"}`, "evidence_observed"},
		{"literal_null", `{"process.Image":null,"process":{"Image":"php"}}`, "insufficient_data"},
		{"ambiguous_array", `{"process.Image":["php","other"]}`, "insufficient_data"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, design := testRequest(), testDesign()
			design.Stages[0].RequiredFields = append(design.Stages[0].RequiredFields, "process.Image")
			in := testInvestigation(req)
			wrapper, _ := json.Marshal(map[string]any{"_raw": test.raw})
			in.Collections[0].Events[0].Raw = string(wrapper)
			out, err := Verify(req, design, in)
			if err != nil || out.Stages[0].Status != test.status {
				t.Fatalf("%+v %v", out, err)
			}
		})
	}
}

func TestVerifyDuplicateObservationsAndPartialStagesDoNotInventCompletion(t *testing.T) {
	req, design := testRequest(), testDesign()
	in := testInvestigation(req)
	in.Observations = append(in.Observations, in.Observations[0])
	next := design.Stages[0]
	next.ID, next.DependsOn, next.RequiredFields = "stage-2", []string{"stage-1"}, []string{"process.Image"}
	design.Stages = append(design.Stages, next)
	out, err := Verify(req, design, in)
	if err != nil || out.Status != "partial" || out.Stages[0].Status != "evidence_observed" || out.Stages[1].Status != "insufficient_data" || len(out.Stages[0].EvidenceRefs) != 1 || out.Stages[0].RejectedObservations != 0 {
		t.Fatalf("%+v %v", out, err)
	}
}

// Nothing says which field would answer such a question, so neither a record nor its
// absence does.
func TestVerifyLeavesAQuestionWithoutFieldsOpen(t *testing.T) {
	for want, fixture := range map[string]func() (Request, Design, InvestigationResult){
		"evidence_observed": func() (Request, Design, InvestigationResult) {
			return testRequest(), testDesign(), testInvestigation(testRequest())
		},
		"not_observed": absenceFixture,
	} {
		req, design, in := fixture()
		open, same := design.Stages[0], in.Observations[0]
		open.ID, open.RequiredFields, same.StageID = "stage-2", nil, "stage-2"
		design.Stages, in.Observations = append(design.Stages, open), append(in.Observations, same)
		in.ReviewedRefs = map[string][]string{"stage-1": in.ReviewedRefs["stage-1"], "stage-2": in.ReviewedRefs["stage-1"]}
		out, err := Verify(req, design, in)
		if err != nil || out.Status != "partial" || out.Stages[0].Status != want || out.Stages[1].Status != "insufficient_data" || !strings.Contains(strings.Join(out.Stages[1].Reasons, " "), "필드를 정하지 못") {
			t.Errorf("%s: %v %s %+v", want, err, out.Status, out.Stages)
		}
	}
}

// absenceFixture is a finished search of two outside requests, both read in
// full, for a question that names no path of its own.
func absenceFixture() (Request, Design, InvestigationResult) {
	req, design := testRequest(), testDesign()
	design.Stages[0].EventKinds, design.Stages[0].PathContains = nil, nil
	in := testInvestigation(req)
	other := in.Collections[0].Events[0]
	other.Ref, other.ID, other.Path, other.Raw = "sha256:source:2", "event-2", "/search", `{"target":"lab.example","path":"/search","event_kind":"web"}`
	in.Collections[0].Events = append(in.Collections[0].Events, other)
	in.Observations[0].Summary = "두 요청의 원문에 SQL 구문은 없습니다."
	in.Observations[0].EvidenceRefs = []string{"sha256:source:1", other.Ref}
	in.Observations[0].MatchingRefs = []string{}
	in.ReviewedRefs = map[string][]string{"stage-1": {"sha256:source:1", other.Ref}}
	return req, design, in
}

func TestVerifyAnObservationOfAbsenceIsNotEvidence(t *testing.T) {
	req, design, in := absenceFixture()
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "not_observed" || len(out.Stages[0].EvidenceRefs) != 0 || out.Status != "completed" {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestVerifyAbsenceNeedsEveryRecordReadInFull(t *testing.T) {
	req, design, in := absenceFixture()
	in.ReviewedRefs["stage-1"] = in.ReviewedRefs["stage-1"][:1]
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "insufficient_data" || !strings.Contains(strings.Join(out.Stages[0].Reasons, " "), "2건 중 1건") {
		t.Fatalf("%+v %v", out, err)
	}
	// Another stage's reading does not answer this stage's question.
	in.ReviewedRefs = map[string][]string{"stage-9": {"sha256:source:1", "sha256:source:2"}}
	if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status != "insufficient_data" {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestVerifyAbsenceYieldsToAStatedGapOrAnIncompleteSearch(t *testing.T) {
	req, design, in := absenceFixture()
	in.Observations = append(in.Observations, Observation{StageID: "stage-1", Kind: "insufficient_data", Summary: "쿼리 조립 방식은 접속 로그로 알 수 없습니다.", NextSteps: []string{"소스 확인"}})
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "insufficient_data" || out.Status != "insufficient_data" {
		t.Fatalf("%+v %v", out, err)
	}
	req, design, in = absenceFixture()
	in.Collections[0].Complete = false
	if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status != "insufficient_data" {
		t.Fatalf("%+v %v", out, err)
	}
}

// The behaviour was only seen in ARTEX's own verification requests; the
// unrelated request cited next to them must not stand in for it.
func TestVerifyAVerificationRequestDoesNotVouchForItsNeighbour(t *testing.T) {
	req, design, in := absenceFixture()
	in.Collections[0].Events[0].KnownARTEX = true
	in.Observations[0].MatchingRefs = []string{"sha256:source:1"}
	in.ReviewedRefs["stage-1"] = []string{"sha256:source:2"}
	out, err := Verify(req, design, in)
	stage := out.Stages[0]
	if err != nil || stage.Status != "not_observed" || len(stage.EvidenceRefs) != 0 || len(stage.KnownVerificationRefs) != 1 || !strings.Contains(stage.Summary, "ARTEX 검증") {
		t.Fatalf("%+v %v", out, err)
	}
}

func TestVerifyOnlyTheMatchingRecordIsLinked(t *testing.T) {
	req, design, in := absenceFixture()
	in.Observations[0].MatchingRefs = []string{"sha256:source:2"}
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "evidence_observed" || len(out.Stages[0].EvidenceRefs) != 1 || out.Stages[0].EvidenceRefs[0] != "sha256:source:2" {
		t.Fatalf("%+v %v", out, err)
	}
}

// A record cited for context may lie outside the stage's own path condition.
func TestVerifyContextOutsideTheStageConditionIsNotAnIntegrityProblem(t *testing.T) {
	req, design, in := absenceFixture()
	design.Stages[0].PathContains = []string{".php"}
	in.Observations[0].MatchingRefs = []string{"sha256:source:1"}
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "evidence_observed" || out.Stages[0].RejectedObservations != 0 {
		t.Fatalf("%+v %v", out, err)
	}
}

// With nothing but verification requests in the logs, the fields are there and
// outside activity is what is missing.
func TestVerifyOnlyVerificationRequestsIsNotAMissingField(t *testing.T) {
	req := testRequest()
	in := testInvestigation(req)
	in.Collections[0].Events[0].KnownARTEX = true
	out, err := Verify(req, testDesign(), in)
	if err != nil || out.Stages[0].Status != "insufficient_data" || len(out.Stages[0].MissingFields) != 0 {
		t.Fatalf("%+v %v", out, err)
	}
}

// The log records request bodies, as ARTEX's own login shows. An outside request
// without a body is not a log without that field.
func TestVerifyAFieldTheLogsRecordIsNotMissing(t *testing.T) {
	req, design, in := absenceFixture()
	design.Stages[0].RequiredFields = []string{"timestamp", "target", "body_fields"}
	in.Collections[0].Events[0].KnownARTEX = true
	in.Collections[0].Events[0].Raw = `{"target":"lab.example","path":"/login","body_fields":"email=a@lab.example","event_kind":"web"}`
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "not_observed" || len(out.Stages[0].MissingFields) != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	// It still has to be in the very record that is called evidence.
	in.Observations[0].MatchingRefs = []string{"sha256:source:2"}
	if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status == "evidence_observed" {
		t.Fatalf("%+v %v", out, err)
	}
}

// "No record matched the condition" is only an answer when the condition could
// have matched: a kind these logs never use, or text that sits in the query
// string, says nothing about what happened.
func TestVerifyAConditionTheLogsCannotMeetIsNotAbsence(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*Stage)
		status string
	}{
		{"path_not_requested", func(s *Stage) { s.PathContains = []string{"/admin"} }, "not_observed"},
		{"unknown_kind", func(s *Stage) { s.EventKinds = []string{"waf_block"} }, "insufficient_data"},
		{"text_from_the_query", func(s *Stage) { s.PathContains = []string{"UNION"} }, "insufficient_data"},
		{"only_in_the_original", func(s *Stage) { s.PathContains = []string{"/secret/users"} }, "insufficient_data"},
		{"text_a_url_encodes", func(s *Stage) { s.PathContains = []string{"' OR 1=1"} }, "insufficient_data"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, design, in := absenceFixture()
			in.Observations, in.ReviewedRefs = nil, nil
			in.Collections[0].Events[1].Raw = `{"target":"lab.example","path":"/search","query":"q=1 union select 2","original":"/secret/x/../users","event_kind":"web"}`
			test.change(&design.Stages[0])
			out, err := Verify(req, design, in)
			if err != nil || out.Stages[0].Status != test.status {
				t.Fatalf("%+v %v", out, err)
			}
		})
	}
}

// The client chooses how to write a path. An encoded request for the very path
// a question names must neither pass for "never requested" nor be thrown out as
// evidence.
func TestVerifyAnEncodedPathStillMeetsTheStageCondition(t *testing.T) {
	for _, path := range []string{"/%61dmin/users", "/ADMIN/users", "/x/..%2fadmin/users", "//admin/users", "/..%c0%afadmin"} {
		t.Run(path, func(t *testing.T) {
			req, design, in := absenceFixture()
			design.Stages[0].PathContains = []string{"/admin"}
			in.Collections[0].Events[1].Path = path
			observations := in.Observations
			in.Observations, in.ReviewedRefs = nil, nil
			out, err := Verify(req, design, in)
			if err != nil || out.Stages[0].Status != "insufficient_data" {
				t.Fatalf("nobody read the request: %+v %v", out, err)
			}
			in.Observations = observations
			in.Observations[0].MatchingRefs = []string{"sha256:source:2"}
			if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status != "evidence_observed" || out.Stages[0].RejectedObservations != 0 {
				t.Fatalf("the request itself was refused: %+v %v", out, err)
			}
		})
	}
}

// A server leaves ";x=1" and "/x/.." out of a path, and a question names a path
// the way people write a route. The record such a question is about must be read
// before anybody may say "not observed", although another path has been.
func TestVerifyAConditionWrittenAnotherWayThanThePath(t *testing.T) {
	for _, test := range []struct{ condition, path, query string }{
		{"/actuator/env", "/actuator;/env", ""},
		{"/admin/users", "/admin/x/../users", ""},
		{"/rest/search?q=", "/rest/search", "q=1' UNION SELECT 2"},
		{"/uploads/*.php", "/uploads/shell.php", ""},
		{"/rest/basket/{id}", "/rest/basket/5", ""},
	} {
		t.Run(test.condition, func(t *testing.T) {
			req, design, in := absenceFixture()
			design.Stages[0].PathContains = []string{"/app", test.condition}
			read, other := &in.Collections[0].Events[0], &in.Collections[0].Events[1]
			read.Path, read.Raw = "/app/page", `{"target":"lab.example","path":"/app/page","event_kind":"web"}`
			other.Path, other.Raw = test.path, fmt.Sprintf(`{"target":"lab.example","path":%q,"query":%q,"event_kind":"web"}`, test.path, test.query)
			in.Observations[0].EvidenceRefs = []string{read.Ref}
			in.ReviewedRefs["stage-1"] = []string{read.Ref}
			out, err := Verify(req, design, in)
			if err != nil || out.Stages[0].Status != "insufficient_data" || !strings.Contains(strings.Join(out.Stages[0].Reasons, " "), "2건 중 1건") {
				t.Fatalf("nobody read the other request: %+v %v", out.Stages[0], err)
			}
			in.Observations[0].EvidenceRefs, in.Observations[0].MatchingRefs = []string{other.Ref}, []string{other.Ref}
			if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status != "evidence_observed" {
				t.Fatalf("the request itself was refused: %+v %v", out.Stages[0], err)
			}
		})
	}
}

// A log without paths cannot say that a path was never requested.
func TestVerifyALogWithoutPathsLeavesAPathQuestionOpen(t *testing.T) {
	req, design, in := absenceFixture()
	design.Stages[0].PathContains, design.Stages[0].RequiredFields = []string{"/admin"}, []string{"timestamp", "target"}
	in.Observations, in.ReviewedRefs = nil, nil
	req.Scope.PathPrefix, in.Collections[0].Scope.PathPrefix = "", ""
	for i := range in.Collections[0].Events {
		in.Collections[0].Events[i].Path = ""
		in.Collections[0].Events[i].Raw = `{"target":"lab.example","message":"login"}`
	}
	if out, err := Verify(req, design, in); err != nil || out.Stages[0].Status != "insufficient_data" {
		t.Fatalf("%+v %v", out, err)
	}
}

// A record that names no kind, or keeps its path under another name, may be the
// very one a question asks about. Nobody can say "not observed" before it has
// been read, and it counts as evidence when it shows the behaviour.
func TestVerifyARecordWithoutItsKindOrPathIsNotLeftOut(t *testing.T) {
	for _, test := range []struct {
		name, path, kind, raw string
	}{
		{"no_kind", "/admin/export", "", `{"target":"lab.example","path":"/admin/export"}`},
		{"no_path", "", "web", `{"target":"lab.example","request_uri":"/%61dmin/export","event_kind":"web"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, design, in := absenceFixture()
			stage := &design.Stages[0]
			stage.EventKinds, stage.PathContains, stage.RequiredFields = []string{"web"}, []string{"/admin"}, []string{"timestamp", "target"}
			read, blank := in.Collections[0].Events[0], in.Collections[0].Events[1]
			read.Path, read.Raw = "/admin/login", `{"target":"lab.example","path":"/admin/login","event_kind":"web"}`
			blank.Ref, blank.ID, blank.Path, blank.EventKind, blank.Raw = "sha256:source:3", "event-3", test.path, test.kind, test.raw
			in.Collections[0].Events = []investigation.Event{read, in.Collections[0].Events[1], blank} // the second asks for /search
			in.Observations[0].EvidenceRefs = []string{read.Ref}
			in.ReviewedRefs["stage-1"] = []string{read.Ref}
			out, err := Verify(req, design, in)
			if err != nil || out.Stages[0].Status != "insufficient_data" || !strings.Contains(strings.Join(out.Stages[0].Reasons, " "), "2건 중 1건") {
				t.Fatalf("nobody read the other request: %+v %v", out.Stages[0], err)
			}
			in.ReviewedRefs["stage-1"] = []string{read.Ref, blank.Ref}
			if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status != "not_observed" || !strings.Contains(out.Stages[0].Summary, "그 값이 적히지 않은 2건") {
				t.Fatalf("both were read: %+v %v", out.Stages[0], err)
			}
			in.Observations[0].EvidenceRefs, in.Observations[0].MatchingRefs = []string{blank.Ref}, []string{blank.Ref}
			if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status != "evidence_observed" || out.Stages[0].RejectedObservations != 0 {
				t.Fatalf("the request itself was refused: %+v %v", out.Stages[0], err)
			}
		})
	}
	// Another log's record without a path does not show the text, so it is not
	// one of the records to read.
	stage := Stage{PathContains: []string{"/admin"}}
	if stage.Matches(investigation.Event{Raw: `{"message":"login"}`}) {
		t.Error("a record that never mentions the path has to be read")
	}
}

func TestVerifyAPathNeverRequestedYieldsToAStatedGap(t *testing.T) {
	req, design, in := absenceFixture()
	design.Stages[0].PathContains = []string{"/admin"}
	in.ReviewedRefs = nil
	in.Observations = []Observation{{StageID: "stage-1", Kind: "insufficient_data", Summary: "관리 화면은 다른 서버의 로그에 남습니다.", NextSteps: []string{"관리 서버 로그 연결"}}}
	out, err := Verify(req, design, in)
	reasons := strings.Join(out.Stages[0].Reasons, " ")
	if err != nil || out.Stages[0].Status != "insufficient_data" || !strings.Contains(reasons, "/admin") {
		t.Fatalf("%+v %v", out, err)
	}
	// The app writes such a gap too, for a stage it did not start.
	if strings.Contains(reasons, "AI가") {
		t.Fatalf("the reason names an author it does not know: %s", reasons)
	}
}

// A hypothesis has, by definition, no record that shows the behaviour itself.
// It stands on the records it cites and is neither lost nor turned into "not
// observed".
func TestVerifyAHypothesisWithoutAMatchingRecordIsKept(t *testing.T) {
	req, design, in := absenceFixture()
	guess := Observation{StageID: "stage-1", Kind: "inferred", Summary: "짧은 간격의 요청이 자동화 도구일 수 있습니다.", EvidenceRefs: []string{"sha256:source:2"}, MatchingRefs: []string{}, Alternatives: []string{"새로 고침"}}
	in.Observations = append(in.Observations, guess)
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "inferred" || len(out.Stages[0].EvidenceRefs) != 1 || out.Stages[0].EvidenceRefs[0] != "sha256:source:2" {
		t.Fatalf("%+v %v", out, err)
	}
	// What it cites is outside this question, so there is no hypothesis to show;
	// still, somebody saw something, and "nothing" would be the wrong answer.
	design.Stages[0].PathContains = []string{".php"}
	if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status != "insufficient_data" || out.Stages[0].RejectedObservations != 0 || len(out.Stages[0].MissingFields) != 0 {
		t.Fatalf("%+v %v", out, err)
	}
	// ARTEX's own requests are no reason to doubt that others did nothing.
	in.Collections[0].Events[1].KnownARTEX = true
	if out, err = Verify(req, design, in); err != nil || out.Stages[0].Status != "not_observed" {
		t.Fatalf("%+v %v", out, err)
	}
}

// Saying that ARTEX's own requests do not show the behaviour is not a statement
// about anybody else's.
func TestVerifyAbsenceMustBeSaidAboutOutsideRecords(t *testing.T) {
	req, design, in := absenceFixture()
	in.Collections[0].Events[0].KnownARTEX = true
	in.Observations[0].EvidenceRefs = []string{"sha256:source:1"}
	in.ReviewedRefs["stage-1"] = []string{"sha256:source:2"}
	if out, err := Verify(req, design, in); err != nil || out.Stages[0].Status != "insufficient_data" {
		t.Fatalf("%+v %v", out, err)
	}
}

// ARTEX's requests show what a log records only for the log they were kept in.
func TestVerifyAVerificationRequestVouchesOnlyForItsOwnLog(t *testing.T) {
	source := func(sourcetype, index string) string {
		raw, _ := json.Marshal([]string{"splunk-events.jsonl", sourcetype, "", "", index})
		return string(raw)
	}
	for _, test := range []struct {
		name, own, others, status string
	}{
		{"another_log", source("juice:audit", "a"), source("nginx:access", "a"), "insufficient_data"},
		{"another_index", source("", "audit-2026.12.30"), source("", "nginx-2026.12.30"), "insufficient_data"},
		{"same_log", source("juice:audit", "a"), source("juice:audit", "b"), "not_observed"},
		{"next_day", source("", "audit-2026.12.30"), source("", "audit-2026.12.31"), "not_observed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, design, in := absenceFixture()
			design.Stages[0].RequiredFields = []string{"timestamp", "target", "body_fields"}
			events := in.Collections[0].Events
			events[0].KnownARTEX, events[0].Source = true, test.own
			events[0].Raw = `{"target":"lab.example","path":"/login","body_fields":"email=a@lab.example","event_kind":"web"}`
			events[1].Source = test.others
			out, err := Verify(req, design, in)
			if err != nil || out.Stages[0].Status != test.status {
				t.Fatalf("%+v %v", out, err)
			}
		})
	}
}

// Only the records that fit the question's own condition were read, and the
// answer has to say so.
func TestVerifyAbsenceNamesTheConditionItWasReadUnder(t *testing.T) {
	req, design, in := absenceFixture()
	design.Stages[0].EventKinds, design.Stages[0].PathContains = []string{"web"}, []string{".php"}
	in.Observations[0].EvidenceRefs = []string{"sha256:source:1"}
	in.ReviewedRefs["stage-1"] = []string{"sha256:source:1"}
	out, err := Verify(req, design, in)
	if err != nil || out.Stages[0].Status != "not_observed" {
		t.Fatalf("%+v %v", out, err)
	}
	for _, part := range []string{"외부 기록 2건", "1건", ".php", "web"} {
		if !strings.Contains(out.Stages[0].Summary, part) {
			t.Errorf("%q is missing in %q", part, out.Stages[0].Summary)
		}
	}
}

// Reading more records does not help when one of them is too long to be read.
func TestVerifySaysThatARecordIsTooLongToRead(t *testing.T) {
	req, design, in := absenceFixture()
	in.Collections[0].Events[1].Raw = `{"target":"lab.example","path":"/search","event_kind":"web","body":"` + strings.Repeat("x", investigation.MaxReadBytes) + `"}`
	in.ReviewedRefs["stage-1"] = in.ReviewedRefs["stage-1"][:1]
	out, err := Verify(req, design, in)
	reasons := strings.Join(out.Stages[0].Reasons, " ")
	if err != nil || out.Stages[0].Status != "insufficient_data" || !strings.Contains(reasons, "4,096바이트") || !strings.Contains(reasons, "1건") {
		t.Fatalf("%+v %v", out, err)
	}

	// Only the wrapping makes this one long, and the AI is given it without.
	line, _ := json.Marshal(map[string]string{"target": "lab.example", "path": "/search", "event_kind": "web", "body": strings.Repeat(`"`, 1500)})
	stored, _ := json.Marshal(map[string]string{"_raw": string(line)})
	in.Collections[0].Events[1].Raw = string(stored)
	out, err = Verify(req, design, in)
	reasons = strings.Join(out.Stages[0].Reasons, " ")
	if err != nil || out.Stages[0].Status != "insufficient_data" || strings.Contains(reasons, "4,096바이트") || len(stored) <= investigation.MaxReadBytes {
		t.Fatalf("%d bytes: %+v %v", len(stored), out, err)
	}
}

// A stage may fix up to 40 paths; the verdict names the first few of them.
func TestVerifyNamesOnlyTheFirstConditions(t *testing.T) {
	req, design, in := absenceFixture()
	stage := &design.Stages[0]
	stage.PathContains = nil
	for i := range 12 {
		stage.PathContains = append(stage.PathContains, fmt.Sprintf("/absent-%02d", i))
	}
	in.Observations[0].EvidenceRefs = []string{"sha256:source:1"}
	in.ReviewedRefs["stage-1"] = []string{"sha256:source:1"}
	out, err := Verify(req, design, in)
	if err != nil {
		t.Fatal(err)
	}
	if summary := out.Stages[0].Summary; !strings.Contains(summary, "/absent-04 외 7개") || strings.Contains(summary, "/absent-05") {
		t.Errorf("%q", summary)
	}
}

// A record that does not belong to the question, or that lacks a field it needs,
// counts for nothing. It takes nothing away from the records that do show the
// behaviour.
func TestVerifyJudgesEveryCitedRecordByItself(t *testing.T) {
	const first, second = "sha256:source:1", "sha256:source:2"
	observe := func(refs ...string) Observation {
		return Observation{StageID: "stage-1", Kind: "observed", Summary: "내보내기 요청이 있습니다.", EvidenceRefs: refs, MatchingRefs: refs}
	}
	for _, test := range []struct {
		name         string
		path         string // the condition of the question
		observations []Observation
		status       string
		reason       string
		linked       []string
		missing      []string
	}{
		{"both are whole", "", []Observation{observe(first, second)}, "evidence_observed", "", []string{first, second}, nil},
		{"one is outside the condition", "/index.php", []Observation{observe(first, second)}, "evidence_observed", "1건", []string{first}, nil},
		{"one is outside the condition, said on its own", "/index.php", []Observation{observe(first), observe(second)}, "evidence_observed", "1건", []string{first}, nil},
		{"only the one outside the condition", "/index.php", []Observation{observe(second)}, "insufficient_data", "1건", nil, nil},
		{"one lacks a field", "user", []Observation{observe(first, second)}, "evidence_observed", "1건", []string{first}, nil},
		{"one lacks a field, said on its own", "user", []Observation{observe(second), observe(first)}, "evidence_observed", "1건", []string{first}, nil},
		// The operator can still open the record that was not enough.
		{"only the one that lacks a field", "user", []Observation{observe(second)}, "insufficient_data", "1건", []string{second}, []string{"user"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, design, in := absenceFixture()
			if test.path == "user" {
				design.Stages[0].RequiredFields = []string{"path", "user"}
				in.Collections[0].Events[0].User = "admin"
			} else if test.path != "" {
				design.Stages[0].PathContains = []string{test.path}
			}
			in.Observations = test.observations
			out, err := Verify(req, design, in)
			if err != nil {
				t.Fatal(err)
			}
			stage := out.Stages[0]
			if stage.Status != test.status || stage.RejectedObservations != 0 || !strings.Contains(strings.Join(stage.Reasons, "\n"), test.reason) {
				t.Errorf("%+v", stage)
			}
			if want := fmt.Sprint(test.linked, test.missing); fmt.Sprint(stage.EvidenceRefs, stage.MissingFields) != want {
				t.Errorf("linked and missing: %v %v, want %s", stage.EvidenceRefs, stage.MissingFields, want)
			}
		})
	}
}
