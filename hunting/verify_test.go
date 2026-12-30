package hunting

import (
	"encoding/json"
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
		{"text_a_url_encodes", func(s *Stage) { s.PathContains = []string{"' OR 1=1"} }, "insufficient_data"},
	} {
		t.Run(test.name, func(t *testing.T) {
			req, design, in := absenceFixture()
			in.Observations, in.ReviewedRefs = nil, nil
			in.Collections[0].Events[1].Raw = `{"target":"lab.example","path":"/search","query":"q=1 union select 2","event_kind":"web"}`
			test.change(&design.Stages[0])
			out, err := Verify(req, design, in)
			if err != nil || out.Stages[0].Status != test.status {
				t.Fatalf("%+v %v", out, err)
			}
		})
	}
}
