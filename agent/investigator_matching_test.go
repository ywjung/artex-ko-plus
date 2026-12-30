package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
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
	for name, input := range map[string]string{
		"not stated": `{"kind":"observed","summary":"SQL 구문이 없습니다.","evidence_refs":["ref-one"]}`,
		"not cited":  `{"kind":"observed","summary":"파일 요청","evidence_refs":["ref-one"],"matching_refs":["ref-two"]}`,
	} {
		if out := certCall(t, r.observationTool(), input); !out.IsError || !strings.Contains(out.Flatten(), "matching_refs") {
			t.Fatalf("%s: %s", name, out.Flatten())
		}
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
	for i := range 14 {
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
	if in.Unread.Count != unread || len(in.Unread.Refs) != 10 || slices.Contains(in.Unread.Refs, "ref-more-00") {
		t.Fatalf("%+v want %d", in.Unread, unread)
	}
	if out := certCall(t, r.readTool(), fmt.Sprintf(`{"refs":[%q]}`, in.Unread.Refs[0])); out.IsError {
		t.Fatal("a listed record cannot be read: " + out.Flatten())
	}
	if !r.fullSeen[in.Unread.Refs[0]] {
		t.Fatal("reading a whole original did not count")
	}
}
