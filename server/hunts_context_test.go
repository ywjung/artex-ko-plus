package server

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/hunting"
	"github.com/Autumn-27/artex/investigation"
)

func TestHuntStageContextPreservesCompleteShortContract(t *testing.T) {
	stage := hunting.Stage{ID: "stage-1", DetectionQuestion: "실제 요청이 기록됐는가?", RequiredFields: []string{"timestamp", "target", "path"}, SuccessCriteria: "원본의 대상과 요청을 확인합니다.", BenignAlternatives: []string{"정상 요청", "승인 점검"}}
	question, truncated, err := huntStageQuestion(stage, nil)
	var view huntStageContext
	if err != nil || truncated || len(question) > huntStageContextBytes || json.Unmarshal([]byte(question), &view) != nil {
		t.Fatalf("short contract lost: question=%q truncated=%v err=%v", question, truncated, err)
	}
	if view.DetectionQuestion != stage.DetectionQuestion || view.SuccessCriteria != stage.SuccessCriteria || !reflect.DeepEqual(view.RequiredFields, stage.RequiredFields) || !reflect.DeepEqual(view.BenignAlternatives, stage.BenignAlternatives) {
		t.Fatal("an affordable contract was changed")
	}
}

func TestHuntLongKoreanStageContractRemainsValidInsideInvestigatorClip(t *testing.T) {
	stage := hunting.Stage{ID: "stage-1", DetectionQuestion: strings.Repeat("원본에서 같은 요청과 후속 행동을 확인할 수 있는가?", 70), RequiredFields: []string{"timestamp", "target", "path", "process.parent_image", "process.command_line"}, SuccessCriteria: strings.Repeat("요청과 호스트 원본의 연결을 확인하며 상태 코드만으로 코드 실행을 확정하지 않습니다.", 60), BenignAlternatives: []string{strings.Repeat("승인된 관리자 작업과 정상 사용일 수 있습니다.", 40), "정기 상태 점검"}}
	prior := []hunting.Observation{{StageID: "earlier", Kind: "observed", Summary: strings.Repeat("선행 관측은 확인된 원문을 참조한 활동 해석입니다.", 50)}, {StageID: "later", Kind: "inferred", Summary: strings.Repeat("이전 추론은 확정 사실이 아닙니다.", 50)}}
	question, truncated, err := huntStageQuestion(stage, prior)
	var view huntStageContext
	if err != nil || !truncated || !utf8.ValidString(question) || len(question) > huntStageContextBytes || json.Unmarshal([]byte(question), &view) != nil {
		t.Fatalf("unsafe clipping: bytes=%d truncated=%v err=%v", len(question), truncated, err)
	}
	if !reflect.DeepEqual(view.RequiredFields, stage.RequiredFields) || !view.Truncated || view.DetectionQuestion == "" || view.SuccessCriteria == "" || len(view.BenignAlternatives) == 0 || !strings.Contains(view.Notice, "미확인") {
		t.Fatalf("requirements or explicit truncation notice missing: %+v", view)
	}
	if len(stage.DetectionQuestion) < huntStageContextBytes || len(stage.BenignAlternatives) != 2 || len(prior) != 2 {
		t.Fatal("original archived design or observations were mutated")
	}
}

func TestHuntStageContextNeverDropsSixteenMaximumLengthFields(t *testing.T) {
	fields := []string{}
	for i := 0; i < 16; i++ {
		fields = append(fields, fmt.Sprintf("field_%02d_%s", i, strings.Repeat("x", 91)))
	}
	stage := hunting.Stage{ID: "stage-1", DetectionQuestion: "활동 확인?", RequiredFields: fields, SuccessCriteria: "원문 확인", BenignAlternatives: []string{"정상 활동"}}
	question, _, err := huntStageQuestion(stage, nil)
	var view huntStageContext
	if err != nil || len(question) > huntStageContextBytes || json.Unmarshal([]byte(question), &view) != nil || !reflect.DeepEqual(view.RequiredFields, fields) {
		t.Fatalf("maximum fields were lost: bytes=%d err=%v view=%+v", len(question), err, view)
	}
	for _, field := range view.RequiredFields {
		if len(field) != 100 {
			t.Fatal("fixture does not cover the full supported field length")
		}
	}
}

func TestHuntStageContextFailsClosedWhenMinimumContractCannotFit(t *testing.T) {
	fields := []string{}
	for i := 0; i < 16; i++ {
		fields = append(fields, fmt.Sprintf("field_%02d_%s", i, strings.Repeat("x", 91)))
	}
	// JSON escaping is counted as part of the transmitted contract, not just
	// the source string length. Even minimum quoted excerpts cannot fit here.
	stage := hunting.Stage{ID: strings.Repeat("s", 64), DetectionQuestion: strings.Repeat(`"`, 1000), RequiredFields: fields, SuccessCriteria: strings.Repeat(`"`, 1000), BenignAlternatives: []string{strings.Repeat(`"`, 1000)}}
	question, truncated, err := huntStageQuestion(stage, nil)
	if err == nil || question != "" || !truncated {
		t.Fatal("a rejected contract was still returned for execution")
	}
}

// The model can only follow the conditions a verdict is read under when it is
// told them. A long list must not push the question itself out.
func TestHuntStageContextCarriesTheStageConditions(t *testing.T) {
	stage := hunting.Stage{ID: "stage-1", DetectionQuestion: strings.Repeat("관리 화면을 연 요청이 있는가? ", 8), RequiredFields: []string{"path"}, SuccessCriteria: "원문 확인", BenignAlternatives: []string{"정상 관리자"}, EventKinds: []string{"access"}, PathContains: []string{"/admin", "/login"}}
	read := func(stage hunting.Stage) (view huntStageContext, shortened bool) {
		question, shortened, err := huntStageQuestion(stage, nil)
		if err != nil || len(question) > huntStageContextBytes || json.Unmarshal([]byte(question), &view) != nil {
			t.Fatalf("%d bytes, %v", len(question), err)
		}
		return view, shortened
	}
	if view, shortened := read(stage); shortened || !reflect.DeepEqual(view.EventKinds, stage.EventKinds) || !reflect.DeepEqual(view.PathContains, stage.PathContains) {
		t.Errorf("conditions were not handed over: %+v", view)
	}
	stage.PathContains = nil
	for i := range 12 {
		stage.PathContains = append(stage.PathContains, fmt.Sprintf("/%d%s", i, strings.Repeat("x", 250)))
	}
	if view, shortened := read(stage); !shortened || view.DetectionQuestion != stage.DetectionQuestion || len(view.PathContains) != 0 {
		t.Errorf("a long condition list cost the question: %+v", view)
	}
}

// The summary of the stage before is cut short, so whether it found anything
// has to be said apart from it.
func TestHuntStageContextSaysWhetherTheStageBeforeFoundAnything(t *testing.T) {
	stage := hunting.Stage{ID: "stage-2", DetectionQuestion: "이어진 요청이 있는가?", RequiredFields: []string{"path"}, SuccessCriteria: "원문 확인", BenignAlternatives: []string{"정상 요청"}}
	for want, observation := range map[string]hunting.Observation{
		`"matching_records":0`: {StageID: "stage-1", Kind: "observed", Summary: "조회한 요청", EvidenceRefs: []string{"a", "b"}, MatchingRefs: []string{}},
		`"matching_records":1`: {StageID: "stage-1", Kind: "observed", Summary: "조회한 요청", EvidenceRefs: []string{"a", "b"}, MatchingRefs: []string{"b"}},
	} {
		if question, _, err := huntStageQuestion(stage, []hunting.Observation{observation}); err != nil || !strings.Contains(question, want) {
			t.Errorf("%s is missing: %s %v", want, question, err)
		}
	}
}

// A question that waited for another follows what that one has shown, whatever came after it.
func TestHuntQuestionHearsOfTheOneItWaitedFor(t *testing.T) {
	prior := []hunting.Observation{
		{StageID: "a", Kind: "observed", Summary: "a 근거", MatchingRefs: []string{"1", "2"}},
		{StageID: "a", Kind: "insufficient_data", Summary: "a 부족"},
		{StageID: "b", Kind: "observed", Summary: "b 근거", MatchingRefs: []string{"3"}},
		{StageID: "c", Kind: "inferred", Summary: "c 추론"},
		{StageID: "d", Kind: "observed", Summary: "d 정상"},
	}
	for _, test := range []struct {
		want string
		deps []string
	}{{"d 정상", nil}, {"a 근거", []string{"a"}}, {"b 근거", []string{"b", "a"}}, {"c 추론", []string{"c"}}} {
		stage := hunting.Stage{ID: "e", DetectionQuestion: "그 뒤에 이어진 요청이 있는가?", RequiredFields: []string{"path"}, SuccessCriteria: "원문 확인", BenignAlternatives: []string{"정상 요청"}, DependsOn: test.deps}
		question, _, err := huntStageQuestion(stage, prior)
		var view huntStageContext
		if err != nil || json.Unmarshal([]byte(question), &view) != nil || view.Prior == nil || view.Prior.Summary != test.want {
			t.Errorf("after %v: %s %v", test.deps, question, err)
		}
	}
}

// The calls that are left are for every question that may still be asked. One
// that waits for another gets a round kept for it, and none once that one has
// found nothing.
func TestHuntShareOfTheCalls(t *testing.T) {
	stage := func(id string, deps ...string) hunting.Stage {
		return hunting.Stage{ID: id, RequiredFields: []string{"path"}, SourceIDs: []string{"advisory-1"}, DependsOn: deps}
	}
	for _, test := range []struct {
		name  string
		left  int
		later []hunting.Stage
		asked map[string]string
		want  int
	}{
		{"the only question", 23, nil, nil, 23},
		{"four questions", 23, []hunting.Stage{stage("b"), stage("c"), stage("d")}, nil, 5},
		{"what earlier ones left", 19, []hunting.Stage{stage("d")}, map[string]string{"a": "not_observed"}, 9},
		{"never less than a round", 7, []hunting.Stage{stage("c"), stage("d")}, nil, 4},
		{"two that wait for this one", 23, []hunting.Stage{stage("b", "a"), stage("c", "b")}, nil, 15},
		{"one that can be asked now", 20, []hunting.Stage{stage("c", "a")}, map[string]string{"a": "evidence_observed"}, 10},
		{"one without fields", 20, []hunting.Stage{{ID: "b", SourceIDs: []string{"advisory-1"}}, stage("c")}, nil, 10},
		{"one without a source", 20, []hunting.Stage{{ID: "b", RequiredFields: []string{"path"}}, stage("c")}, nil, 10},
		{"one that will not be asked", 20, []hunting.Stage{stage("c", "a")}, map[string]string{"a": "insufficient_data"}, 20},
		{"one found nothing, one not asked yet", 20, []hunting.Stage{stage("d", "a", "b")}, map[string]string{"a": "inferred"}, 20},
	} {
		if got := huntShare(test.left, test.later, test.asked); got != test.want {
			t.Errorf("%s: %d calls, want %d", test.name, got, test.want)
		}
	}
}

// A model that names a record or an alternative twice made no claim that has
// to be thrown out.
func TestHuntObservationIgnoresRepeatedEntries(t *testing.T) {
	o := huntObservation("stage-1", agent.InvestigatorObservation{Kind: "observed", Summary: "요청이 있습니다", EvidenceRefs: []string{"a", "b", "a"}, MatchingRefs: []string{"a", "a"}, Alternatives: []string{"정상", "정상"}, NextSteps: []string{"로그", "로그"}})
	if o.StageID != "stage-1" || !reflect.DeepEqual(o.EvidenceRefs, []string{"a", "b"}) || !reflect.DeepEqual(o.MatchingRefs, []string{"a"}) || len(o.Alternatives) != 1 || len(o.NextSteps) != 1 {
		t.Errorf("%+v", o)
	}
}

// A follow-up search returns records the hunt already has under new
// references. Counted again, they would be records nobody has read.
func TestHuntKeepsTheFirstCopyOfARecord(t *testing.T) {
	at := time.Now().UTC()
	event := func(ref, id, raw string) investigation.Event {
		if id == "" {
			id = ref // no ID field is mapped
		}
		return investigation.Event{Ref: ref, ID: id, Timestamp: at, Raw: raw, Source: ref}
	}
	first := investigation.Collection{Events: []investigation.Event{event("a:1", "1", "x"), event("a:2", "", "same"), event("a:3", "", "same"), event("a:4", "2", "x")}}
	again := investigation.Collection{Events: []investigation.Event{event("b:1", "", "same"), event("b:2", "1", "x"), event("b:3", "", "same"), event("b:4", "", "same"), event("b:5", "3", "x")}}
	keepFirstCopies([]investigation.Collection{first}, &again)
	refs := []string{}
	for _, e := range again.Events {
		refs = append(refs, e.Ref)
	}
	if got := strings.Join(refs, " "); got != "a:2 a:1 a:3 b:4 b:5" {
		t.Errorf("%s", got)
	}
	third := investigation.Collection{Events: []investigation.Event{event("c:1", "", "same"), event("c:2", "", "same"), event("c:3", "", "same"), event("c:4", "", "same")}}
	keepFirstCopies([]investigation.Collection{first, again}, &third)
	if third.Events[0].Ref != "a:2" || third.Events[1].Ref != "a:3" || third.Events[2].Ref != "b:4" || third.Events[3].Ref != "c:4" {
		t.Errorf("%+v", third.Events)
	}
}

// Splunk numbers the rows of every search afresh. That number is no part of the
// record; everything else is.
func TestHuntKeepsTheFirstCopyOfASplunkRow(t *testing.T) {
	at := time.Now().UTC()
	event := func(ref, raw string) investigation.Event {
		return investigation.Event{Ref: ref, ID: ref, Timestamp: at, Raw: raw}
	}
	first := investigation.Collection{Events: []investigation.Event{
		event("a:1", `{"_cd":"1:7","_raw":"GET /a _serial 3","_serial":"0"}`), event("a:2", `{"_cd":"1:8","_raw":"GET /a _serial 3","_serial":"1"}`), event("a:3", `{"_raw":"{\"_serial\":1}"}`),
	}}
	again := investigation.Collection{Events: []investigation.Event{
		event("b:1", `{"_cd":"1:8","_raw":"GET /a _serial 3","_serial":"0"}`), event("b:2", `{"_cd":"1:9","_raw":"GET /a _serial 3","_serial":"1"}`), event("b:3", `{"_raw":"{\"_serial\":2}"}`),
	}}
	keepFirstCopies([]investigation.Collection{first}, &again)
	if refs := []string{again.Events[0].Ref, again.Events[1].Ref, again.Events[2].Ref}; strings.Join(refs, " ") != "a:2 b:2 b:3" || again.Events[0].Raw != first.Events[1].Raw {
		t.Errorf("%v", again.Events)
	}
}

func TestHuntStageSummaryCannotExceedProgressEventLimit(t *testing.T) {
	question := strings.Repeat("한", 2000)
	summary := huntStageSummary(question)
	if !utf8.ValidString(summary) || utf8.RuneCountInString(summary) > 901 || !strings.HasSuffix(summary, "…") || utf8.RuneCountInString(question) != 2000 {
		t.Fatal("valid long questions can still exceed event limits")
	}
}
