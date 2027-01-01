package hunting

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/investigation"
)

const impactLimitation = "원본 참조와 필드 존재는 AI 해석의 의미나 코드 실행·계정 탈취·침해 성공을 독립적으로 증명하지 않습니다. 영향은 별도 원본 증거와 검증이 필요합니다."

func unique(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, value := range in {
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func scopeWithin(outer, inner investigation.Scope) bool {
	return strings.EqualFold(outer.Target, inner.Target) && !inner.Start.Before(outer.Start) && !inner.End.After(outer.End) && inner.End.After(inner.Start) && (outer.PathPrefix == "" || investigation.MatchPath(inner.PathPrefix, outer.PathPrefix))
}

func eventWithin(event investigation.Event, scope investigation.Scope, targetConfirmed bool) bool {
	if event.Timestamp.Before(scope.Start) || !event.Timestamp.Before(scope.End) || (event.Target == "" && !targetConfirmed) || (event.Target != "" && !investigation.MatchTarget(event.Target, scope.Target)) {
		return false
	}
	under, _ := investigation.UnderPath(event.Path, scope.PathPrefix)
	return under
}

func rawLookup(fields map[string]any, path string) (any, bool) {
	if value, ok := fields[path]; ok {
		return value, true
	}
	var value any = fields
	for _, part := range strings.Split(path, ".") {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		value, ok = object[part]
		if !ok {
			return nil, false
		}
	}
	return value, true
}

func scalarPresent(value any) bool {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v) != ""
	case json.Number, float64, bool:
		return true
	case []any:
		return len(v) == 1 && scalarPresent(v[0])
	default:
		return false
	}
}

type canonicalField struct {
	name, mapped string // in a parsed record, and in the logs
	present      bool
}

// canonicalFields are the fields the collection parser has already normalized.
func canonicalFields(event investigation.Event, mapping investigation.Mapping) []canonicalField {
	return []canonicalField{
		{"timestamp", mapping.Timestamp, !event.Timestamp.IsZero()},
		{"event_id", mapping.EventID, event.ID != ""},
		{"target", mapping.Target, event.Target != ""},
		{"path", mapping.Path, event.Path != ""},
		{"source_ip", mapping.SourceIP, event.SourceIP != ""},
		{"user", mapping.User, event.User != ""},
		{"session", mapping.Session, event.Session != ""},
		{"action", mapping.Action, event.Action != ""},
		{"status", mapping.Status, event.Status != ""},
		{"bytes", mapping.Bytes, event.Bytes != nil},
		{"verification_id", mapping.VerificationID, event.VerificationID != ""},
		{"event_kind", mapping.EventKind, event.EventKind != ""},
		{"response_complete", mapping.ResponseComplete, event.ResponseComplete != nil},
	}
}

func fieldPresent(event investigation.Event, mapping investigation.Mapping, name string) bool {
	for _, field := range canonicalFields(event, mapping) {
		if name == field.name || field.mapped != "" && name == field.mapped {
			return field.present
		}
	}
	return parseOriginal(event).present(name)
}

// Matches reports whether a record may meet the stage's own kind and path
// conditions. Without any, every record does. One that names no kind could be of
// any, and one without a path has to mention it elsewhere.
func (stage Stage) Matches(event investigation.Event) bool {
	if len(stage.EventKinds) > 0 && event.EventKind != "" && !slices.ContainsFunc(stage.EventKinds, func(kind string) bool { return strings.EqualFold(kind, event.EventKind) }) {
		return false
	}
	return len(stage.PathContains) == 0 || event.ShowsPath(stage.PathContains...)
}

// unnamed reports whether a record lacks a value the stage's condition names.
func (stage Stage) unnamed(event investigation.Event) bool {
	return len(stage.EventKinds) > 0 && event.EventKind == "" || len(stage.PathContains) > 0 && event.Path == ""
}

// condition words a stage's kind and path conditions, empty when it has none.
func (stage Stage) condition() string {
	parts := []string{}
	if len(stage.EventKinds) > 0 {
		parts = append(parts, "기록 종류 "+firstOf(stage.EventKinds, "·"))
	}
	if len(stage.PathContains) > 0 {
		parts = append(parts, "경로에 "+firstOf(stage.PathContains, " 또는 ")+" 포함")
	}
	return strings.Join(parts, ", ")
}

// firstOf joins the first few values and counts the rest.
func firstOf(values []string, separator string) string {
	const listed = 5
	if len(values) <= listed {
		return strings.Join(values, separator)
	}
	return strings.Join(values[:listed], separator) + fmt.Sprintf(" 외 %d개", len(values)-listed)
}

// pathLiteral is text a logged path shows as written, never URL-encoded.
var pathLiteral = regexp.MustCompile(`^[A-Za-z0-9/._~-]+$`)

// conditionUnmet reports whether the stage's own kind and path conditions could
// have matched these outside records and did not. A kind the logs never use, a
// log without paths, or text that appears elsewhere in a record leaves the
// question open.
func conditionUnmet(stage Stage, events map[string]investigation.Event) bool {
	if len(stage.PathContains) == 0 || slices.ContainsFunc(stage.PathContains, func(path string) bool { return !pathLiteral.MatchString(path) }) {
		return false
	}
	withPath := 0
	for _, event := range events {
		if event.KnownARTEX || !(Stage{EventKinds: stage.EventKinds}).Matches(event) {
			continue
		}
		if investigation.TextContains(event.Raw, stage.PathContains...) {
			return false
		}
		if event.Path != "" {
			withPath++
		}
	}
	return withPath > 0
}

// Verify checks actual retained events, bounds and field availability, not just
// the model's status. evidence_observed means an AI observation has in-scope
// evidence with required fields; it never means an exploit or impact is proven.
// Only the records an observation marks as matching count: citing a record to
// say the behaviour is not in it is not evidence of the behaviour.
func Verify(req Request, design Design, in InvestigationResult) (Verification, error) {
	out := Verification{Status: "insufficient_data", Stages: []StageAssessment{}, Warnings: []string{impactLimitation}}
	var err error
	if req, err = NormalizeRequest(req); err != nil {
		return out, err
	}
	// A direct verifier invocation must also check the bounded stage structure.
	provenance := Research{}
	seenSources := map[string]bool{}
	for _, stage := range design.Stages {
		for _, source := range stage.SourceIDs {
			if !seenSources[source] {
				provenance.Sources = append(provenance.Sources, ResearchSource{ID: source})
				seenSources[source] = true
			}
		}
	}
	if err = ValidateDesign(design, provenance); err != nil {
		return out, err
	}
	if len(in.Collections) > MaxCollections || len(in.Observations) > 256 || len(in.Gaps) > 64 || len(in.NextSteps) > 64 || in.Usage.Rounds < 0 || in.Usage.ModelCalls < 0 || in.Usage.Queries < 0 || in.Usage.RemoteQueries < 0 || in.Usage.InputTokens < 0 || in.Usage.OutputTokens < 0 {
		return out, fmt.Errorf("%w: 조사 결과 개수 또는 사용량 한도를 확인해 주세요", ErrInvalid)
	}
	raw, err := json.Marshal(in)
	if err != nil || len(raw) > MaxEvidenceBytes {
		return out, fmt.Errorf("%w: 조사 근거 보존 크기를 초과했습니다", ErrBudget)
	}
	events := map[string]investigation.Event{}
	mappings := map[string]investigation.Mapping{}
	complete := len(in.Collections) > 0 && in.ScopeCoverageConfirmed
	fullScopeCollection := false
	integrityIssue := false
	count := 0
	for _, collection := range in.Collections {
		count += len(collection.Events)
		if len(collection.Events) > investigation.MaxEvents || count > MaxEvidenceEvents {
			return out, fmt.Errorf("%w: 조사 이벤트 개수 한도를 초과했습니다", ErrBudget)
		}
		if collection.SourceKind != "splunk" || !scopeWithin(req.Scope, collection.Scope) || collection.CollectedAt.IsZero() || collection.CollectedAt.After(time.Now().Add(5*time.Minute)) {
			integrityIssue = true
			out.Warnings = append(out.Warnings, "연결된 로그 출처·원래 대상·기간·경로 또는 수집 시각과 맞지 않는 근거 묶음을 제외했습니다.")
			continue
		}
		// Connected sources (Splunk, OpenSearch) store the canonical _time.
		expectedMapping := req.Mapping
		if collection.SourceKind == "splunk" {
			expectedMapping.Timestamp = "_time"
		}
		if collection.Mapping != expectedMapping {
			integrityIssue = true
			out.Warnings = append(out.Warnings, "허용한 원본 필드 매핑과 다른 근거 묶음을 제외했습니다.")
			continue
		}
		if collection.Scope == req.Scope && collection.Complete && collection.CoverageConfirmed {
			fullScopeCollection = true
		}
		if !collection.Complete || !collection.CoverageConfirmed || collection.Stats.InvalidEvents > 0 || collection.Stats.Truncated > 0 {
			complete = false
		}
		out.Warnings = append(out.Warnings, collection.Warnings...)
		for _, event := range collection.Events {
			if event.Ref == "" || strings.TrimSpace(event.Raw) == "" || len(event.Raw) > investigation.MaxRecordBytes || !eventWithin(event, collection.Scope, collection.TargetScopeConfirmed) || !eventWithin(event, req.Scope, collection.TargetScopeConfirmed) {
				integrityIssue = true
				out.Warnings = append(out.Warnings, "원문 또는 원래 조사 범위가 확인되지 않은 이벤트를 제외했습니다.")
				continue
			}
			if old, ok := events[event.Ref]; ok && !reflect.DeepEqual(old, event) {
				integrityIssue = true
				out.Warnings = append(out.Warnings, "같은 근거 참조의 원문 또는 정규화 값이 달라 해당 실행의 확정적 판정을 보류했습니다.")
				continue
			}
			events[event.Ref], mappings[event.Ref] = event, collection.Mapping
		}
	}
	complete = complete && fullScopeCollection && !integrityIssue
	outside := 0
	for _, event := range events {
		if !event.KnownARTEX {
			outside++
		}
	}
	witnesses := fieldWitnesses(slices.Collect(maps.Values(events)))
	byStage := map[string][]Observation{}
	stageIDs := map[string]bool{}
	for _, stage := range design.Stages {
		stageIDs[stage.ID] = true
	}
	for _, observation := range in.Observations {
		if !stageIDs[observation.StageID] {
			integrityIssue = true
			out.Warnings = append(out.Warnings, "없는 단계로 연결된 AI 관측을 제외했습니다.")
			continue
		}
		byStage[observation.StageID] = append(byStage[observation.StageID], observation)
	}
	for _, stage := range design.Stages {
		a := StageAssessment{StageID: stage.ID, Status: "insufficient_data", EvidenceRefs: []string{}, KnownVerificationRefs: []string{}, MissingFields: []string{}, Reasons: []string{}, Alternatives: append([]string{}, stage.BenignAlternatives...), NextSteps: []string{}}
		observed, inferred, noMatch, knownMatch, statedGap, doubt := false, false, false, false, false, false
		misplaced, incomplete, lacking := []string{}, []string{}, []string{}
		observationKeys := map[string]bool{}
		for _, observation := range byStage[stage.ID] {
			key, _ := json.Marshal(observation)
			if observationKeys[string(key)] {
				continue
			}
			observationKeys[string(key)] = true
			bad := !textValid(observation.Summary, 1, 4000) || !listValid(observation.EvidenceRefs, 10, 512) || !listValid(observation.MatchingRefs, 10, 512) || !listValid(observation.Alternatives, 8, 1000) || !listValid(observation.NextSteps, 8, 1000)
			if observation.Kind != "observed" && observation.Kind != "inferred" && observation.Kind != "insufficient_data" || observation.Kind == "inferred" && len(observation.Alternatives) == 0 || observation.Kind != "insufficient_data" && len(observation.EvidenceRefs) == 0 {
				bad = true
			}
			for _, ref := range observation.MatchingRefs {
				if !slices.Contains(observation.EvidenceRefs, ref) {
					bad = true
					a.Reasons = append(a.Reasons, "AI가 인용하지 않은 원본을 일치하는 기록으로 표시했습니다.")
				}
			}
			// A hypothesis by definition has no record that shows the behaviour. It
			// stands on the outside records it cites, as far as they fit the stage.
			hypothesis := observation.Kind == "inferred" && len(observation.MatchingRefs) == 0
			accepted, known, cited, left := []string{}, false, 0, 0
			for _, ref := range observation.EvidenceRefs {
				event, ok := events[ref]
				if !ok {
					bad = true
					a.Reasons = append(a.Reasons, "AI 관측이 수집하지 않았거나 범위 밖인 원본 참조를 인용했습니다.")
					continue
				}
				if event.KnownARTEX {
					a.KnownVerificationRefs = append(a.KnownVerificationRefs, ref)
					known = known || slices.Contains(observation.MatchingRefs, ref)
					continue
				}
				cited++
				if !hypothesis && !slices.Contains(observation.MatchingRefs, ref) {
					continue
				}
				// A record that does not belong to the question, or lacks a field it
				// needs, counts for nothing. The others still stand.
				fits, lacks := stage.Matches(event), slices.DeleteFunc(slices.Clone(stage.RequiredFields), func(field string) bool { return fieldPresent(event, mappings[ref], field) })
				switch {
				case fits && len(lacks) == 0:
					accepted = append(accepted, ref)
				case hypothesis:
				case !fits:
					left++
					misplaced = append(misplaced, ref)
				default:
					left++
					incomplete, lacking = append(incomplete, ref), append(lacking, lacks...)
				}
			}
			a.Alternatives = append(a.Alternatives, observation.Alternatives...)
			a.NextSteps = append(a.NextSteps, observation.NextSteps...)
			if bad {
				a.RejectedObservations++
				continue
			}
			if observation.Kind == "insufficient_data" {
				statedGap = true
				continue
			}
			a.EvidenceRefs = append(a.EvidenceRefs, accepted...)
			if len(accepted) == 0 {
				knownMatch = knownMatch || known
				noMatch = noMatch || observation.Kind == "observed" && cited > 0
				doubt = doubt || hypothesis && cited > 0 || left > 0
				continue
			}
			observed = observed || observation.Kind == "observed"
			inferred = inferred || observation.Kind == "inferred"
		}
		if !observed && !inferred { // nothing else to show for the question
			a.EvidenceRefs, a.MissingFields = append(a.EvidenceRefs, incomplete...), append(a.MissingFields, lacking...)
		}
		if n := len(unique(misplaced)); n > 0 {
			a.Reasons = append(a.Reasons, fmt.Sprintf("AI가 이 행동을 보여 준다고 적은 기록 중 %d건은 이 질문의 조건(%s)에 맞지 않아 근거에서 뺐습니다.", n, stage.condition()))
		}
		if n := len(unique(incomplete)); n > 0 {
			fields := unique(lacking)
			sort.Strings(fields)
			a.Reasons = append(a.Reasons, fmt.Sprintf("AI가 이 행동을 보여 준다고 적은 기록 중 %d건에는 필수 필드(%s)가 없어 판정에 쓰지 않았습니다.", n, strings.Join(fields, ", ")))
		}
		// Availability is checked even when the model never cites a record;
		// evidence must carry the fields itself.
		for _, field := range stage.RequiredFields {
			if !slices.ContainsFunc(witnesses, func(event investigation.Event) bool { return fieldPresent(event, mappings[event.Ref], field) }) {
				a.MissingFields = append(a.MissingFields, field)
			}
		}
		candidates, reviewed, long, unnamed := 0, 0, 0, false
		for ref, event := range events {
			if event.KnownARTEX || !stage.Matches(event) {
				continue
			}
			candidates++
			unnamed = unnamed || stage.unnamed(event)
			if slices.Contains(in.ReviewedRefs[stage.ID], ref) {
				reviewed++
			} else if _, size := investigation.Original(event.Raw); size > investigation.MaxReadBytes {
				long++
			}
		}
		unmet := complete && candidates == 0 && conditionUnmet(stage, events)
		switch {
		case integrityIssue || a.RejectedObservations > 0:
			a.Reasons = append(a.Reasons, "원본 참조·범위 또는 AI 관측의 무결성 문제를 해결해야 합니다.")
		case len(stage.RequiredFields) == 0:
			a.Reasons = append(a.Reasons, "조사 설계가 이 질문에 필요한 필드를 정하지 못해 로그로 판정하지 않았습니다.")
		case len(a.MissingFields) > 0:
			a.Reasons = append(a.Reasons, "인용 근거 또는 수집된 로그에 이 단계의 필수 필드가 없습니다.")
		case observed:
			a.Status = "evidence_observed"
			a.Summary = "범위 안의 원본 참조와 필수 필드를 갖춘 활동 관측이 있습니다. 공격 성공이나 영향 확정은 아닙니다."
		case inferred:
			a.Status = "inferred"
			a.Summary = "실제 근거를 연결한 AI 가설이 있습니다. 정상 대안과 추가 검증이 필요합니다."
		case complete && noMatch && !statedGap && !doubt && candidates > 0 && reviewed == candidates:
			a.Status = "not_observed"
			read := fmt.Sprintf("완료된 조회 범위의 외부 기록 %d건을", outside)
			if candidates < outside {
				fit := "맞는"
				if unnamed {
					fit = "맞거나 그 값이 적히지 않은"
				}
				read = fmt.Sprintf("완료된 조회 범위의 외부 기록 %d건 가운데 이 질문의 조건(%s)에 %s %d건을", outside, stage.condition(), fit, candidates)
			}
			a.Summary = read + " AI가 모두 원문으로 읽었지만, 이 질문이 묻는 행동을 보여 주는 기록은 없었습니다. 침해 부재를 뜻하지 않습니다."
			if knownMatch {
				a.Summary += " 같은 행동은 등록된 ARTEX 검증 요청에서만 보였습니다."
			}
		case unmet && !statedGap && !doubt:
			a.Status = "not_observed"
			a.Summary = fmt.Sprintf("완료된 조회 범위의 외부 기록 %d건에서 이 질문의 조건(%s)에 맞는 기록을 관측하지 못했습니다. 침해 부재를 뜻하지 않습니다.", outside, stage.condition())
		case outside == 0 && len(events) > 0:
			a.Reasons = append(a.Reasons, "조회 범위에 등록된 ARTEX 검증 요청만 있고 외부 기록이 없습니다.")
		case doubt:
			a.Reasons = append(a.Reasons, "AI가 의심되는 활동을 적었지만, 그 근거로 든 외부 기록이 이 질문의 조건에 맞지 않거나 필수 필드가 없어 판정에 쓰지 않았습니다.")
		case unmet:
			a.Reasons = append(a.Reasons, fmt.Sprintf("이 질문의 조건(%s)에 맞는 외부 기록은 없었지만, 답에 필요한 자료가 부족하다는 기록이 있어 미관측으로 판정하지 않았습니다.", stage.condition()))
		case noMatch:
			a.Reasons = append(a.Reasons, "AI가 인용한 외부 기록 가운데 이 질문이 묻는 행동을 직접 보여 주는 기록이 없습니다.")
			if reviewed < candidates {
				a.Reasons = append(a.Reasons, fmt.Sprintf("이 단계에 해당하는 외부 기록 %d건 중 %d건만 원문을 읽어 미관측으로 판정하지 않았습니다.", candidates, reviewed))
			}
		default:
			a.Reasons = append(a.Reasons, "확인한 관측 또는 충분한 수집 범위가 없어 해당 질문의 결론을 내릴 수 없습니다.")
		}
		if a.Status == "insufficient_data" && long > 0 {
			a.Reasons = append(a.Reasons, fmt.Sprintf("원문이 4,096바이트를 넘어 AI가 앞부분만 받을 수 있는 외부 기록이 %d건 있습니다. 이 기록은 JSON 내보내기에서 직접 확인하세요.", long))
		}
		if !complete {
			a.Reasons = append(a.Reasons, "수집 범위·한도 또는 파싱 공백이 있어 미관측을 확정할 수 없습니다.")
		}
		if len(a.KnownVerificationRefs) > 0 {
			a.Reasons = append(a.Reasons, "등록된 ARTEX 검증 이벤트는 외부 침해 근거에서 구분했습니다.")
		}
		if a.Summary == "" {
			a.Summary = "자료 부족 또는 원본 검증 문제로 이 단계는 판단할 수 없습니다."
		}
		a.EvidenceRefs, a.KnownVerificationRefs, a.MissingFields = unique(a.EvidenceRefs), unique(a.KnownVerificationRefs), unique(a.MissingFields)
		sort.Strings(a.MissingFields)
		a.Reasons, a.Alternatives, a.NextSteps = unique(a.Reasons), unique(a.Alternatives), unique(a.NextSteps)
		out.Stages = append(out.Stages, a)
	}
	states := map[string]string{}
	for _, assessment := range out.Stages {
		states[assessment.StageID] = assessment.Status
	}
	insufficient, resolved := in.Status == "insufficient_data", 0
	for i, stage := range design.Stages {
		if out.Stages[i].Status == "insufficient_data" {
			insufficient = true
		} else {
			resolved++
		}
		for _, dependency := range stage.DependsOn {
			if states[dependency] != "evidence_observed" {
				out.Stages[i].Reasons = append(out.Stages[i].Reasons, "선행 단계 "+dependency+"의 활동 근거가 확인되지 않아 공격 연쇄가 입증된 것은 아닙니다.")
			}
		}
	}
	switch {
	case !insufficient:
		out.Status = "completed"
	case resolved > 0:
		// One question without logs must not hide the answers to the others.
		out.Status = "partial"
	}
	out.Summary = "단계별 원본 참조·조사 범위·필수 필드를 검토했습니다. 개별 활동 관측과 추론을 구분하며 침해 또는 코드 실행 성공을 확정하지 않습니다."
	out.Warnings = unique(append(out.Warnings, in.Gaps...))
	return out, nil
}
