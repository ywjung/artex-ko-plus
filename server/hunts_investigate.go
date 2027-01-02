package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/hunting"
	"github.com/Autumn-27/artex/investigation"
	"github.com/Autumn-27/artex/securitysource"
)

func huntStageOrder(stages []hunting.Stage) []hunting.Stage {
	byID := map[string]hunting.Stage{}
	for _, s := range stages {
		byID[s.ID] = s
	}
	seen := map[string]bool{}
	out := []hunting.Stage{}
	var visit func(string)
	visit = func(id string) {
		if seen[id] {
			return
		}
		seen[id] = true
		s := byID[id]
		for _, dep := range s.DependsOn {
			visit(dep)
		}
		out = append(out, s)
	}
	for _, s := range stages {
		visit(s.ID)
	}
	return out
}

// The reused Investigator passes Question through a 2000-byte UTF-8 clip in
// both planner and worker sessions. Build a complete JSON contract inside that
// boundary instead of letting the clip cut a serialized stage halfway through.
const (
	huntStageContextBytes   = 2000
	huntStageConditionBytes = 500 // of them for the stage's kinds and paths
	huntStageTimeoutSeconds = 420 // bounded headroom for slower reasoning models
)

type huntPriorContext struct {
	StageID  string `json:"stage_id"`
	Kind     string `json:"kind"`
	Matching int    `json:"matching_records"` // cited records that showed what the stage asked about
	Summary  string `json:"summary"`
}

type huntStageContext struct {
	StageID            string            `json:"stage_id"`
	DetectionQuestion  string            `json:"detection_question"`
	RequiredFields     []string          `json:"required_fields"`
	SuccessCriteria    string            `json:"success_criteria"`
	BenignAlternatives []string          `json:"benign_alternatives"`
	EventKinds         []string          `json:"event_kinds,omitempty"`
	PathContains       []string          `json:"path_contains,omitempty"`
	Prior              *huntPriorContext `json:"prior,omitempty"`
	Truncated          bool              `json:"truncated"`
	Notice             string            `json:"notice"`
}

// huntPrior is what a question is told of those before it: what the one it waited for has
// shown, or else the last that was found.
func huntPrior(stage hunting.Stage, found []hunting.Observation) *hunting.Observation {
	var prior *hunting.Observation
	best := 0
	for i, o := range found {
		rank := 0
		if slices.Contains(stage.DependsOn, o.StageID) {
			rank = 1 + min(len(o.MatchingRefs), 1)
		}
		if rank >= best {
			prior, best = &found[i], rank
		}
	}
	return prior
}

func huntStageQuestion(stage hunting.Stage, found []hunting.Observation) (string, bool, error) {
	if strings.TrimSpace(stage.DetectionQuestion) == "" || strings.TrimSpace(stage.SuccessCriteria) == "" || len(stage.RequiredFields) == 0 || len(stage.BenignAlternatives) == 0 {
		return "", false, fmt.Errorf("%w: 단계 조사 계약에 질문·필드·판정 기준·정상 대안이 필요합니다", hunting.ErrInvalid)
	}
	view := huntStageContext{
		StageID: stage.ID, DetectionQuestion: stage.DetectionQuestion,
		RequiredFields:  append([]string{}, stage.RequiredFields...),
		SuccessCriteria: stage.SuccessCriteria, BenignAlternatives: append([]string{}, stage.BenignAlternatives...),
		EventKinds: stage.EventKinds, PathContains: stage.PathContains,
		Notice: "이 단계만 조사. 필수 필드를 확인하고 read_evidence로 원문을 읽은 뒤 관측을 기록하세요.",
	}
	if prior := huntPrior(stage, found); prior != nil {
		view.Prior = &huntPriorContext{prior.StageID, prior.Kind, len(prior.MatchingRefs), huntTextBytes(prior.Summary, 100)}
		view.Truncated = len(found) > 1 || view.Prior.Summary != prior.Summary
	}
	for {
		if view.Truncated {
			view.Notice = "일부 축약. 잘린 조건은 미확인으로 남기고 관측 전 read_evidence로 원문을 확인하세요."
		}
		encoded, err := json.Marshal(view)
		if err != nil {
			return "", view.Truncated, err
		}
		if len(encoded) <= huntStageContextBytes {
			return string(encoded), view.Truncated, nil
		}
		view.Truncated = true
		// Current-stage requirements take precedence over earlier AI summaries.
		if view.Prior != nil {
			view.Prior = nil
			continue
		}
		if len(view.BenignAlternatives) > 1 {
			view.BenignAlternatives = view.BenignAlternatives[:len(view.BenignAlternatives)-1]
			continue
		}
		// The verdict applies these conditions whether or not the model has read
		// them, so a long list must not cost the question its text.
		conditions, _ := json.Marshal([][]string{view.EventKinds, view.PathContains})
		if len(conditions) > huntStageConditionBytes {
			view.EventKinds, view.PathContains = nil, nil
			continue
		}
		// Keep every required field exact. Shorten semantic excerpts only, and
		// explicitly leave conditions beyond those excerpts unverified. Prefer
		// retaining the question over equally large secondary text.
		type candidate struct {
			text            *string
			minimum, weight int
		}
		candidates := []candidate{{&view.DetectionQuestion, 32, 2}, {&view.SuccessCriteria, 32, 1}, {&view.BenignAlternatives[0], 16, 1}}
		best, score := -1, 0
		for i, item := range candidates {
			available := len(*item.text) - item.minimum
			if available > 0 && (best < 0 || available/item.weight > score) {
				best, score = i, available/item.weight
			}
		}
		if best < 0 && len(view.EventKinds)+len(view.PathContains) > 0 {
			view.EventKinds, view.PathContains = nil, nil
			continue
		}
		if best < 0 {
			return "", true, fmt.Errorf("%w: 필수 필드와 최소 조사 조건이 2000바이트 계약에 들어가지 않습니다. 단계를 나누어야 합니다", hunting.ErrInvalid)
		}
		item := candidates[best]
		limit := max(item.minimum, len(*item.text)-max(16, (len(*item.text)-item.minimum)/4))
		shortened := huntTextBytes(*item.text, limit)
		if shortened == "" || shortened == *item.text {
			return "", true, fmt.Errorf("%w: 조사 조건을 손실 없이 전달할 수 없습니다", hunting.ErrInvalid)
		}
		*item.text = shortened
	}
}

func huntStageSummary(question string) string {
	runes := []rune(question)
	if len(runes) > 900 {
		return string(runes[:900]) + "…"
	}
	return question
}

// huntFieldsUnchecked tells the reader of a run that a field reported missing
// may only have another name.
const huntFieldsUnchecked = "로그에 있는 필드 이름을 확인하지 못해 입력한 필드 매핑 그대로 조회했습니다. 없다고 나온 필드는 다른 이름으로 기록됐을 수 있습니다."

// prepareHuntFields fits the request's field names to the logs this hunt may
// read. The events record what was replaced and what could not be checked.
func (s *Server) prepareHuntFields(ctx context.Context, in hunting.Request) (hunting.Request, []hunting.Event) {
	unchecked := []hunting.Event{{Stage: "hunting", Kind: "mapping_unchecked", Summary: huntFieldsUnchecked}}
	source, err := s.huntSource(ctx, in)
	if err != nil {
		return in, unchecked
	}
	auth, err := s.securitySourceCredentials(source)
	if err != nil {
		return in, unchecked
	}
	mapping, changed, err := securitysource.ResolveMapping(ctx, source.Config, auth, in.Mapping, in.Sourcetypes)
	if err != nil {
		return in, unchecked
	}
	in.Mapping = mapping
	if len(changed) == 0 {
		return in, nil
	}
	return in, []hunting.Event{{Stage: "hunting", Kind: "mapping_resolved", Summary: "로그에 없는 필드 이름을 실제로 기록된 이름으로 바꿔 조회합니다", Detail: strings.Join(changed, ", ")}}
}

// collectHunt reads the records one search matches. The connection, its
// revision included, is checked again each time.
func (s *Server) collectHunt(ctx context.Context, in hunting.Request, q agent.InvestigationSearch) (investigation.Collection, error) {
	var empty investigation.Collection
	source, err := s.huntSource(ctx, in)
	if err != nil {
		return empty, err
	}
	auth, err := s.securitySourceCredentials(source)
	if err != nil {
		return empty, err
	}
	runs, err := s.m.pg.KnownVerifications(ctx, in.Scope)
	if err != nil {
		return empty, err
	}
	ids := []string{}
	for _, run := range runs {
		ids = append(ids, run.ID)
	}
	collection, err := securitysource.FetchInvestigationFiltered(ctx, source.Config, auth, q.Scope, in.Mapping, in.Sourcetypes, ids, securitysource.InvestigationFilters{SourceIP: q.SourceIP, User: q.User, Session: q.Session, EventKind: q.EventKind, PathContains: q.PathContains})
	if err != nil {
		return empty, huntReadError{err}
	}
	boundInvestigationMarkers(&collection, runs)
	// CoverageConfirmed stays as the fetcher set it: the search returned all it
	// matched. Whether the sensors saw everything is never claimed.
	collection.TargetScopeConfirmed = true
	return collection, nil
}

// huntReadError is what the log platform answered instead of records, in words that are meant
// for the person.
type huntReadError struct{ error }

func (e huntReadError) Unwrap() error { return e.error }

// huntReadAgain is how long a hunt waits before it asks a log platform once more.
var huntReadAgain = 3 * time.Second

// huntFirstSearch reads the whole scope of a hunt.
func huntFirstSearch(in hunting.Request) agent.InvestigationSearch {
	return agent.InvestigationSearch{Scope: in.Scope, Remote: true}
}

// huntOtherTargets looks for records the hunt's target name leaves out. It
// never stops a hunt: what it could not check becomes a stated gap.
func (s *Server) huntOtherTargets(ctx context.Context, in hunting.Request) (*investigation.OtherTargets, string) {
	const unknown = "다른 대상 이름으로 기록된 로그가 있는지 확인하지 못했습니다. 같은 서버가 다른 이름으로도 기록된다면 그 이름으로 다시 헌팅하세요."
	source, err := s.huntSource(ctx, in)
	if err != nil {
		return nil, unknown
	}
	auth, err := s.securitySourceCredentials(source)
	if err != nil {
		return nil, unknown
	}
	out, err := securitysource.OtherTargetNames(ctx, source.Config, auth, in.Scope, in.Mapping, in.Sourcetypes)
	if err != nil || out == nil {
		return nil, unknown
	}
	if len(out.Unchecked) > 0 {
		return out, fmt.Sprintf("%s에서는 대상 필드(%s)를 찾지 못해, 다른 대상 이름으로 기록된 로그가 있는지 확인하지 못했습니다.", strings.Join(out.Unchecked, ", "), in.Mapping.Target)
	}
	return out, ""
}

// first is the result of huntFirstSearch when the design has already read it.
func (s *Server) investigateHunt(ctx context.Context, id int64, in hunting.Request, design hunting.Design, first *investigation.Collection, provider *huntProvider, cfg agent.Config, emit func(hunting.Event) error) (hunting.InvestigationResult, error) {
	out := hunting.InvestigationResult{Status: "completed", Summary: "단계별 로그 조사를 진행했습니다. 조사 상태와 근거 판정을 확인하세요", Collections: []investigation.Collection{}, Observations: []hunting.Observation{}}
	queryCache := map[string]investigation.Collection{}
	remoteCalls := int64(0)
	kept := 0 // bytes of the evidence in the record of this run
	var searchMu sync.Mutex
	// One read-only adapter is shared by bootstrap and all planner/worker stages.
	search := func(queryCtx context.Context, q agent.InvestigationSearch) (investigation.Collection, error) {
		// Worker tools may arrive concurrently. Serialize admission, cache and
		// collection writes so duplicate/in-flight work shares the same budget.
		searchMu.Lock()
		defer searchMu.Unlock()
		var empty investigation.Collection
		if err := queryCtx.Err(); err != nil {
			return empty, err
		}
		if err := agent.ValidateInvestigationSearch(in.Scope, q); err != nil {
			return empty, err
		}
		if err := validateInvestigationPivot(in.Scope, q); err != nil {
			return empty, err
		}
		active, err := s.m.pg.GetHunt(queryCtx, id)
		if err != nil {
			return empty, err
		}
		if active.Status != "running" {
			return empty, db.ErrHuntInactive
		}
		if _, err := s.huntSource(queryCtx, in); err != nil {
			return empty, err
		}
		keyBytes, _ := json.Marshal(q)
		key := string(keyBytes)
		if cached, ok := queryCache[key]; ok {
			return cached, nil
		}
		if remoteCalls >= 6 {
			return empty, agent.ErrInvestigationBudget
		}
		remoteCalls++
		out.Usage.RemoteQueries = remoteCalls
		var collection investigation.Collection
		if first != nil {
			collection, first = *first, nil
		} else if collection, err = s.collectHunt(queryCtx, in, q); err != nil {
			return empty, err
		}
		keepFirstCopies(out.Collections, &collection)
		proof, _ := json.Marshal(investigationQueryProof{q, collection})
		// A further answer that does not fit is refused, and the run goes on with
		// what it has. Its record needs some room for the rest of the run.
		if kept += len(proof); len(out.Collections) > 0 && (len(proof) > hunting.MaxEvidenceEventBytes || kept > hunting.MaxEventBytes-2<<20) {
			kept -= len(proof)
			return empty, agent.ErrInvestigationBudget
		}
		if err = emit(hunting.Event{Stage: "hunting", Kind: "evidence_collection", Summary: fmt.Sprintf("허용 범위에서 원문 %d건 수집", len(collection.Events)), Payload: proof}); err != nil {
			return empty, err
		}
		queryCache[key] = collection
		out.Collections = append(out.Collections, collection)
		return collection, nil
	}
	initial, err := search(ctx, huntFirstSearch(in))
	if err != nil {
		out.Status = "insufficient_data"
		out.Gaps = append(out.Gaps, "초기 로그 연결 근거를 수집하지 못했습니다")
		return out, err
	}
	// The first search is the only one without a pivot, so it alone can say the
	// whole requested scope was read.
	out.ScopeCoverageConfirmed = initial.Complete && initial.CoverageConfirmed
	var gap string
	if out.OtherTargets, gap = s.huntOtherTargets(ctx, in); gap != "" {
		out.Gaps = append(out.Gaps, gap)
	}
	if out.OtherTargets != nil && (out.OtherTargets.Events > 0 || out.OtherTargets.Unnamed > 0) {
		payload, _ := json.Marshal(out.OtherTargets)
		if err := emit(hunting.Event{Stage: "hunting", Kind: "other_targets", Summary: fmt.Sprintf("같은 로그·기간에 다른 대상 이름으로 기록된 %d건과 대상 이름이 적히지 않은 %d건은 이 헌팅에서 빠졌습니다", out.OtherTargets.Events, out.OtherTargets.Unnamed), Payload: payload}); err != nil {
			return out, err
		}
	}
	logged := hunting.LoggedFields(initial)
	out.Usage.Queries = 1
	order := huntStageOrder(design.Stages)
	found := []hunting.Observation{} // by the questions that were looked into
	for position, stage := range order {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		assessment, verifyErr := hunting.Verify(in, design, out)
		if verifyErr != nil {
			return out, verifyErr
		}
		asked := map[string]string{} // the verdicts of the questions that had their turn
		for _, a := range assessment.Stages {
			if slices.ContainsFunc(order[:position], func(s hunting.Stage) bool { return s.ID == a.StageID }) {
				asked[a.StageID] = a.Status
			}
		}
		if _, blocked := huntWaits(stage, asked); blocked {
			out.Observations = append(out.Observations, hunting.Observation{StageID: stage.ID, Kind: "insufficient_data", Summary: "선행 단계의 직접 근거가 부족하여 후속 가설 조사를 보류했습니다", NextSteps: []string{"선행 단계의 로그·필드·정상 대안을 확인하세요"}})
			continue
		}
		if why := stage.Unasked(); why != "" {
			next := "질문에 답할 수 있는 로그와 필드를 확인한 뒤 다시 헌팅하세요"
			if len(stage.RequiredFields) > 0 {
				next = "이 질문을 다룬 공개 자료 URL을 넣어 다시 헌팅하세요"
			}
			out.Observations = append(out.Observations, hunting.Observation{StageID: stage.ID, Kind: "insufficient_data", Summary: why + " 조사하지 않았습니다", NextSteps: []string{next}})
			continue
		}
		calls, _, _ := provider.snapshot()
		if calls >= huntProviderMaxCalls {
			out.Status = "budget_exhausted"
			out.Gaps = append(out.Gaps, "단계 전체 누적 조사 한도에 도달했습니다")
			break
		}
		question, shortened, contextErr := huntStageQuestion(stage, found)
		if contextErr != nil {
			out.Observations = append(out.Observations, hunting.Observation{StageID: stage.ID, Kind: "insufficient_data", Summary: "필수 필드와 최소 조사 조건을 실행 문맥 한도 안에 전달할 수 없어 이 단계를 보류했습니다", NextSteps: []string{"저장된 원래 설계를 검토하고 단계를 더 작은 질문으로 나누세요"}})
			out.Gaps = huntUnique(append(out.Gaps, stage.ID+": 조사 문맥 전달 한도. 원래 설계는 보존했으며 필수 필드를 삭제하지 않았습니다."), 32)
			continue
		}
		if shortened {
			out.Gaps = huntUnique(append(out.Gaps, stage.ID+": 모델 조사 문맥의 일부 텍스트·이전 관측을 축약했습니다. 원래 설계는 보존하며 잘린 조건은 미확인입니다."), 32)
		}
		if err := emit(hunting.Event{Stage: "hunting", Kind: "stage_started", Summary: huntStageSummary(stage.DetectionQuestion), Detail: stage.ID}); err != nil {
			return out, err
		}
		if err := emit(hunting.Event{Stage: "hunting", Kind: "stage_context", Summary: "필수 필드를 보존한 실행 조사 계약을 기록했습니다", Detail: stage.ID, Payload: json.RawMessage(question)}); err != nil {
			return out, err
		}
		var progressErr error
		opts := agent.InvestigatorOptions{Provider: provider, NonStreaming: !cfg.Stream, MaxTokens: 2048, SessionID: fmt.Sprintf("hunt-%d-%s", id, stage.ID), Title: design.Title, Question: question, Collection: huntSeed(initial, out.Collections), Search: search, AskMatching: true, Logged: logged, Budget: agent.InvestigatorBudget{MaxRounds: 3, MaxModelCalls: huntShare(int(huntProviderMaxCalls-calls), order[position+1:], asked), MaxTokens: 512 << 10, TimeoutSeconds: huntStageTimeoutSeconds}}
		if len(stage.EventKinds)+len(stage.PathContains) > 0 {
			opts.Fits = stage.Matches
		}
		opts.Emit = func(p agent.InvestigatorProgress) {
			if progressErr != nil || p.Kind == "thinking" || p.Kind == "token" {
				return
			}
			raw, _ := json.Marshal(p)
			summary := strings.TrimSpace(p.Summary)
			if p.Kind == "usage" {
				summary = fmt.Sprintf("이 질문에 모델을 %d회 호출하고 로그를 %d회 조회했습니다", p.Usage.ModelCalls, p.Usage.Queries)
			} else if summary == "" {
				summary = "조사 진행: " + p.Kind
			}
			if runes := []rune(summary); len(runes) > 900 {
				summary = string(runes[:900]) + "…"
			}
			progressErr = emit(hunting.Event{Stage: "hunting", Kind: "investigator_" + p.Kind, Summary: summary, Detail: stage.ID, Payload: raw})
		}
		report, runErr := agent.RunInvestigation(ctx, opts)
		out.Usage.Queries += int64(report.Usage.Queries)
		out.Usage.Rounds += int64(len(report.Decisions))
		out.Gaps = append(out.Gaps, report.Gaps...)
		out.NextSteps = append(out.NextSteps, report.NextSteps...)
		out.Gaps = huntUnique(out.Gaps, 32)
		out.NextSteps = huntUnique(out.NextSteps, 32)
		for _, o := range report.Observations {
			found = append(found, huntObservation(stage.ID, o))
			out.Observations = append(out.Observations, found[len(found)-1])
		}
		if len(report.ReviewedRefs) > 0 {
			if out.ReviewedRefs == nil {
				out.ReviewedRefs = map[string][]string{}
			}
			out.ReviewedRefs[stage.ID] = report.ReviewedRefs
		}
		if n := len(report.Decisions); n > 0 && report.Decisions[n-1].Action == "insufficient_data" {
			// The planner weighed the observations and still found the logs lacking.
			last := report.Decisions[n-1]
			out.Observations = append(out.Observations, hunting.Observation{StageID: stage.ID, Kind: "insufficient_data", Summary: last.Reason, NextSteps: huntUnique(last.NeededLogs, 8)})
		} else if len(report.Observations) == 0 {
			out.Observations = append(out.Observations, hunting.Observation{StageID: stage.ID, Kind: "insufficient_data", Summary: report.Summary})
		}
		if progressErr != nil {
			return out, progressErr
		}
		// One stage can exhaust its own rounds, tokens or time while leaving
		// independent detection questions unexamined. Preserve the partial
		// observations, mark that stage unresolved, and continue while the
		// campaign's shared model budget still permits it. Runtime/provider
		// errors and the campaign-wide cap remain terminal.
		if report.Status == "budget_exhausted" && ctx.Err() == nil && !provider.exhausted() {
			used, _, _ := provider.snapshot()
			if used < huntProviderMaxCalls {
				out.Status = "insufficient_data"
				out.Observations = append(out.Observations, hunting.Observation{StageID: stage.ID, Kind: "insufficient_data", Summary: "이 단계에 나눠 준 모델 호출이나 회차, 시간을 다 써 결론을 보류했습니다", NextSteps: []string{"저장된 근거와 미확인 필드를 검토한 뒤 해당 단계를 다시 조사하세요"}})
				out.Gaps = huntUnique(append(out.Gaps, stage.ID+": 단계별 조사 한도에 도달해 남은 조건은 미확인입니다."), 32)
				continue
			}
		}
		if report.Status != "completed" {
			out.Status = report.Status
		}
		if runErr != nil {
			if errors.Is(runErr, agent.ErrInvestigationBudget) {
				out.Status = "budget_exhausted"
			}
			return out, runErr
		}
		if report.Status == "budget_exhausted" || report.Status == "cancelled" || report.Status == "model_error" {
			break
		}
	}
	out.Gaps = huntUnique(out.Gaps, 32)
	out.NextSteps = huntUnique(out.NextSteps, 32)
	out.Usage.ModelCalls, out.Usage.InputTokens, out.Usage.OutputTokens = provider.snapshot()
	return out, nil
}

// huntWaits reports whether a question still waits for one it depends on, and
// whether it is never to be asked, because that one has found nothing.
func huntWaits(stage hunting.Stage, asked map[string]string) (waits, blocked bool) {
	for _, dep := range stage.DependsOn {
		status, done := asked[dep]
		waits, blocked = waits || !done, blocked || done && status != "evidence_observed"
	}
	return waits, blocked
}

// huntShare is how many of the calls that are left the next question may spend.
// One with many records would otherwise leave the questions after it without a
// single call. One round is kept for a question that may never be asked.
func huntShare(left int, later []hunting.Stage, asked map[string]string) int {
	sharing := 1
	for _, stage := range later {
		switch waits, blocked := huntWaits(stage, asked); {
		case blocked, stage.Unasked() != "":
		case waits:
			left -= agent.InvestigatorRoundCalls
		default:
			sharing++
		}
	}
	return max(agent.InvestigatorRoundCalls, left/sharing)
}

// huntObservation drops repeated entries: a model that names a record twice has
// said nothing a verdict should reject.
func huntObservation(stageID string, o agent.InvestigatorObservation) hunting.Observation {
	return hunting.Observation{StageID: stageID, Kind: o.Kind, Summary: o.Summary, EvidenceRefs: huntUnique(o.EvidenceRefs, 10), MatchingRefs: huntUnique(o.MatchingRefs, 10), Alternatives: huntUnique(o.Alternatives, 8), NextSteps: huntUnique(o.NextSteps, 8)}
}

// keepFirstCopies replaces the records of a later search that the hunt already
// has with their first copies. A reference names a row of one search result, so
// the same record would otherwise count again, as one that nobody has read. The
// second of two identical log lines stays the second one.
func keepFirstCopies(earlier []investigation.Collection, next *investigation.Collection) {
	type record struct{ at, id, raw string }
	key := func(e investigation.Event) record {
		if e.ID == e.Ref { // the logs name no ID
			e.ID = ""
		}
		return record{e.Timestamp.UTC().Format(time.RFC3339Nano), e.ID, withoutSerial(e.Raw)}
	}
	have := map[record][]investigation.Event{}
	seen := map[string]bool{}
	for _, collection := range earlier {
		for _, e := range collection.Events {
			if !seen[e.Ref] {
				seen[e.Ref] = true
				have[key(e)] = append(have[key(e)], e)
			}
		}
	}
	for i, e := range next.Events {
		if copies := have[key(e)]; len(copies) > 0 {
			next.Events[i], have[key(e)] = copies[0], copies[1:]
		}
	}
}

// withoutSerial leaves out the number that Splunk gives a row within the results
// of one search.
func withoutSerial(raw string) string {
	var row map[string]json.RawMessage
	if !strings.Contains(raw, `"_serial"`) || json.Unmarshal([]byte(raw), &row) != nil {
		return raw
	}
	delete(row, "_serial")
	rest, _ := json.Marshal(row)
	return string(rest)
}

// Later stages can inspect earlier query results without repeating a remote
// request. Receipts remain separate in Collections, preserving their scopes.
func huntSeed(initial investigation.Collection, collections []investigation.Collection) investigation.Collection {
	out := initial
	out.Events = append([]investigation.Event{}, initial.Events...)
	seen := map[string]bool{}
	for _, e := range out.Events {
		seen[e.Ref] = true
	}
	for _, c := range collections {
		for _, e := range c.Events {
			if seen[e.Ref] {
				continue
			}
			if len(out.Events) >= investigation.MaxEvents {
				out.Complete = false
				return out
			}
			out.Events = append(out.Events, e)
			seen[e.Ref] = true
		}
	}
	return out
}
func huntUnique(in []string, limit int) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}
