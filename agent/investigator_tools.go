package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/investigation"
	actool "github.com/Autumn-27/norma/tool"
)

type investigatorPlanInput struct {
	Action       string   `json:"action"`
	Reason       string   `json:"reason"`
	Hypothesis   string   `json:"hypothesis"`
	Objective    string   `json:"objective"`
	EvidenceRefs []string `json:"evidence_refs"`
	NeededLogs   []string `json:"needed_logs"`
	NextSteps    []string `json:"next_steps"`
}

// certEscape is one escape of a JSON text, so that "\\u0000" stays the text it is.
var certEscape = regexp.MustCompile(`\\(?:u0000|.)`)

// certDecode reads what a tool was called with. PostgreSQL refuses U+0000, which a
// model writes when it quotes a request, and the whole result would go with it.
func certDecode(in json.RawMessage, out any) error {
	if len(in) > 16000 {
		return investigation.ErrInvalid
	}
	in = certEscape.ReplaceAllFunc(in, func(escape []byte) []byte {
		if string(escape) == `\u0000` {
			return []byte(`\ufffd`)
		}
		return escape
	})
	d := json.NewDecoder(bytes.NewReader(in))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return investigation.ErrInvalid
	}
	return nil
}
func certArray(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": map[string]any{"type": "string"}}
}
func certObject(props map[string]any, required ...string) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}
func (r *investigatorRun) validateRefs(refs []string, require bool) error {
	if (require && len(refs) == 0) || len(refs) > 10 {
		return fmt.Errorf("1~10개의 실제 근거 ref가 필요합니다")
	}
	for _, ref := range refs {
		if !r.seen[ref] {
			return fmt.Errorf("이번 실행에서 읽지 않은 근거 ref입니다")
		}
	}
	return nil
}

// cite sorts out the references of an observation. What shows the behaviour is
// evidence too and comes first. A record that the model knows only by its name backs
// nothing, and one that it has only seen listed backs no observation. They are left
// out as long as another one remains.
func (r *investigatorRun) cite(kind string, evidence, matching []string) (_, _, notices []string, _ error) {
	shown := len(matching) > 0
	evidence = certUniqueStrings(slices.Concat(matching, evidence))
	cited := len(evidence)
	unread := func(ref string) bool {
		_, kept := r.events[ref]
		return kept && (!r.seen[ref] || kind == "observed" && !r.rawSeen[ref])
	}
	evidence, matching = slices.DeleteFunc(evidence, unread), slices.DeleteFunc(matching, unread)
	if left := cited - len(evidence); left > 0 {
		if kind != "insufficient_data" && (len(evidence) == 0 || shown && len(matching) == 0) {
			return nil, nil, nil, errors.New("관측 근거 원문을 read_evidence로 먼저 확인하세요. 같은 응답에서 요청한 원문은 받은 뒤에 인용할 수 있습니다")
		}
		notices = append(notices, fmt.Sprintf("원문을 읽지 않은 ref %d건은 근거에서 뺐습니다", left))
	}
	if more := len(evidence) - 10; more > 0 {
		evidence, matching = evidence[:10], matching[:min(len(matching), 10)]
		notices = append(notices, fmt.Sprintf("근거는 10건까지 저장하므로 뒤의 %d건은 뺐습니다", more))
	}
	return evidence, matching, notices, r.validateRefs(evidence, kind != "insufficient_data")
}

func (r *investigatorRun) planTool() actool.CoreTool {
	return writeTool("plan_investigation", "조사 가설과 다음 작업 하나를 결정하거나 증거 부족·조사 완료로 중단합니다. 근거가 바뀌면 재계획하고 기존 작업은 반복하지 마세요.", certObject(map[string]any{
		"action": map[string]any{"type": "string", "enum": []string{"investigate", "complete", "insufficient_data"}}, "reason": str("현재 증거로 이 결정을 내린 이유. 500자 이내"), "hypothesis": str("아직 확인되지 않은 조건부 가설. 300자 이내"), "objective": str("작업자가 로그로 확인할 구체적인 행동. 300자 이내"), "evidence_refs": certArray("이미 확인한 원본 근거 ref 최대 10개; 첫 계획에는 비워두세요"), "needed_logs": certArray("부족한 로그와 필요한 필드 최대 8개, 각 150자 이내"), "next_steps": certArray("남은 조사 및 탐지 개선 제안 최대 8개, 각 150자 이내"),
	}, "action", "reason"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if err := ctx.Err(); err != nil {
			return actool.Errorf("조사가 종료되었습니다"), nil
		}
		var a investigatorPlanInput
		if err := certDecode(in, &a); err != nil {
			return actool.Errorf("계획 입력 형식이 올바르지 않습니다"), nil
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.decision != nil {
			return actool.Errorf("이번 회차의 계획은 이미 제출되었습니다. 새 계획은 다음 회차에서 제출하세요"), nil
		}
		if a.Action != "investigate" && a.Action != "complete" && a.Action != "insufficient_data" {
			return actool.Errorf("지원하지 않는 계획 상태입니다"), nil
		}
		if strings.TrimSpace(a.Reason) == "" || certLong(a.Reason, 1600) || certLong(a.Hypothesis, 1200) || certLong(a.Objective, 1200) || certStrings(a.NeededLogs, 8, 500) != nil || certStrings(a.NextSteps, 8, 500) != nil {
			return actool.Errorf("계획 내용이 비어 있거나 한도를 초과했습니다. reason은 1600자, hypothesis와 objective는 1200자, needed_logs와 next_steps는 8개씩 각 500자까지입니다"), nil
		}
		a.EvidenceRefs = r.full(a.EvidenceRefs)
		if err := r.validateRefs(a.EvidenceRefs, false); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if a.Action == "investigate" {
			if strings.TrimSpace(a.Hypothesis) == "" || strings.TrimSpace(a.Objective) == "" {
				return actool.Errorf("가설과 구체적 조사 작업이 필요합니다"), nil
			}
			// A round reads a part of the records, so reading on is the same task.
			unread := []investigation.Event{}
			if r.opts.AskMatching {
				unread, _ = r.unread()
			}
			for _, intent := range r.report.Intents {
				if len(unread) == 0 && strings.EqualFold(strings.TrimSpace(intent.Objective), strings.TrimSpace(a.Objective)) {
					return actool.Errorf("이미 실행한 작업입니다. 새 증거를 따라가거나 필요한 로그를 남기고 중단하세요"), nil
				}
			}
		}
		if a.Action == "complete" && (len(r.report.Intents) == 0 || len(r.report.Observations) == 0) {
			return actool.Errorf("로그를 조사하기 전에는 완료할 수 없습니다. 조사하거나 자료 부족으로 중단하세요"), nil
		}
		r.decision = &a
		d := InvestigatorDecision{Round: r.round, Action: a.Action, Reason: a.Reason, EvidenceRefs: a.EvidenceRefs, NeededLogs: a.NeededLogs}
		r.report.Decisions = append(r.report.Decisions, d)
		r.emitLocked(InvestigatorProgress{Kind: "decision", Summary: a.Reason, Decision: &d, EvidenceRefs: a.EvidenceRefs})
		return jsonResult(map[string]any{"saved": true, "action": a.Action, "instruction": "이번 회차의 계획이 저장되었습니다. 간단히 종료하세요. 호스트가 작업자를 실행합니다."})
	})
}

// ValidateInvestigationSearch is shared with callers for defense in depth. No
// wildcard target, widened time window, or escape from the original path is
// possible through the typed query tool.
func ValidateInvestigationSearch(base investigation.Scope, q InvestigationSearch) error {
	if err := investigation.ValidateScope(q.Scope, time.Now()); err != nil {
		return err
	}
	if !strings.EqualFold(q.Scope.Target, base.Target) || q.Scope.Start.Before(base.Start) || q.Scope.End.After(base.End) || !q.Scope.Start.Before(q.Scope.End) {
		return fmt.Errorf("조회는 최초 대상과 시간 범위를 벗어날 수 없습니다")
	}
	if !investigation.PathWithin(q.Scope.PathPrefix, base.PathPrefix) {
		return fmt.Errorf("조회 경로는 최초 경로 범위 안에 있어야 합니다")
	}
	if q.Offset < 0 || q.Offset > investigation.MaxEvents || q.Remote && q.Offset != 0 {
		return investigation.ErrInvalid
	}
	for _, s := range []string{q.SourceIP, q.User, q.Session, q.EventKind, q.PathContains} {
		if len(s) > 256 || !utf8.ValidString(s) || strings.ContainsAny(s, "\r\n\x00") {
			return investigation.ErrInvalid
		}
	}
	return nil
}

func (r *investigatorRun) searchTool() actool.CoreTool {
	scopeSchema := certObject(map[string]any{"target": str("최초 대상 유지"), "path_prefix": str("최초 범위 안의 경로 접두어"), "start": str("RFC3339; 최초 시작 이후"), "end": str("RFC3339; 최초 종료 이전")})
	return readTool("search_evidence", "구조화된 조건으로 로그를 조회합니다. 기본은 수집된 파일/로그에서 검색합니다. remote=true일 때만 연결된 로그 소스(Splunk·OpenSearch)에 읽기 전용 추가 조회합니다. 결과는 20개씩, 원문은 read_evidence로 확인하세요. 같은 조건 반복 대신 offset으로 다음 페이지를 요청하세요.", certObject(map[string]any{
		"scope": scopeSchema, "source_ip": str("정확히 일치하는 출발 IP"), "user": str("정확히 일치하는 계정"), "session": str("정확히 일치하는 세션"), "event_kind": str("정확히 일치하는 이벤트 종류"), "path_contains": str("경로에 포함될 리터럴 문자열"), "remote": map[string]any{"type": "boolean"}, "offset": map[string]any{"type": "integer", "minimum": 0},
	}), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var q InvestigationSearch
		if err := certDecode(in, &q); err != nil {
			return actool.Errorf("조회 입력 형식이 올바르지 않습니다"), nil
		}
		base := r.report.Scope
		if q.Scope.Target == "" {
			q.Scope.Target = base.Target
		}
		if q.Scope.Start.IsZero() {
			q.Scope.Start = base.Start
		}
		if q.Scope.End.IsZero() {
			q.Scope.End = base.End
		}
		if q.Scope.PathPrefix == "" {
			q.Scope.PathPrefix = base.PathPrefix
		}
		if err := ValidateInvestigationSearch(base, q); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if err := ctx.Err(); err != nil {
			return actool.Errorf("조사가 종료되었습니다"), nil
		}
		r.mu.Lock()
		if r.emptyCompleteScope && len(r.events) == 0 {
			r.mu.Unlock()
			return actool.Errorf("전체 조사 범위에서 수집된 이벤트가 없습니다. 필터를 바꿔 반복하지 말고 record_observation으로 자료 부족과 매핑·수집 상태 확인을 기록하세요"), nil
		}
		// Event kinds are normalized values, not guessed product/sourcetype
		// names. Do not disguise a misspelled kind as a meaningful zero result.
		if !q.Remote && q.EventKind != "" && len(r.events) > 0 {
			kinds, known := map[string]int{}, false
			for _, e := range r.events {
				if e.EventKind != "" {
					kinds[e.EventKind]++
					known = known || strings.EqualFold(e.EventKind, q.EventKind)
				}
			}
			if len(kinds) > 0 && !known {
				available, _ := json.Marshal(certCounts(kinds))
				r.mu.Unlock()
				return actool.Errorf(fmt.Sprintf("저장된 로그에 이 event_kind 값이 없습니다. 실제 종류는 %s입니다. 유형 필터를 제거하거나 실제 값을 사용하세요", string(available))), nil
			}
		}
		// A later round is a new conversation, which has not seen the result.
		key, _ := json.Marshal(q)
		asked := r.queryKeys[string(key)]
		page := q
		page.Offset = 0
		pageKey, _ := json.Marshal(page)
		if total, ok := r.queryTotals[string(pageKey)]; ok && q.Offset >= total && (q.Offset > 0 || asked == r.round) {
			r.mu.Unlock()
			return actool.Errorf("이 조회에는 다음 페이지가 없습니다. 확보한 근거를 기록하거나 필요한 로그를 남기세요"), nil
		}
		if asked == r.round || asked > 0 && q.Remote {
			r.mu.Unlock()
			if q.Remote {
				return actool.Errorf("이 추가 조회로 가져온 기록은 이미 저장되어 있습니다. remote 없이 같은 조건으로 조회하세요"), nil
			}
			return actool.Errorf("동일한 조회는 이미 수행했습니다. 기존 근거나 다음 페이지를 확인하세요"), nil
		}
		if q.Remote && (r.opts.Search == nil || r.remoteQueries >= 3) {
			r.mu.Unlock()
			return actool.Errorf("로그 연결 추가 조회를 사용할 수 없거나 3회 한도를 소진했습니다. 필요한 로그를 기록하세요"), nil
		}
		if asked == 0 {
			if err := r.provider.query(); err != nil {
				r.mu.Unlock()
				return actool.Errorf(err.Error()), nil
			}
			r.report.Searches = append(r.report.Searches, q)
		}
		r.queryKeys[string(key)] = r.round
		if q.Remote {
			r.remoteQueries++
		}
		r.mu.Unlock()
		var selected []investigation.Event
		if q.Remote {
			c, err := r.opts.Search(ctx, q)
			body, encodeErr := json.Marshal(c)
			r.mu.Lock()
			defer r.mu.Unlock()
			// Nothing has been kept then, so the same search may be made again.
			failed := func(told, gap string) (actool.Result, error) {
				delete(r.queryKeys, string(key))
				r.report.Gaps = certUniqueStrings(append(r.report.Gaps, gap))
				return actool.Errorf(told), nil
			}
			const gap = "로그 연결에 다시 묻는 조회가 실패한 적이 있어, 그 조건의 기록이 빠졌을 수 있습니다."
			if errors.Is(err, ErrInvestigationBudget) {
				return failed("로그 연결 추가 조회 한도를 소진했습니다. 저장된 기록으로 답하고 필요한 로그를 기록하세요", "로그 연결에 다시 묻는 조회 한도에 도달해, 더 묻지 못한 조건이 있습니다.")
			}
			if err != nil {
				return failed("로그 연결 조회에 실패했습니다. 연결 상태·로그 필드·허용 범위를 확인하세요", gap)
			}
			if encodeErr != nil || len(c.Events) > investigation.MaxEvents || len(body)+r.evidenceBytes > 24<<20 {
				return failed("추가 증거 저장 한도를 초과했습니다. 더 좁은 범위가 필요합니다", gap)
			}
			if err := ValidateInvestigationSearch(q.Scope, InvestigationSearch{Scope: c.Scope}); err != nil {
				return failed("조회 응답이 요청 범위를 벗어났습니다", gap)
			}
			for _, e := range c.Events {
				if e.Ref == "" || !r.inScope(e, q.Scope) {
					continue
				}
				if old, ok := r.events[e.Ref]; ok && (old.Raw != e.Raw || old.FileName != e.FileName || old.Line != e.Line) {
					return failed("추가 증거의 근거 식별자가 기존 증거와 충돌합니다", gap)
				}
			}
			r.report.Collections = append(r.report.Collections, c)
			r.evidenceBytes += len(body)
			r.report.Gaps = certUniqueStrings(append(r.report.Gaps, c.Warnings...))
			if !c.Complete {
				r.report.Gaps = certUniqueStrings(append(r.report.Gaps, "추가 로그 연결 조회 결과에 수집 범위 또는 절단 경고가 있습니다."))
			}
			for _, e := range c.Events {
				if e.Ref != "" && r.inScope(e, q.Scope) {
					r.events[e.Ref] = e
					if certMatch(e, q) {
						selected = append(selected, e)
					}
				}
			}
			if c.Complete && len(r.events) == 0 && q.Scope.Target == base.Target && q.Scope.Start.Equal(base.Start) && q.Scope.End.Equal(base.End) && q.Scope.PathPrefix == base.PathPrefix && q.SourceIP == "" && q.User == "" && q.Session == "" && q.EventKind == "" && q.PathContains == "" {
				r.emptyCompleteScope = true
			}
			return r.searchResultLocked(q, selected)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, e := range r.events {
			if r.inScope(e, q.Scope) && certMatch(e, q) {
				selected = append(selected, e)
			}
		}
		return r.searchResultLocked(q, selected)
	})
}

func certMatch(e investigation.Event, q InvestigationSearch) bool {
	return (q.SourceIP == "" || e.SourceIP == q.SourceIP) && (q.User == "" || e.User == q.User) && (q.Session == "" || e.Session == q.Session) && (q.EventKind == "" || strings.EqualFold(e.EventKind, q.EventKind)) && (q.PathContains == "" || e.ShowsPath(q.PathContains))
}
func (r *investigatorRun) searchResultLocked(q InvestigationSearch, selected []investigation.Event) (actool.Result, error) {
	sort.Slice(selected, func(i, j int) bool {
		if selected[i].Timestamp.Equal(selected[j].Timestamp) {
			return selected[i].Ref < selected[j].Ref
		}
		return selected[i].Timestamp.Before(selected[j].Timestamp)
	})
	total := len(selected)
	page := q
	page.Offset = 0
	key, _ := json.Marshal(page)
	if r.queryTotals == nil {
		r.queryTotals = map[string]int{}
	}
	r.queryTotals[string(key)] = total
	start := min(q.Offset, total)
	rows := make([]investigation.Event, 0, 20)
	for _, e := range selected[start:min(start+20, total)] {
		e.Raw = ""
		e.Path = certClip(e.Path, 400)
		e.User = certClip(e.User, 160)
		e.Session = certClip(e.Session, 160)
		e.Action = certClip(e.Action, 160)
		rows = append(rows, e)
	}
	result, count, err := r.fitResult(len(rows), func(count int) any {
		end := start + count
		out := map[string]any{"events": rows[:count], "total_matches": total, "next_offset": end, "has_more": end < total, "scope": q.Scope, "all_scope_empty": r.emptyCompleteScope, "instruction": "결과를 확보했으면 원문을 확인하고 record_observation으로 먼저 저장하세요. 0건이며 has_more=false이면 offset을 바꿔 반복하지 마세요.", "warning": "조회한 증거의 일부분입니다. 관측 없음은 침해 없음이 아닙니다. raw는 read_evidence로 확인하세요."}
		if count == 0 && len(rows) > 0 {
			out["instruction"] = certNoRoom
		}
		return out
	})
	if count == 0 && len(rows) > 0 && !q.Remote { // what a remote search brought is kept, and found without it
		key, _ := json.Marshal(q)
		delete(r.queryKeys, string(key)) // nothing was shown, so it may be asked again
	}
	refs := make([]string, 0, count)
	for _, e := range rows[:count] {
		r.seen[e.Ref] = true
		refs = append(refs, e.Ref)
	}
	r.emitLocked(InvestigatorProgress{Kind: "query", Summary: fmt.Sprintf("조회 결과 %d개 중 %d개를 확인했습니다.", total, count), EvidenceRefs: refs})
	return result, err
}

// investigatorReadRefs is how many records one read returns. The size of the
// result limits it further.
const investigatorReadRefs = 10

const certNoRoom = "이번 회차에는 기록을 더 담을 수 없습니다. 지금까지 읽은 내용을 record_observation으로 먼저 저장하세요. 나머지는 다음 회차에 읽을 수 있습니다."

func (r *investigatorRun) readTool() actool.CoreTool {
	return readTool("read_evidence", fmt.Sprintf("원본 근거를 한 번에 %d개까지 확인합니다. 더 요청하면 앞의 %d개만 줍니다. ref는 저장된 로그의 실제 식별자여야 합니다. ", investigatorReadRefs, investigatorReadRefs)+"원문이 길면 4096바이트까지만 표시하며 전체 원문은 로컬 증거에 보존됩니다. 읽은 원문은 다음 응답부터 인용할 수 있습니다.", certObject(map[string]any{"refs": certArray("확인할 근거 ref 목록")}, "refs"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if ctx.Err() != nil {
			return actool.Errorf("조사가 종료되었습니다"), nil
		}
		var a struct {
			Refs []string `json:"refs"`
		}
		if certDecode(in, &a) != nil || len(a.Refs) == 0 {
			return actool.Errorf("확인할 ref가 필요합니다"), nil
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		refs, unknown := []string{}, []string{}
		for _, ref := range r.full(a.Refs) {
			if _, ok := r.events[ref]; !ok {
				unknown = append(unknown, certClip(ref, 200))
			} else if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		if len(refs) == 0 {
			return actool.Errorf("저장된 로그에 없는 근거 ref입니다. 제공된 ref를 그대로 쓰세요"), nil
		}
		rows, whole := make([]map[string]any, 0, investigatorReadRefs), map[string]bool{}
		for _, ref := range refs[:min(len(refs), investigatorReadRefs)] {
			e := r.events[ref]
			var raw any
			raw, whole[ref] = certOriginal(e.Raw, investigation.MaxReadBytes)
			rows = append(rows, map[string]any{"ref": ref, "file_name": e.FileName, "line": e.Line, "known_artex": e.KnownARTEX, "source_ambiguous": e.SourceAmbiguous, "raw_excerpt": raw, "raw_truncated": !whole[ref], "timestamp": e.Timestamp})
		}
		result, count, err := r.fitResult(len(rows), func(count int) any {
			out := slices.Clone(rows[:count])
			if count < len(refs) {
				notice := fmt.Sprintf("아래 ref는 한 번에 주는 %d개나 크기 한도를 넘어 담지 못했습니다. 읽지 않은 기록이므로 필요하면 다시 요청하세요.", investigatorReadRefs)
				if count == 0 {
					notice = certNoRoom
				}
				out = append(out, map[string]any{"omitted_refs": refs[count:], "notice": notice})
			}
			if len(unknown) > 0 {
				out = append(out, map[string]any{"unknown_refs": unknown[:min(len(unknown), investigatorReadRefs)], "notice": "저장된 로그에 없는 ref입니다. 제공된 ref를 그대로 쓰세요."})
			}
			return out
		})
		for _, ref := range refs[:count] {
			r.seen[ref], r.pending[ref] = true, whole[ref]
			if !whole[ref] {
				r.clipped[ref] = true
			}
		}
		return result, err
	})
}

func (r *investigatorRun) observationTool() actool.CoreTool {
	props, required := map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"observed", "inferred", "insufficient_data"}}, "summary": str("근거가 직접 말하는 내용과 해석 범위. 500자 이내"), "evidence_refs": certArray("실제로 확인한 이벤트 ref 최대 10개"), "alternatives": certArray("정상 행위·다른 해석 및 반증 가능성 최대 6개, 각 150자 이내"), "next_steps": certArray("부족한 로그 및 다음 조사·탐지 개선 최대 6개, 각 150자 이내")}, []string{"kind", "summary"}
	if r.opts.AskMatching {
		props["behavior_shown"] = map[string]any{"type": "boolean", "description": "인용한 기록의 원문이 질문이 묻는 행동을 직접 보여 주면 true. 그 행동이 없거나 확인되지 않는다고 summary에 쓰면 false"}
		props["matching_refs"] = certArray("behavior_shown이 true일 때 그 행동을 직접 보여 주는 ref 최대 10개. false면 빈 배열 []")
		required = append(required, "behavior_shown", "matching_refs")
	}
	return writeTool("record_observation", "AI 관측·추론·자료 부족을 기록합니다. observed는 제공된 raw_previews 또는 read_evidence 원문에 직접 기록된 행동에만 사용하세요. inferred는 정상 대안과 검증 방법이 필요합니다. 존재하지 않거나 이번 실행에서 읽지 않은 근거를 인용할 수 없습니다.", certObject(props, required...), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if ctx.Err() != nil {
			return actool.Errorf("조사가 종료되었습니다"), nil
		}
		var a struct {
			Kind          string   `json:"kind"`
			Summary       string   `json:"summary"`
			EvidenceRefs  []string `json:"evidence_refs"`
			BehaviorShown *bool    `json:"behavior_shown"`
			MatchingRefs  []string `json:"matching_refs"`
			Alternatives  []string `json:"alternatives"`
			NextSteps     []string `json:"next_steps"`
		}
		if certDecode(in, &a) != nil {
			return actool.Errorf("관측 입력 형식이 올바르지 않습니다"), nil
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if len(r.report.Observations) >= 24 {
			return actool.Errorf("관측 기록 한도에 도달했습니다"), nil
		}
		if a.Kind != "observed" && a.Kind != "inferred" && a.Kind != "insufficient_data" {
			return actool.Errorf("지원하지 않는 관측 유형입니다"), nil
		}
		if strings.TrimSpace(a.Summary) == "" {
			return actool.Errorf("관측 내용(summary)이 비어 있습니다"), nil
		}
		// The last reply of a round can only record, and a refusal would lose what the
		// round has read. So what is too long is cut, and cite sorts out the references.
		a.Summary, a.Alternatives, a.NextSteps = certCut(a.Summary, 1600), certFit(a.Alternatives, 6, 500), certFit(a.NextSteps, 6, 500)
		if a.Kind == "inferred" && len(a.Alternatives) == 0 {
			return actool.Errorf("추론에는 정상 대안이나 다른 해석을 남겨야 합니다"), nil
		}
		if a.Kind == "insufficient_data" && len(a.NextSteps) == 0 {
			return actool.Errorf("자료 부족에는 필요한 로그 또는 다음 조사 항목을 남겨야 합니다"), nil
		}
		if a.MatchingRefs != nil {
			a.MatchingRefs = certUniqueStrings(r.full(a.MatchingRefs)) // an empty name shows nothing
		}
		notices := []string{}
		if r.opts.AskMatching && a.Kind != "insufficient_data" {
			switch {
			case a.BehaviorShown == nil && a.MatchingRefs == nil:
				return actool.Errorf("matching_refs가 필요합니다. 인용한 기록 가운데 질문이 묻는 행동을 직접 보여 주는 ref를 넣고, 없으면 빈 배열로 다시 기록하세요"), nil
			case a.BehaviorShown == nil:
			case *a.BehaviorShown && len(a.MatchingRefs) == 0 && a.Kind == "observed":
				return actool.Errorf("behavior_shown이 true이면 그 행동을 보여 주는 ref를 matching_refs에 넣으세요. 보여 주는 기록이 없으면 behavior_shown을 false로 다시 기록하세요"), nil
			case !*a.BehaviorShown || a.MatchingRefs == nil:
				// A model lists records as related that it has just said show nothing.
				if len(a.MatchingRefs) > 0 {
					notices = append(notices, "behavior_shown이 false이므로 matching_refs는 비워 저장했습니다")
				}
				a.MatchingRefs = []string{}
			}
		}
		evidence, matching, left, err := r.cite(a.Kind, r.full(a.EvidenceRefs), a.MatchingRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		a.EvidenceRefs, a.MatchingRefs, notices = evidence, matching, append(notices, left...)
		known, outside := false, false
		for _, ref := range a.EvidenceRefs {
			known = known || r.events[ref].KnownARTEX
			outside = outside || !r.events[ref].KnownARTEX
		}
		if known {
			a.Alternatives = append(a.Alternatives, "인용한 근거에 ARTEX 재현 트래픽이 포함됩니다. 이 요청 자체를 외부 침해로 분류할 수 없습니다.")
		}
		o := InvestigatorObservation{ID: fmt.Sprintf("observation-%d", len(r.report.Observations)+1), IntentID: r.intentID, Kind: a.Kind, Summary: a.Summary, EvidenceRefs: a.EvidenceRefs, MatchingRefs: a.MatchingRefs, Alternatives: a.Alternatives, NextSteps: a.NextSteps, KnownARTEX: known}
		r.report.Observations = append(r.report.Observations, o)
		r.said()
		if r.opts.AskMatching && a.Kind == "observed" && outside {
			r.report.ReviewedRefs = slices.Sorted(maps.Keys(r.fullSeen))
		}
		r.report.NextSteps = certUniqueStrings(append(r.report.NextSteps, a.NextSteps...))
		if a.Kind == "insufficient_data" {
			r.report.Gaps = certUniqueStrings(append(r.report.Gaps, a.Summary))
		}
		r.emitLocked(InvestigatorProgress{Kind: "observation", Summary: o.Summary, Observation: &o, EvidenceRefs: o.EvidenceRefs})
		// The next request already holds what the observation says, in the call.
		result := map[string]any{"id": o.ID, "saved": true, "assessment": "AI interpretation; references validated, semantic claim not independently verified"}
		if len(notices) > 0 {
			result["notice"] = strings.Join(notices, ". ")
		}
		return jsonResult(result)
	})
}
