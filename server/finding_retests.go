package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
)

// 사용자 노출 HTTP 에러 응답 문구. 아래 네 문구는 startFindingRetest HTTP 핸들러에서만
// 반환되고 에이전트 도구 경로(findingRetestTools 의 roTool/wrTool 설명·파라미터 설명·
// actool.Errorf)에는 닿지 않으므로 한국어로 번역한다. 도구 오류 결과(actool.Errorf)와
// seedFindingRetester 의 DB 시드 에이전트 이름·설명·note 도 작업 화면·에이전트 관리 화면에
// 보이는 문구라 한국어로 둔다(reporterAgentName 과 같은 판단, orchestration.go 참조). 도구
// 설명(get_finding_retest_context·record_finding_retest_result)·파라미터 설명도 시스템 → 도구
// 페이지에 그대로 보이므로 "도구 설명 한국어화" 결정에 따라 한국어로 둔다.
const (
	errFindingRetestNotesTooLong    = "재검증 보충 설명은 최대 4000자까지 입력할 수 있습니다"
	errFindingRetestAgentMissing    = "취약점 재검증 에이전트가 없거나 비활성화되어 있습니다. 에이전트 관리에서 retester 를 설정하세요"
	errFindingRetestToolRequired    = "재검증 에이전트에 도구를 활성화하고 연결하세요: "
	errFindingRetestServiceStopping = "서비스가 종료 중입니다"
)

func (s *Server) listActiveFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items, err := pg.ListActiveFindingRetests(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) listFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	items, err := pg.ListFindingRetests(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"retests": items})
}

func (s *Server) startFindingRetest(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var req struct {
		Notes string `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, errFindingRetestNotesTooLong)
		return
	}
	if !s.findingRetestReady(w, r, pg, id) {
		return
	}
	retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "finding not found")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if created {
		s.dispatchFindingRetest(retest, conv)
	}
	code := http.StatusOK
	if created {
		code = http.StatusAccepted
	}
	writeJSON(w, code, map[string]any{"retest": retest, "created": created})
}

// Keep ordinary and defense-linked retests on the same configured ARTEX agent,
// required tools, model availability checks, and conversation runner.
func (s *Server) findingRetestReady(w http.ResponseWriter, r *http.Request, pg *db.DB, id int64) bool {
	f, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return false
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return false
	}
	return s.retesterReady(w, pg)
}

// retesterReady is the part of findingRetestReady that no single finding decides.
func (s *Server) retesterReady(w http.ResponseWriter, pg *db.DB) bool {
	code, err := s.retesterReadyErr(pg)
	if err != nil {
		writeErr(w, code, err.Error())
		return false
	}
	return true
}

// retesterReadyErr is the HTTP-free form of retesterReady: it returns (0, nil)
// when the retest agent, its required tools, a resolvable chat agent and a live
// server context are all present, else the HTTP code and reason to report. The
// auto-retest path (onTaskTerminal) uses it without a ResponseWriter.
func (s *Server) retesterReadyErr(pg *db.DB) (int, error) {
	a, err := pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil {
		return 500, err
	}
	if a == nil || !a.Enabled {
		return 409, errors.New(errFindingRetestAgentMissing)
	}
	for _, key := range []string{"get_finding_retest_context", "record_finding_retest_result"} {
		t, err := pg.GetTool(key)
		if err != nil {
			return 500, err
		}
		if t == nil || !t.Enabled || !slices.Contains(t.Agents, a.Key) {
			return 409, errors.New(errFindingRetestToolRequired + key)
		}
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: a.Key}) == nil {
		return 503, errors.New(s.chatUnavailableReason())
	}
	if s.ctx.Err() != nil {
		return 503, errors.New(errFindingRetestServiceStopping)
	}
	return 0, nil
}

func (s *Server) dispatchFindingRetest(retest *db.FindingRetest, conv *db.Conversation) {
	busyKey := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	s.runConversation(conv, retest.InitialMessage(), busyKey)
}

// Both tools derive the finding from server-owned conversation context. Tool
// arguments cannot redirect a result into a different finding or conversation.
func (s *Server) findingRetestTools() []actool.CoreTool {
	return []actool.CoreTool{
		roTool("get_finding_retest_context", "현재 재검증 세션에 연결된 취약점 증거 스냅숏, 재검증 상태, 보충 설명과 현재 작업 제약을 읽습니다. 파라미터가 없으며 이 세션만 읽을 수 있습니다.",
			objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				r, err := s.m.pg.FindingRetestForConversation(ctx, intercept.ConvIDFromContext(ctx))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if r == nil {
					return actool.Errorf("현재 대화에 연결된 재검증 기록이 없습니다. 취약점 상세에서 재검증을 시작하세요"), nil
				}
				var constraints []db.Constraint
				f, err := s.m.pg.GetFinding(r.FindingID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if f != nil && f.TaskID != nil {
					if task, ok := s.m.Task(strconv.FormatInt(*f.TaskID, 10)); ok {
						constraints, err = task.Store.ListConstraints()
						if err != nil {
							return actool.Errorf(err.Error()), nil
						}
					}
				}
				out := map[string]any{"retest": r, "current_constraints": constraints}
				execution, err := s.m.pg.DefenseExecutionForRetest(ctx, r.ID)
				if err != nil {
					return actool.Errorf("방어 검증 실행 컨텍스트를 지금은 사용할 수 없습니다"), nil
				}
				if execution != nil {
					out["defense_execution"] = map[string]any{"id": strconv.FormatInt(execution.ID, 10), "correlation_id": execution.CorrelationID,
						"header_name": "X-ARTEX-Verification-ID", "header_value": execution.CorrelationID}
				}
				return jsonResult(out)
			}),
		wrTool("record_finding_retest_result", "현재 재검증 세션의 유일한 결론을 저장합니다. 원래 취약점 증거와 보고서는 바뀌지 않습니다. 세션이 성공적으로 끝나고 결론이 fixed 이면 시스템이 취약점 상태를 자동으로 수정됨으로 바꾸며, 다른 결론은 기존 상태를 유지합니다. 이번에 실제로 확인한 증거를 반드시 제공해야 하며, 확인할 수 없으면 막힌 원인을 명시하세요.",
			objSchema(map[string]any{
				"verdict":  map[string]any{"type": "string", "enum": []string{"reproduced", "fixed", "inconclusive"}},
				"summary":  strParam("이번 재검증 결론 요약"),
				"evidence": strParam("Markdown: 이번에 실제로 수행한 단계, 관찰, 대조, 결론 근거. 확인할 수 없으면 이미 확인한 내용과 막힌 원인을 나열하세요"),
			}, "verdict", "summary", "evidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
				var a struct {
					Verdict  string `json:"verdict"`
					Summary  string `json:"summary"`
					Evidence string `json:"evidence"`
				}
				if err := json.Unmarshal(in, &a); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := s.m.pg.RecordFindingRetestResult(ctx, intercept.ConvIDFromContext(ctx), a.Verdict, a.Summary, a.Evidence); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"saved": true, "verdict": a.Verdict})
			}),
	}
}

// Seed the editable agent atomically, without an automatic discovery trigger.
// Once seeded, user edits/deletion survive restarts; a pre-existing key is kept.
func (s *Server) seedFindingRetester() error {
	for _, t := range s.findingRetestTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings, _ := json.Marshal([]string{db.FindingRetestAgentKey})
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
			return err
		}
	}
	const flag = "finding_retester_seed_v1"
	tx, err := s.m.pg.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock this migration, including concurrent server initialization.
	if _, err = tx.Exec(`SELECT pg_advisory_xact_lock(7337741010)`); err != nil {
		return err
	}
	var done string
	err = tx.QueryRow(`SELECT value FROM settings WHERE key=$1`, flag).Scan(&done)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if done == "true" {
		return nil
	}
	var id int64
	err = tx.QueryRow(`INSERT INTO agents(key,name,description,role,builtin,enabled)
	VALUES ($1,'취약점 재검증','취약점 상세에서 수동으로 시작해 원본 증거를 읽고 독립적인 재검증 결론을 저장합니다.','assistant',false,true)
	ON CONFLICT (key) DO NOTHING RETURNING id`, db.FindingRetestAgentKey).Scan(&id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if id > 0 {
		var pid int64
		if err = tx.QueryRow(`INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
		VALUES ($1,1,$2,'내장 기본값','system') RETURNING id`, id, agent.RetesterDefaultPrompt).Scan(&pid); err != nil {
			return err
		}
		if _, err = tx.Exec(`UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, pid, id); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES ($1,'true') ON CONFLICT(key) DO UPDATE SET value='true'`, flag); err != nil {
		return err
	}
	return tx.Commit()
}

const retesterPromptKoFlag = "retester_prompt_ko_v1"

// retesterPromptZhSum 은 "使用简洁中文答复"로 끝나던 이전 기본 프롬프트의 SHA-256 이다.
const retesterPromptZhSum = "d08326aa9fbd9a1367e716cf7ef46533e9096e9a56493f77d364efbf696f7fe0"

func (s *Server) localizeRetesterPrompt() {
	s.renewDefaultPrompt(db.FindingRetestAgentKey, retesterPromptKoFlag, retesterPromptZhSum, agent.RetesterDefaultPrompt, "지시와 답변을 한국어로")
}

func (s *Server) finishRetest(id int64, status, reason string) {
	if err := s.m.pg.FinishFindingRetest(id, status, reason); err != nil {
		// Surface failure to the conversation runner rather than inventing a result.
		log.Printf("[retest %d] finish: %v", id, err)
	}
}
