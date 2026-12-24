package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const FindingRetestAgentKey = "retester"

// 재검증(finding_retest) 종결 사유. finding_retests.error 컬럼에 저장돼 재검증 패널
// (finding-retest-panel) 의 item.error 로 노출된다(사용자 노출, server/conversations.go 의
// 형제 사유 convRetest* 와 같은 컬럼·패널이라 함께 한국어로 둔다 — F9). retestNoConclusionReason
// 은 에이전트가 결론 없이 완료했을 때 caller 가 넘긴 사유를 덮어쓰는 폴백이고,
// retestServiceRestartReason 은 재시작 복구(RecoverFindingRetests)가 미완 재검증을 봉인할 때 쓴다.
// 작은따옴표 없는 상수라 SQL 리터럴 자리에 그대로 이어 붙여도 안전하다.
const (
	retestNoConclusionReason   = "에이전트가 재검증 결론을 저장하지 않았습니다. 대화를 확인한 뒤 다시 재검증해 주세요"
	retestServiceRestartReason = "서비스가 재시작되어 재검증이 중단되었습니다. 다시 시작해 주세요"
	// The notice of a finding opened again starts with this.
	retestRecurredNote = "수정 후 재현: 종결한 취약점이 재검증에서 다시 재현되어 다시 열었습니다."
)

var ErrRetestNotRunning = errors.New("이번 재검증은 이미 종료되었거나 아직 시작되지 않았습니다. 취약점 상세에서 새 재검증을 시작해 주세요")

// FindingRetest is an immutable historical test once its conversation turn ends.
// Snapshot is only loaded for the agent, never sent with the history list.
type FindingRetest struct {
	ID                   int64           `json:"id"`
	FindingID            int64           `json:"finding_id"`
	ConversationID       *int64          `json:"conversation_id"`
	Status               string          `json:"status"`
	Verdict              string          `json:"verdict"`
	Notes                string          `json:"notes"`
	Snapshot             json.RawMessage `json:"snapshot,omitempty"`
	Summary              string          `json:"summary"`
	Evidence             string          `json:"evidence"`
	Error                string          `json:"error"`
	CreatedAt            time.Time       `json:"created_at"`
	StartedAt            *time.Time      `json:"started_at"`
	FinishedAt           *time.Time      `json:"finished_at"`
	defenseCorrelationID string
}

const retestCols = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at`

// ActiveFindingRetest is the small status payload polled by the findings list.
// Finding IDs use the same string representation as the findings API.
type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

func (d *DB) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// LastFindingRetest is how the last finished retest of a finding ended.
type LastFindingRetest struct {
	Status         string    `json:"status"`
	Verdict        string    `json:"verdict"`
	ConversationID *int64    `json:"conversation_id"`
	FinishedAt     time.Time `json:"finished_at"`
}

// LastFindingRetests returns the last finished retest of each finding that has one.
func (d *DB) LastFindingRetests(ctx context.Context, findingIDs []int64) (map[int64]*LastFindingRetest, error) {
	return d.lastFindingRetests(ctx, findingIDs, `finished_at IS NOT NULL`)
}

// LastRetestVerdicts returns the last retest of each finding that came to a
// verdict: one that failed or was stopped later does not take it back.
func (d *DB) LastRetestVerdicts(ctx context.Context, findingIDs []int64) (map[int64]*LastFindingRetest, error) {
	return d.lastFindingRetests(ctx, findingIDs, `finished_at IS NOT NULL AND status='completed' AND verdict<>''`)
}

func (d *DB) lastFindingRetests(ctx context.Context, findingIDs []int64, where string) (map[int64]*LastFindingRetest, error) {
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT ON (finding_id) finding_id, status, verdict, conversation_id, finished_at
	FROM finding_retests WHERE finding_id = ANY($1::bigint[]) AND `+where+` ORDER BY finding_id, id DESC`, findingIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*LastFindingRetest{}
	for rows.Next() {
		var id int64
		r := &LastFindingRetest{}
		if err := rows.Scan(&id, &r.Status, &r.Verdict, &r.ConversationID, &r.FinishedAt); err != nil {
			return nil, err
		}
		out[id] = r
	}
	return out, rows.Err()
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	r := &FindingRetest{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Notes,
		&r.Summary, &r.Evidence, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

// CreateFindingRetest atomically snapshots the source, creates its conversation
// and persists the first message. A finding row lock deduplicates simultaneous
// clicks across clients; an existing active run is returned without dispatching.
func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes string) (*FindingRetest, *Conversation, bool, error) {
	r, c, _, created, err := d.createFindingRetest(ctx, findingID, notes, nil)
	return r, c, created, err
}

// CreateFindingRetestWithDefense associates the immutable defense execution
// before the first conversation message is persisted or an agent is dispatched.
// An already active retest cannot acquire a new correlation ID retroactively.
func (d *DB) CreateFindingRetestWithDefense(ctx context.Context, findingID int64, notes string, input DefenseExecutionInput) (*FindingRetest, *Conversation, *DefenseExecution, bool, error) {
	return d.createFindingRetest(ctx, findingID, notes, &input)
}

func (d *DB) createFindingRetest(ctx context.Context, findingID int64, notes string, defense *DefenseExecutionInput) (*FindingRetest, *Conversation, *DefenseExecution, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, nil, false, err
	}
	defer tx.Rollback()
	r, c, e, created, err := createFindingRetestTx(ctx, tx, findingID, notes, defense)
	if err != nil {
		return nil, nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, nil, false, err
	}
	return r, c, e, created, nil
}

// Shared transactional creation lets a live loop and its real ARTEX execution
// become durable together, before an agent is dispatched.
func createFindingRetestTx(ctx context.Context, tx *sql.Tx, findingID int64, notes string, defense *DefenseExecutionInput) (*FindingRetest, *Conversation, *DefenseExecution, bool, error) {
	if defense != nil {
		if err := LockFindingEvidenceTx(tx, findingID, nil); err != nil {
			return nil, nil, nil, false, err
		}
	}
	var title string
	var snapshot []byte
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), '미분류'),
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &snapshot)
	if err != nil {
		return nil, nil, nil, false, err
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, nil, false, err
	}
	if r != nil {
		if defense != nil {
			return nil, nil, nil, false, ErrDefenseConflict
		}
		return r, nil, nil, false, nil
	}
	// Keep the title within the same limit as ordinary conversations.
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title) VALUES ($1,$2) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("재검증 #%d · %s", findingID, title)))
	if err != nil {
		return nil, nil, nil, false, err
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot) VALUES ($1,$2,$3,$4) RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot))
	if err != nil {
		return nil, nil, nil, false, err
	}
	var execution *DefenseExecution
	if defense != nil {
		execution, err = createDefenseExecutionTx(ctx, tx, findingID, r, *defense)
		if err != nil {
			return nil, nil, nil, false, err
		}
		r.defenseCorrelationID = execution.CorrelationID
	}
	msg := r.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("취약점 #%d 재검증 요청", findingID), msg)
	if err != nil {
		return nil, nil, nil, false, err
	}
	return r, &c, execution, true, nil
}

func (r *FindingRetest) InitialMessage() string {
	msg := fmt.Sprintf("취약점 #%d 을(를) 재검증하세요. 먼저 get_finding_retest_context 로 이 세션에 연결된 원본 증거와 제약을 읽고, 표적 검증을 수행한 뒤, 마지막에 record_finding_retest_result 로 결론을 저장하세요.", r.FindingID)
	if r.Notes != "" {
		msg += "\n\n이번 재검증 추가 설명:\n" + r.Notes
	}
	if r.defenseCorrelationID != "" {
		msg += "\n\n이번 재검증은 방어 검증 실행과 연결되어 있습니다. 먼저 get_finding_retest_context 에서 서버가 준 defense_execution 을 읽으세요. 연결 헤더 X-ARTEX-Verification-ID: " + r.defenseCorrelationID + " 는 승인된 원래 대상에서 원래 취약점의 유발 조건을 실제로 재현하는 HTTP 요청에만 붙이세요. 로그인, 세션 준비, 정상 대조 요청에는 이 연결 ID 를 붙이지 말고, 원래 재검증 절차대로 수행해 따로 기록하세요. 원래의 신원, 인증, 요청 조건, 작업 제약을 유지하세요. 표시를 붙이려고 대상 범위를 넓히거나 취약점의 핵심 조건을 바꾸면 안 됩니다. HTTP 가 아니거나 연결 헤더를 확실히 붙일 수 없으면 사실대로 설명하고, 로그·요청·경보·차단 증거를 지어내지 마세요. 연결 표시 자체는 보안 장비가 탐지했다는 증거가 아닙니다. 탐지 결론은 별도의 보안 로그 수집과 증거 판정으로 내립니다."
	}
	return msg
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	rows, err := d.Query(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot)
	return r, err
}

// FailPendingRetestForConversation seals a conversation's unfinished retest when
// the runner could not even load it — the retest ID is unknown on that path, so
// the conversation ID is the only handle. Without it a transient read error
// leaves the row 'pending' forever: the findings list keeps showing 复测中 and
// every later 发起复测 is deduped against a run that is not happening, with only
// a process restart (RecoverFindingRetests) able to clear it.
func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// RecordFindingRetestResult never accepts a finding ID: ownership comes from the
// runtime conversation. Identical retries are safe; a second verdict is refused.
func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, verdict, summary, evidence string) error {
	if verdict != "reproduced" && verdict != "fixed" && verdict != "inconclusive" {
		return errors.New("verdict 는 reproduced / fixed / inconclusive 중 하나여야 합니다")
	}
	summary, evidence = strings.TrimSpace(summary), strings.TrimSpace(evidence)
	if summary == "" || evidence == "" {
		return errors.New("summary 와 evidence 는 비워 둘 수 없습니다. 확인할 수 없으면 실제로 점검한 내용과 막힌 원인을 적어 주세요")
	}
	if len(summary) > 16000 || len(evidence) > 128000 {
		return errors.New("재검증 결론이 너무 깁니다(summary ≤ 16KB, evidence ≤ 128KB)")
	}
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4
	WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`, conversationID, verdict, summary, evidence)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrRetestNotRunning
	}
	return nil
}

// FinishFindingRetest seals the result. Cancellation/failure takes precedence
// over a staged verdict so an interrupted test cannot appear successfully fixed.
// Only a newly completed verdict updates triage, in the same transaction, and never
// over a decision made while the test ran: fixed closes the finding, and reproduced
// opens one again that was closed as fixed before the test began. Any other decision
// it contradicts stands and is marked for another look.
func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the finding before the retest, matching creation and cascading deletion.
	var findingID int64
	var current string
	err = tx.QueryRow(`SELECT f.id,f.status FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // Finding/retest already deleted.
	}
	if err != nil {
		return err
	}
	var finalStatus, verdict, before string // before: the finding's state when the test began
	err = tx.QueryRow(`UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN '`+retestNoConclusionReason+`' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,COALESCE(snapshot#>>'{finding,status}','')`, id, status, reason).Scan(&finalStatus, &verdict, &before)
	if errors.Is(err, sql.ErrNoRows) {
		return nil // A replay must not overwrite a later manual triage decision.
	}
	if err != nil {
		return err
	}
	decided := !openFindingStatus(current)
	if finalStatus == "completed" && verdict == "fixed" && (!decided || current == before) {
		// 走带通知的版本，与人工在详情页改状态共用同一套语义。
		//
		// 此前这里是裸的 UPDATE：复测判「已修复」时状态确实变了，但配了
		// on_status_change 的渠道完全收不到推送——状态在界面上悄悄变了，
		// 运维要打开平台才知道。状态更新与推送事件必须一起落库，
		// SetFindingStatusTx 内部处理了「状态没变就不登记」等细节。
		// 用 context.Background()：本函数整条都是无 ctx 的旧风格（d.Begin()/
		// tx.QueryRow/tx.Exec），没有可传递的取消信号，硬加一个 ctx 参数会
		// 牵动 server 侧调用点与多处测试，超出本次改动的范围。
		if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFixed); err != nil {
			return err
		}
	}
	// A completed retest that reproduced the finding is evidence of its own, so the
	// finding is marked observed whatever the model that reported it said, or left
	// out. The other verdicts say nothing about how it was found and leave it alone.
	if finalStatus == "completed" && verdict == "reproduced" {
		if _, err := tx.Exec(`UPDATE findings SET confidence='observed' WHERE id=$1`, findingID); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE exploration_nodes SET payload=jsonb_set(payload,'{confidence}','"observed"')
			WHERE id=(SELECT node_id FROM findings WHERE id=$1)`, findingID); err != nil {
			return err
		}
		flag := ""
		switch {
		case current == before && (current == FindingFixed || current == FindingResolved):
			flag = RetestRecurred
			if _, _, _, _, err := setFindingStatusTx(context.Background(), tx, findingID, StatusChange{Status: FindingConfirmed, Actor: ChangeByRetest, Note: retestRecurredNote}); err != nil {
				return err
			}
		case decided && current != FindingDuplicate: // a duplicate is reproduced like the one it repeats
			flag = RetestConflict
		}
		if flag != "" {
			if _, err := tx.Exec(`UPDATE findings SET retest_flag=$2 WHERE id=$1`, findingID, flag); err != nil {
				return err
			}
		}
	}
	if err := snapshotDefenseRetestTx(context.Background(), tx, id); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) RecoverFindingRetests() error {
	_, err := d.Exec(`UPDATE finding_retests SET status='stopped', error='` + retestServiceRestartReason + `', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}
