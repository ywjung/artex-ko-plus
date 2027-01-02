package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) so a restart resumes without double-firing.
// Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s    *Server
	pg   *db.DB
	tick time.Duration
	// getState replaces the watermark read; nil reads scheduler_state through pg.
	getState func(key string) (string, error)
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"    // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second}
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency() // 并发上限:有空位就把排队任务补位启动
			sc.step()
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count.
// Reading a watermark is what seeds a missing one; one that cannot be read is
// left as stored.
func (sc *Scheduler) init() {
	sc.watermark(schedKeyLastFinding, sc.pg.NewFindingsSince)
	sc.firedGoalSet()
	sc.watermark(schedKeyLastTimeout, sc.pg.TimedOutTasksSince)
	sc.watermark(schedKeyLastToolCall, sc.pg.NewToolCallsSince)
	sc.watermark(schedKeyLastTaskCreate, sc.pg.NewTasksSince)
}

func (sc *Scheduler) step() {
	// With none enabled the watermarks move on all the same, as they do for a kind of event
	// that no trigger wants.
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		return
	}
	sc.fireIntervals(triggers)
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		_ = sc.pg.TouchTriggerFire(tr.ID)
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("정기 트리거 · %s", now.Format("15:04")), tr.IntervalMessage+intervalTriggerContext(now), 0, false, "", "")
	}
}

// 트리거 컨텍스트 블록(아래 *TriggerContext)과 trunc 의 절단 표시는 한국어다. 이 문자열은
// StartTriggeredRun → finalTriggerMessage 를 거쳐 에이전트가 받는 user 메시지이자 「대화」
// 전사에 그대로 보이는 이중 용도라, 화면 한국어화를 위해 모델 입력도 한국어로 둔다
// (2026-12-19 사용자 결정: 트리거 내용의 중국어 → 한국어. conversations.go 병합 문구와 짝).
// 회귀 가드: trigger_merge_test.go TestTriggerSynthesisKorean.

func intervalTriggerContext(now time.Time) string {
	return "\n\n【이번 실행: 정기 트리거】" + now.Format(" 2006-01-02 15:04:05 MST")
}

func findingTriggerContext(vulnClass, severity, summary string) string {
	return fmt.Sprintf("\n\n【이번 실행: 작업의 취약점(finding) 발견으로 트리거됨】\n발견: [%s/%s] %s", vulnClass, severity, summary)
}

func goalTriggerContext(summary string) string {
	return fmt.Sprintf("\n\n【이번 실행: 작업 목표 달성으로 트리거됨】\n달성한 목표: %s", summary)
}

const (
	taskTimeoutTriggerContext = "\n\n【이번 실행: 작업 시간 초과로 트리거됨】"
	taskCreateTriggerContext  = "\n\n【이번 실행: 작업 생성으로 트리거됨】"
)

// toolCallTriggerContext carries the tool name with its (truncated) input and output.
func toolCallTriggerContext(tool, input, output string, isErr bool) string {
	errTag := ""
	if isErr {
		errTag = "[오류] "
	}
	return fmt.Sprintf("\n\n【이번 실행: 도구 호출로 트리거됨】\n도구: %s\n입력 인자: %s\n반환: %s%s",
		tool, trunc(input, 1500), errTag, trunc(output, 1500))
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, ok := sc.watermark(schedKeyLastFinding, sc.pg.NewFindingsSince)
	if !ok {
		return
	}
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := findingTriggerContext(e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("finding 트리거 · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	sc.setState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	sc.s.firedGoals.Lock()
	defer sc.s.firedGoals.Unlock()
	events, err := sc.pg.MetGoals()
	if err != nil || len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired, ok := sc.firedGoalSet()
	if !ok {
		return
	}
	changed := false
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := goalTriggerContext(e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("목표 트리거 · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	if changed {
		sc.saveFiredGoalSet(fired)
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' above the persisted watermark (task id → no double-fire).
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last, ok := sc.watermark(schedKeyLastTimeout, sc.pg.TimedOutTasksSince)
	if !ok {
		return
	}
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("시간 초과 트리거 · task#%d", e.TaskID), tr.TaskTimeoutMessage+taskTimeoutTriggerContext, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	sc.setState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, ok := sc.watermark(schedKeyLastTaskCreate, sc.pg.NewTasksSince)
	if !ok {
		return
	}
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("작업 생성 트리거 · task#%d", e.TaskID), tr.TaskCreateMessage+taskCreateTriggerContext, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	sc.setState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, ok := sc.watermark(schedKeyLastToolCall, sc.pg.NewToolCallsSince)
	if !ok {
		return
	}
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		// A failed finding write has no committed finding to report. Keep other
		// tool-error triggers available for user-defined automation.
		if e.ToolIsErr && e.Tool == "report_finding" {
			continue
		}
		msgCtx := toolCallTriggerContext(e.Tool, e.ToolInput, e.ToolOutput, e.ToolIsErr)
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("도구 트리거 · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	sc.setState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(잘림, 전체 %d자)", len(r))
}

// state reads one scheduler_state value. A missing row is "" with no error, so
// an error here is a read that failed.
func (sc *Scheduler) state(key string) (string, error) {
	if sc.getState != nil {
		return sc.getState(key)
	}
	return sc.pg.GetSchedState(key)
}

// watermark returns the id up to which key's events were handled. ok is false
// when the caller must skip its tick: the value could not be read, or it was
// never stored and has only now been seeded from since. Carrying on from zero
// in either case would fire a run for every event in the history.
func (sc *Scheduler) watermark(key string, since func(int64) ([]db.TaskEvent, error)) (last int64, ok bool) {
	raw, err := sc.state(key)
	if err != nil {
		log.Printf("[scheduler] read %s failed: %v", key, err)
		return 0, false
	}
	if raw == "" {
		sc.seedWatermark(key, since)
		return 0, false
	}
	last, _ = strconv.ParseInt(raw, 10, 64)
	return last, true
}

// seedWatermark stores the newest existing id as key's starting point, so only
// later events fire. Nothing is stored when the history cannot be read: the key
// stays unseeded and the next read tries again.
func (sc *Scheduler) seedWatermark(key string, since func(int64) ([]db.TaskEvent, error)) {
	events, err := since(0)
	if err != nil {
		log.Printf("[scheduler] seed %s failed: %v", key, err)
		return
	}
	var maxID int64
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
	}
	sc.setState(key, strconv.FormatInt(maxID, 10))
}

// setState stores a watermark. A failed write is only logged: the events above
// the stored value are picked up, and fire, again on the next tick.
func (sc *Scheduler) setState(key, value string) {
	if err := sc.pg.SetSchedState(key, value); err != nil {
		log.Printf("[scheduler] save %s failed: %v", key, err)
	}
}

// firedGoalSet returns the goals a run was already fired for. ok is false when
// the caller must skip its tick, for the same two reasons as in watermark: a
// set that was never stored is seeded with every goal met so far.
func (sc *Scheduler) firedGoalSet() (fired map[int64]bool, ok bool) {
	raw, err := sc.state(schedKeyFiredGoals)
	if err != nil {
		log.Printf("[scheduler] read %s failed: %v", schedKeyFiredGoals, err)
		return nil, false
	}
	fired = map[int64]bool{}
	if raw == "" {
		events, err := sc.pg.MetGoals()
		if err != nil {
			log.Printf("[scheduler] seed %s failed: %v", schedKeyFiredGoals, err)
			return nil, false
		}
		for _, e := range events {
			fired[e.NodeID] = true
		}
		sc.saveFiredGoalSet(fired)
		return nil, false
	}
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) == nil {
		for _, id := range ids {
			fired[id] = true
		}
	}
	return fired, true
}

// forgetGoal lets the triggers run once more for a goal that got another text, which makes
// it open again. Its id stays the same.
func (sc *Scheduler) forgetGoal(id int64) {
	sc.s.firedGoals.Lock()
	defer sc.s.firedGoals.Unlock()
	if fired, ok := sc.firedGoalSet(); ok && fired[id] {
		delete(fired, id)
		sc.saveFiredGoalSet(fired)
	}
}

func (sc *Scheduler) saveFiredGoalSet(set map[int64]bool) {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, _ := json.Marshal(ids)
	if err := sc.pg.SetSchedState(schedKeyFiredGoals, string(b)); err != nil {
		log.Printf("[scheduler] save fired goals failed: %v", err)
	}
}
