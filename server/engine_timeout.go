package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// 任务级超时协调器(见 docs/任务级超时与收尾设计.md §4/§8.5)。
// 绝对墙钟:每个带 timeout 的任务一个定时 goroutine,到点驱动有序收尾时序:
//   ① settling → ② worker 停领新意图 / ③ planner 丢弃普通 notify
//   ④ 等在跑 worker drain(受 grace) → ⑤ 终局一轮 planner 判定 → ⑥ 定终态(带守卫)

const (
	settleDrainGrace     = 90 * time.Second // 等在跑 worker 优雅收尾的上限;超过则硬 cancel
	deadlinePollInterval = 2 * time.Second  // deadline 未盖章/LLM 未就绪时的轮询间隔
	deadlineMaxSleep     = 30 * time.Second // 单次最长睡眠(便于周期复查终态)
)

// ---------- settling 状态 ----------

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}

// markSettling flips settling on; returns true only for the first caller.
func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

// ---------- 在跑计数(worker.Execute + planner.Plan),用于 drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier. The delete handler can therefore wait for
// inflight==0 without a check-then-start race recreating files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	deadlineAt := t.lifecycleSnapshot().DeadlineAt
	if deadlineAt > 0 {
		e.deadline.Store(t.ID, deadlineAt)
		return deadlineAt
	}
	return 0
}

// resetDeadline clears only the per-run timeout state after PostgreSQL has
// atomically committed done/failed/timeout -> running and cleared deadline_at. The
// configured TimeoutSeconds remains on Task, so the next real Planner/Worker run
// stamps a fresh full budget. The coordinator of the finished run may still be
// asleep or settling: with coordStarted gone it is no longer on duty and leaves.
func (e *Engine) resetDeadline(taskID string) {
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
}

// stampFirstRun records first_run_at, the verification id and, for a task with a
// timeout, deadline_at on the FIRST real run (LLM ready), once per process. Nothing runs
// once the app ends, and the time that keepAdded gave stays whole for the next start.
func (e *Engine) stampFirstRun(ctx context.Context, t *Task) {
	e.stampMu.Lock()
	defer e.stampMu.Unlock()
	if ctx.Err() != nil {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s first_run 기록 실패: %v", t.ID, err)
		e.stamped.Delete(t.ID) // 允许下次重试
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s 첫 실행, 마감 %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final, WrapUp: wrapUpTime(t.TimeoutSeconds)})
}

// ---------- the time of one intent ----------

const (
	// maxWait is how long an intent of a task that goes through every test waits before
	// it goes ahead of more urgent ones.
	maxWait = 10 * time.Minute
	// minShare is the least time that is worth giving to an intent.
	minShare = 8 * time.Minute
)

// wrapUpTime is what is kept of a task's time for its workers to write down what they
// found. The grace after the deadline alone was not enough: a local model took longer for
// one answer, and what the workers had found was lost.
func wrapUpTime(timeoutSeconds int) time.Duration {
	return min(time.Duration(timeoutSeconds)*time.Second/12, 5*time.Minute)
}

// testTimeLeft is the time until the wrap-up. limited is false for a task without a deadline.
func (e *Engine) testTimeLeft(t *Task) (left time.Duration, limited bool) {
	deadline := e.taskDeadline(t)
	if deadline <= 0 {
		return 0, false
	}
	return time.Until(time.Unix(deadline, 0)) - wrapUpTime(t.TimeoutSeconds), true
}

// fairShare is how long each intent may take for all of them to get their turn. 0 = no
// limit, for nobody waits.
func fairShare(left time.Duration, workers, intents int) time.Duration {
	if intents <= workers {
		return 0
	}
	return max(left*time.Duration(workers)/time.Duration(intents), minShare)
}

// intentShare is the share of an intent that was just claimed. Only a task that is to go
// through every test divides its time; elsewhere one intent may lead to the goal.
func (e *Engine) intentShare(t *Task, workers int) time.Duration {
	left, limited := e.testTimeLeft(t)
	if !limited || !t.CoverTests {
		return 0
	}
	open, err := t.Store.CountOpenIntents()
	if err != nil {
		return 0
	}
	running, err := t.Store.CountRunningIntents()
	if err != nil {
		return 0
	}
	return fairShare(left, workers, open+running)
}

// workerClockCtx is clockCtx for a worker, with the share of its intent.
func (e *Engine) workerClockCtx(base context.Context, t *Task) context.Context {
	deadline := e.taskDeadline(t)
	if deadline <= 0 {
		return base
	}
	return agent.WithTaskClock(base, agent.TaskClock{
		DeadlineUnix: deadline, WrapUp: wrapUpTime(t.TimeoutSeconds), Share: e.intentShare(t, e.m.Workers()),
	})
}

// ---------- 协调器 ----------

// deadlineRun marks one coordinator's time on duty for a task. (Not empty: two empty
// ones could share an address.)
type deadlineRun struct{ _ byte }

func (e *Engine) onDeadlineDuty(taskID string, run *deadlineRun) bool {
	current, _ := e.coordStarted.Load(taskID)
	return current == run
}

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.TimeoutSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	run := new(deadlineRun)
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, run); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) { e.deadlineCoordinator(loopCtx, t, run) })
}

// renewTime gives a task that has not ended its whole time anew, from when it runs next, as
// one that is taken up again gets it. What was added to it is done then.
func (e *Engine) renewTime(t *Task) error {
	e.stampMu.Lock()
	defer e.stampMu.Unlock()
	if err := e.m.ClearTaskDeadline(t.ID); err != nil {
		return fmt.Errorf("새 시간을 주지 못했습니다: %w", err)
	}
	e.resetDeadline(t.ID)
	return nil
}

// keepAdded renews the time of a task when the app ends. Only this process knows what was
// added in the time for writing down: the next one would end the task without it.
func (e *Engine) keepAdded(t *Task, run *deadlineRun) {
	if isTerminalStatus(e.m.TaskStatus(t.ID)) || !e.onDeadlineDuty(t.ID, run) || !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)
	if e.addedLeft(t, e.addedCount(t.ID)) {
		if err := e.renewTime(t); err != nil {
			log.Printf("[deadline] task %s %v", t.ID, err)
		}
	}
}

// deadlineCoordinator waits until the task's absolute deadline, then runs the settle
// sequence. Absolute wall-clock: it keeps counting through pauses.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task, run *deadlineRun) {
	defer func() {
		if ctx.Err() != nil {
			e.keepAdded(t, run)
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) || !e.onDeadlineDuty(t.ID, run) {
			return // already finished (goals met / failed) or taken up again since
		}
		dl := e.taskDeadline(t)
		if dl <= 0 {
			if sleepCtx(ctx, deadlinePollInterval) { // not yet stamped (task hasn't really run)
				return
			}
			continue
		}
		if remaining := time.Until(time.Unix(dl, 0)); remaining > 0 {
			nap := remaining
			if nap > deadlineMaxSleep {
				nap = deadlineMaxSleep
			}
			if sleepCtx(ctx, nap) {
				return
			}
			continue
		}
		e.settleTask(ctx, t, run)
		return
	}
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task, run *deadlineRun) {
	if !e.onDeadlineDuty(t.ID, run) || !e.markSettling(t.ID) {
		return
	}
	log.Printf("[deadline] task %s 시간 초과 상한 도달, 마무리 단계 진입", t.ID)
	added := e.addedCount(t.ID)

	// ④ 等在跑 worker/planner drain(在跑 run 因夹逼的 MaxDuration 自行进收尾);
	// 超过 grace 仍未清空 → 硬 cancel 该任务 exec ctx(settling-aware 分支正确归类)。
	hardStop := time.Now().Add(e.drainGrace)
	for {
		if !e.onDeadlineDuty(t.ID, run) {
			return // finished on its own and taken up again: not ours to end any more
		}
		if e.inflightCount(t.ID) <= 0 {
			break
		}
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain 시간 초과(%s), 실행 중인 run 강제 취소", t.ID, e.drainGrace)
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second) // 给 worker 分支一点时间落库/归类
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			if e.addedLeft(t, added) {
				break // only this process knows that it came too late: it gets its time now
			}
			return // 引擎整体关停
		}
	}

	if isTerminalStatus(e.m.TaskStatus(t.ID)) || !e.onDeadlineDuty(t.ID, run) {
		return // the goals were met while the workers were writing
	}

	// ⑤ 终局一轮 planner(任务超时词,最后目标判定,不产新意图)。
	met := goalsMet(t) || e.runFinalPlannerRound(ctx, t)
	if !met && ctx.Err() != nil && !e.addedLeft(t, added) {
		return // the app ends, and nobody has judged the goals. The next start does
	}

	// ⑥ 定终态(带守卫):met → done(completed);否则 timeout。若常规路径已先落 done,
	// 守卫(SetTaskStatusGuarded)会拒绝覆盖,保留 completed 语义。
	status := "timeout"
	if met {
		status = "done"
	}
	var won bool
	for tries := 0; ; tries++ {
		if !e.onDeadlineDuty(t.ID, run) || !e.beginTaskOperation(t.ID) {
			return
		}
		var err error
		if e.IsPaused(t.ID) && e.addedLeft(t, added) {
			// It goes on with what was added once the user resumes it. That may be just now, when
			// this run still seemed to be there to watch the new deadline.
			if err = e.renewTime(t); err == nil {
				e.startDeadlineCoordinator(ctx, t)
				e.decInflight(t.ID)
				return
			}
		} else if won, err = e.m.SetTaskStatusGuarded(t.ID, status); err == nil {
			defer e.decInflight(t.ID)
			break
		}
		e.decInflight(t.ID)
		if tries == 0 {
			log.Printf("[deadline] task %s 종료 상태 저장 실패, 저장될 때까지 다시 시도합니다: %v", t.ID, err)
		}
		if sleepCtx(ctx, deadlinePollInterval) {
			return // the next start ends it
		}
	}
	switch {
	case won:
		log.Printf("[deadline] task %s 마무리 완료, 종료 상태=%s", t.ID, status)
		e.goOn(t, added)
	default:
		log.Printf("[deadline] task %s 마무리 시점에 이미 종료 상태라 기존 상태 유지", t.ID)
	}
}

// goalsMet says that the task has goals and that none is left to judge.
func goalsMet(t *Task) bool {
	goals, err := t.Store.ListByKind(db.KindGoal, 1)
	if err != nil || len(goals) == 0 {
		return false
	}
	open, err := t.Store.HasOpenGoal()
	return err == nil && !open
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
// timeoutFinalRoundSummaryFmt 는 작업 시간 초과 시 마지막 계획 라운드의 표시 전용
// 활동 요약이다(node_id 없음·전사에만 노출·되먹임 경로 미접촉). [[G132]]
const timeoutFinalRoundSummaryFmt = "작업 시간 초과 마무리·최종 판정(%d차)"

func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task) (met bool) {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	for planner == nil {
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	// 独立 ctx(不挂 execCancel,避免 pause/硬 cancel 打断这最后一轮),带 Final 注入任务超时词。
	t.refreshDiagnosticScope()
	fctx := e.clockCtx(ctx, t, true)
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf(timeoutFinalRoundSummaryFmt, e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	// Neither a pause nor the deadline cancels this round, so an approval nobody
	// answers would keep the task from ever ending.
	fctx = intercept.WithoutApproval(withTaskRules(fctx, t, "planner", emit))
	met, reason, err := planner.Plan(fctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s 최종 계획 수립 오류: %v", t.ID, err)
	} else if met {
		log.Printf("[deadline] task %s 최종 판정 목표 달성: %s", t.ID, reason)
	}
	return met
}
