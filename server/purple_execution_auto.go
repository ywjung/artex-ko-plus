package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

const (
	defenseCollectTick = 20 * time.Second
	// Logs older than this may be gone. A connection that comes back, or an ARTEX
	// that is started again, within that time still gets every verdict.
	defenseCollectMaxAge = 6 * time.Hour
	maxDefenseBatch      = 100
)

// defenseCollecting holds the runs whose logs are being read, by hand or by itself:
// two at once would store the same verdict twice.
var defenseCollecting sync.Map

func lockDefenseRun(id int64) (unlock func(), err error) {
	if _, taken := defenseCollecting.LoadOrStore(id, true); taken {
		return nil, &purpleHTTPError{http.StatusTooManyRequests, "이 실행의 로그를 이미 조회하고 있습니다. 잠시 후 결과를 확인해 주세요"}
	}
	return func() { defenseCollecting.Delete(id) }, nil
}

// purpleHTTPError is a refusal with the status and the text the user reads.
type purpleHTTPError struct {
	code int
	msg  string
}

func (e *purpleHTTPError) Error() string { return e.msg }

// collectFinishedDefenseRuns reads the logs of defense runs that ended without anyone
// pressing the button, so a run always ends in a verdict.
func (s *Server) collectFinishedDefenseRuns(ctx context.Context) {
	tick := time.NewTicker(defenseCollectTick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.collectDueDefenseRuns(ctx)
			s.startScheduledDefenseRuns(ctx)
		}
	}
}

// errDefenseCredentials: the credentials cannot be read now, such as with a wrong key in
// the configuration. New ones make a new revision of the connection, so while the run
// still fits it, asking again can help.
var errDefenseCredentials error = &purpleHTTPError{http.StatusConflict, "저장된 보안 로그 인증 정보를 확인해 주세요"}

// collectDueDefenseRuns collects once for every run that is due. What failed is tried
// again later and later; how often and when is kept with the run, so it goes on after a
// restart, and the user reads there why it waits.
func (s *Server) collectDueDefenseRuns(ctx context.Context) {
	due, err := s.m.pg.DueDefenseExecutions(ctx, defenseCollectMaxAge, 0)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[purple] 자동 로그 조회 대상 확인 실패: %v", err)
		}
		return
	}
	silent := map[int64]bool{} // connections that did not answer in this pass
	for _, run := range due {
		if silent[run.SourceID] {
			continue
		}
		err := s.collectDueDefenseRun(ctx, run)
		if err == nil {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		code, reason := purpleErrorStatus(err)
		switch code {
		case http.StatusTooManyRequests:
			return // someone else is collecting; the next tick tries again
		case http.StatusBadGateway:
			// The connection may be down, or the logs of this one run may be too many or
			// too slow to read. Nobody can tell from here, so its other runs are not
			// charged with it: the next pass starts with one of them.
			silent[run.SourceID] = true
		}
		// A changed connection cannot start to fit the run again.
		stop := code == http.StatusConflict && !errors.Is(err, db.ErrTaskArchiveState) && !errors.Is(err, errDefenseCredentials)
		tries, saveErr := s.m.pg.DeferDefenseCollect(ctx, run.ID, reason, stop)
		if saveErr != nil && ctx.Err() == nil {
			log.Printf("[purple] 실행 #%d 자동 로그 조회 상태 저장 실패: %v", run.ID, saveErr)
		}
		log.Printf("[purple] 실행 #%d 자동 로그 조회 실패(%d번째, 다시 조회=%t): %v", run.ID, tries, !stop, err)
	}
}

// collectDueDefenseRun reads the logs of run unless someone has done so since it was listed.
func (s *Server) collectDueDefenseRun(ctx context.Context, run db.DueDefenseExecution) error {
	unlock, err := lockDefenseRun(run.ID)
	if err != nil {
		return err
	}
	defer unlock()
	due, err := s.m.pg.DueDefenseExecutions(ctx, defenseCollectMaxAge, run.ID)
	if err != nil || len(due) == 0 {
		return err
	}
	_, err = s.readDefenseEvidence(ctx, s.m.pg, run.FindingID, run.ID, s.m.pg.SaveDefenseRereading)
	return err
}

// defenseCollection says what becomes of the logs of e, for the user to read.
func defenseCollection(e *db.DefenseExecution, now time.Time) *db.DefenseCollection {
	if e.SourceKind == "file" || e.Retest == nil || e.Retest.Status != "completed" || e.Retest.FinishedAt == nil {
		return nil
	}
	settled := e.Retest.FinishedAt.Add(db.DefenseSettleTime)
	if len(e.Assessments) > 0 && !e.Assessments[0].Evidence.CollectedAt.Before(settled) {
		return nil // newest first: the verdict is final
	}
	out := &db.DefenseCollection{State: "waiting", Next: settled, Tries: e.CollectTries, Error: e.CollectError, Provisional: len(e.Assessments) > 0}
	if e.CollectTries > 0 {
		out.State = "retrying"
	}
	if e.CollectNext != nil && e.CollectNext.After(settled) {
		out.Next = *e.CollectNext
	}
	if out.Next.Before(now) {
		out.Next = now // another run of a connection that does not answer went first
	}
	if end := e.Retest.FinishedAt.Add(defenseCollectMaxAge); now.After(end) || out.Next.After(end) {
		out.State = "expired"
	}
	if e.CollectStopped {
		out.State = "stopped"
	}
	return out
}

// startDefenseExecutions verifies several findings against one log connection. They run
// one at a time, like batch retests. A finding without a plan gets one from the
// suggested hypothesis, which only says what the run is meant to observe.
func (s *Server) startDefenseExecutions(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IDs      []int64 `json:"ids"`
		SourceID int64   `json:"source_id,string"`
	}
	if !decodePurpleRequest(w, r, &in) {
		return
	}
	if len(in.IDs) == 0 || len(in.IDs) > maxDefenseBatch {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("검증할 취약점을 1건 이상 %d건 이하로 고르세요", maxDefenseBatch))
		return
	}
	pg := s.pg(w)
	if pg == nil || !s.retesterReady(w, pg) {
		return
	}
	if err := verifiableSource(r.Context(), pg, in.SourceID); err != nil {
		writePurpleError(w, err)
		return
	}
	var started, running, missing int
	seen := map[int64]bool{}
	for _, id := range in.IDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		created, err := s.queueDefenseExecution(r.Context(), pg, id, in.SourceID)
		switch {
		case errors.Is(err, db.ErrFindingNotFound):
			missing++
		case errors.Is(err, db.ErrDefenseConflict), errors.Is(err, db.ErrTaskArchiveState):
			running++
		case err != nil:
			log.Printf("[purple] 일괄 검증이 취약점 #%d 에서 멈춤: %v", id, err)
			writeErr(w, http.StatusInternalServerError, fmt.Sprintf("%d건을 시작한 뒤 취약점 #%d에서 멈췄습니다", started, id))
			return
		case created:
			started++
		default:
			running++
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"started": started, "skipped": running, "missing": missing})
}

// verifiableSource refuses a log connection a run cannot be judged with.
func verifiableSource(ctx context.Context, pg *db.DB, id int64) error {
	source, err := pg.GetSecuritySource(ctx, id)
	if errors.Is(err, db.ErrSecuritySourceNotFound) || err == nil && (!source.Enabled || !securitysource.SupportsVerification(source.Config)) {
		return &purpleHTTPError{http.StatusBadRequest, "켜져 있고 감사 로그와 경보를 모두 읽는 로그 연결을 고르세요"}
	}
	return err
}

func (s *Server) queueDefenseExecution(ctx context.Context, pg *db.DB, findingID, sourceID int64) (bool, error) {
	state, err := pg.GetFindingDefense(ctx, findingID)
	if err != nil {
		return false, err
	}
	if state.Plan == nil {
		state, err = pg.SaveDefensePlan(ctx, findingID, db.DefensePlanInput{Hypothesis: state.SuggestedHypothesis, RuleFormat: "query"})
		if err != nil {
			return false, err
		}
	}
	retest, conv, _, created, err := pg.CreateFindingRetestWithDefense(ctx, findingID, "", db.DefenseExecutionInput{
		SourceKind: "splunk", SourceID: sourceID, PlanRevision: state.Plan.Revision,
		ExpectedEvidenceVersion: &state.EvidenceVersion, ExpectedSourceFingerprint: state.SourceFingerprint,
	})
	if err != nil || !created {
		return false, err
	}
	s.queueFindingRetest(retest, conv)
	return true, nil
}

// putDefenseSchedule sets how often a finding is verified by itself; 0 days stops it.
//
//	PUT /api/exploration/findings/{id}/defense/schedule {"every_days":30,"source_id":"1"}
func (s *Server) putDefenseSchedule(w http.ResponseWriter, r *http.Request) {
	id, ok := purpleFindingID(w, r)
	if !ok {
		return
	}
	var in struct {
		EveryDays int   `json:"every_days"`
		SourceID  int64 `json:"source_id,string"`
	}
	if !decodePurpleRequest(w, r, &in) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if in.EveryDays != 0 {
		if err := verifiableSource(r.Context(), pg, in.SourceID); err != nil {
			writePurpleError(w, err)
			return
		}
	}
	if err := pg.SetDefenseSchedule(r.Context(), id, in.SourceID, in.EveryDays); err != nil {
		writePurpleError(w, err)
		return
	}
	out, err := pg.GetFindingDefense(r.Context(), id)
	if err != nil {
		writePurpleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// How long a scheduled run that could not be started waits: for something that passes by
// itself, and for something a person has to change.
const (
	defenseScheduleBusy  = time.Hour
	defenseScheduleBlock = 24 * time.Hour
)

// startScheduledDefenseRuns starts the runs whose time has come. They wait their turn
// behind the retests that were asked for, one at a time.
func (s *Server) startScheduledDefenseRuns(ctx context.Context) {
	pg := s.m.pg
	due, err := pg.DueDefenseSchedules(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[purple] 정기 방어 검증 대상 확인 실패: %v", err)
		}
		return
	}
	if len(due) == 0 {
		return
	}
	_, notReady := s.retesterReadyErr(pg)
	for _, run := range due {
		reason, retry := "", defenseScheduleBusy
		if notReady != nil {
			reason = notReady.Error()
		} else if err := verifiableSource(ctx, pg, run.SourceID); err != nil {
			_, reason = purpleErrorStatus(err)
			retry = defenseScheduleBlock
		} else if started, err := s.queueDefenseExecution(ctx, pg, run.FindingID, run.SourceID); errors.Is(err, db.ErrDefenseConflict) || err == nil && !started {
			reason = "이 취약점의 다른 재검증이 진행 중이거나, 시작하는 사이 증거가 바뀌었습니다"
		} else if err != nil {
			_, reason = purpleErrorStatus(err)
		}
		if ctx.Err() != nil {
			return
		}
		if err := pg.AdvanceDefenseSchedule(ctx, run.FindingID, reason, retry); err != nil {
			log.Printf("[purple] 취약점 #%d 정기 방어 검증 일정 저장 실패: %v", run.FindingID, err)
		}
		if reason != "" {
			log.Printf("[purple] 취약점 #%d 정기 방어 검증을 시작하지 못해 %s 뒤 다시 합니다: %s", run.FindingID, retry, reason)
		}
	}
}
