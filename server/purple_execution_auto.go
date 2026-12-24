package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

const (
	defenseCollectTick = 20 * time.Second
	// The observation window closes 60 s after the run. A detector that runs once a
	// minute and the log shipper need a little longer: asking earlier would record a
	// detection that is merely late as a miss.
	defenseCollectDelay = 3 * time.Minute
	// Runs older than this were left alone by the user; their logs may be gone.
	defenseCollectMaxAge = 6 * time.Hour
	defenseCollectTries  = 3
	maxDefenseBatch      = 100
)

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
	tries := map[int64]int{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.collectDueDefenseRuns(ctx, tries)
		}
	}
}

// collectDueDefenseRuns collects once for every run that is due. tries counts the
// failures of each run, so a source that stays unreachable is not asked forever; the
// button remains and shows why it fails.
func (s *Server) collectDueDefenseRuns(ctx context.Context, tries map[int64]int) {
	due, err := s.m.pg.DueDefenseExecutions(ctx, defenseCollectDelay, defenseCollectMaxAge)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[purple] 자동 로그 조회 대상 확인 실패: %v", err)
		}
		return
	}
	for _, run := range due {
		if tries[run.ID] >= defenseCollectTries {
			continue
		}
		if _, err := s.collectDefenseEvidence(ctx, s.m.pg, run.FindingID, run.ID); err != nil {
			if ctx.Err() != nil {
				return
			}
			var refused *purpleHTTPError
			if errors.As(err, &refused) && refused.code == http.StatusTooManyRequests {
				return // someone else is collecting; the next tick tries again
			}
			tries[run.ID]++
			if refused != nil && refused.code == http.StatusConflict || errors.Is(err, db.ErrDefenseConflict) {
				tries[run.ID] = defenseCollectTries // the source changed: trying again cannot help
			}
			log.Printf("[purple] 실행 #%d 자동 로그 조회 실패(%d/%d): %v", run.ID, tries[run.ID], defenseCollectTries, err)
		}
	}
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
	source, err := pg.GetSecuritySource(r.Context(), in.SourceID)
	if errors.Is(err, db.ErrSecuritySourceNotFound) || err == nil && (!source.Enabled || !securitysource.SupportsVerification(source.Config)) {
		writeErr(w, http.StatusBadRequest, "켜져 있고 감사 로그와 경보를 모두 읽는 로그 연결을 고르세요")
		return
	}
	if err != nil {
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
		created, err := s.queueDefenseExecution(r.Context(), pg, id, source.ID)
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
