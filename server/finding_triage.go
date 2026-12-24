package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
)

// writeTriageErr tells a decision that was refused from one that could not be kept.
func writeTriageErr(w http.ResponseWriter, err error) {
	for _, refused := range []error{db.ErrAcceptReason, db.ErrAcceptUntil, db.ErrReasonLong, db.ErrDueStatus} {
		if errors.Is(err, refused) {
			writeErr(w, 400, err.Error())
			return
		}
	}
	writeErr(w, 500, err.Error())
}

// findingChanges serves a finding's history, the newest change first.
//
//	GET /api/exploration/findings/{id}/changes
func (s *Server) findingChanges(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	changes, err := s.m.pg.FindingChanges(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"changes": changes})
}

func (s *Server) findingDuePolicy() db.FindingDuePolicy {
	policy, err := s.m.pg.FindingDuePolicy()
	if err != nil {
		log.Printf("[finding] 조치 기한 설정을 읽지 못해 기본값을 보여 줍니다: %v", err)
	}
	return policy
}

const findingFollowUpTick = time.Minute

// followUpFindings acts on the dates kept with findings as they pass.
func (s *Server) followUpFindings(ctx context.Context) {
	tick := time.NewTicker(findingFollowUpTick)
	defer tick.Stop()
	for {
		reopened, overdue, err := s.m.pg.SweepFindingDeadlines(ctx)
		if err != nil && ctx.Err() == nil {
			log.Printf("[finding] 기한 확인 실패: %v", err)
		}
		if reopened > 0 || overdue > 0 {
			log.Printf("[finding] 위험 수용 기한이 지나 다시 연 취약점 %d건, 조치 기한이 지난 취약점 %d건", reopened, overdue)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
