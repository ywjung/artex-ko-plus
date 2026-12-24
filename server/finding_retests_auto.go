package server

import (
	"log"
)

// onTaskTerminal fires (in its own goroutine) once a task reaches a terminal
// status. When auto-retest is on it rechecks the task's pending findings, so a
// finished diagnosis does not leave every finding unverified (and a wrongly
// reported one — its own evidence contradicting it — is caught instead of sitting
// as 처리 대기). Default off, because it starts one retest agent per pending
// finding and that costs model time.
func (s *Server) onTaskTerminal(taskID int64) {
	if taskID <= 0 || s.m == nil || !s.m.AutoRetestOnDone() {
		return
	}
	s.autoRetestPendingFindings(taskID)
}

// autoRetestPendingFindings retests a finished task's pending findings one at a
// time (sequentially, so cost scales with findings, not agents in flight). It
// stops early if the server is shutting down or the retester becomes unavailable,
// and skips any finding whose retest already exists (CreateFindingRetest dedupes).
func (s *Server) autoRetestPendingFindings(taskID int64) {
	pg := s.m.pg
	if pg == nil {
		return
	}
	ids, err := pg.PendingFindingIDsForTask(taskID)
	if err != nil {
		log.Printf("[auto-retest] task %d 취약점 목록 조회 실패: %v", taskID, err)
		return
	}
	if len(ids) == 0 {
		return
	}
	if code, err := s.retesterReadyErr(pg); err != nil {
		log.Printf("[auto-retest] task %d 재검증기를 쓸 수 없어 건너뜀 (%d): %v", taskID, code, err)
		return
	}
	log.Printf("[auto-retest] task %d 완료 → 처리 대기 취약점 %d건 재검증 시작", taskID, len(ids))
	for _, id := range ids {
		if s.ctx.Err() != nil {
			return // server stopping
		}
		if _, err := s.retesterReadyErr(pg); err != nil {
			log.Printf("[auto-retest] task %d 재검증기 상태가 바뀌어 중단: %v", taskID, err)
			return
		}
		retest, conv, created, err := pg.CreateFindingRetest(s.ctx, id, "진단 작업 완료 후 자동 재검증")
		if err != nil {
			log.Printf("[auto-retest] 취약점 #%d 재검증 생성 실패: %v", id, err)
			continue
		}
		if !created {
			continue // already has a pending/running retest
		}
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		// Block until this retest finishes before starting the next, so the whole
		// batch never runs more than one retest agent at once.
		s.runConversationSync(conv, retest.InitialMessage(), busyKey, taskID)
	}
}
