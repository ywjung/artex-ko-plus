package server

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const maxRetestBatch = 100

// startFindingRetests starts a retest of every given finding. They wait in line and run
// one at a time: each sends requests to a real target and takes the same model.
func (s *Server) startFindingRetests(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		IDs   []int64 `json:"ids"`
		Notes string  `json:"notes"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > maxRetestBatch {
		writeErr(w, 400, fmt.Sprintf("재검증할 취약점을 1건 이상 %d건 이하로 고르세요", maxRetestBatch))
		return
	}
	req.Notes = strings.TrimSpace(req.Notes)
	if utf8.RuneCountInString(req.Notes) > 4000 {
		writeErr(w, 400, errFindingRetestNotesTooLong)
		return
	}
	if !s.retesterReady(w, pg) {
		return
	}
	var started, running, missing int
	seen := map[int64]bool{}
	for _, id := range req.IDs {
		if seen[id] {
			continue
		}
		seen[id] = true
		retest, conv, created, err := pg.CreateFindingRetest(r.Context(), id, req.Notes)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			missing++
		case err != nil:
			writeErr(w, 500, fmt.Sprintf("%d건을 시작한 뒤 멈췄습니다: %v", started, err))
			return
		case created:
			s.queueFindingRetest(retest, conv)
			started++
		default:
			running++
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"started": started, "already_running": running, "missing": missing})
}

// queueFindingRetest runs a retest after the ones queued before it. A waiting retest can
// be stopped like a running one: it ends at once and those behind it keep their turn.
func (s *Server) queueFindingRetest(retest *db.FindingRetest, conv *db.Conversation) {
	busyKey := s.convBusyKey(conv.ID)
	done := make(chan struct{})
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	before := s.retestTail
	s.retestTail = done
	s.chatMu.Unlock()
	if before == nil {
		free := make(chan struct{})
		close(free)
		before = free
	}
	ctx, cancel := s.conversationRunContext(conv.ID, busyKey)
	go func() {
		defer close(done)
		select {
		case <-before:
		case <-ctx.Done():
		}
		s.runConversationTurn(ctx, cancel, conv, retest.InitialMessage(), busyKey)
		<-before
	}()
}

// addLastRetests puts the result of the last finished retest on each row of a list.
func (s *Server) addLastRetests(r *http.Request, rows []FindingDTO) error {
	ids := make([]int64, 0, len(rows))
	for _, row := range rows {
		if id, err := strconv.ParseInt(row.FindingID, 10, 64); err == nil {
			ids = append(ids, id)
		}
	}
	last, err := s.m.pg.LastFindingRetests(r.Context(), ids)
	if err != nil {
		return err
	}
	for i := range rows {
		if id, err := strconv.ParseInt(rows[i].FindingID, 10, 64); err == nil {
			rows[i].LastRetest = last[id]
		}
	}
	return nil
}
