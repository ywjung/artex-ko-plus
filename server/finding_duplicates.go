package server

import (
	"net/http"
	"slices"
)

// findingDuplicates serves the duplicate suggestions of one task (?task_id=) or of all.
func (s *Server) findingDuplicates(w http.ResponseWriter, r *http.Request) {
	groups, err := s.m.pg.DuplicateGroups(r.Context(), int64(atoiDefault(r.URL.Query().Get("task_id"), 0)))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"groups": groups})
}

// markFindingsDistinct keeps the given findings from being suggested as duplicates of
// each other again.
func (s *Server) markFindingsDistinct(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []int64 `json:"ids"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	slices.Sort(req.IDs)
	if req.IDs = slices.Compact(req.IDs); len(req.IDs) < 2 || len(req.IDs) > 200 {
		writeErr(w, 400, "서로 다른 취약점을 2건 이상 200건 이하로 보내세요")
		return
	}
	if err := s.m.pg.MarkFindingsDistinct(r.Context(), req.IDs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
