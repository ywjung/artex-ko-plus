package server

import (
	"net/http"
	"strconv"
)

// taskComparison compares the findings of a diagnosis with an earlier one of the same
// target: the one given by ?base=, or the newest.
func (s *Server) taskComparison(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "작업 번호가 올바르지 않습니다")
		return
	}
	var base int64
	if raw := r.URL.Query().Get("base"); raw != "" {
		var err error
		if base, err = strconv.ParseInt(raw, 10, 64); err != nil || base <= 0 {
			writeErr(w, 400, "비교할 작업 번호가 올바르지 않습니다")
			return
		}
	}
	out, err := s.m.pg.CompareTaskFindings(r.Context(), id, base)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if base > 0 && out.Base == nil {
		writeErr(w, 404, "같은 대상을 먼저 진단한 작업이 아닙니다")
		return
	}
	writeJSON(w, 200, out)
}
