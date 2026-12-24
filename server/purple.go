package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

const maxPurpleRequestBytes = 256 << 10

func (s *Server) registerPurple(mux *http.ServeMux) {
	// The main Handler wraps these routes with requireAuth, like findings.
	s.registerPurpleExecutions(mux)
	s.registerSecuritySources(mux)
	s.registerSIEMAnomalyMutes(mux)
	s.registerPracticeBlocks(mux)
	s.registerSIEMTriage(mux)
	s.registerSIEMIncidents(mux)
	s.registerSIEMReports(mux)
	s.registerInvestigations(mux)
	mux.HandleFunc("GET /api/exploration/findings/{id}/defense", s.getFindingDefense)
	mux.HandleFunc("PUT /api/exploration/findings/{id}/defense", s.saveFindingDefense)
	mux.HandleFunc("PUT /api/exploration/findings/{id}/defense/schedule", s.putDefenseSchedule)
	mux.HandleFunc("POST /api/exploration/findings/{id}/defense/scenario/generate", s.generateFindingDefenseScenario)
	mux.HandleFunc("POST /api/exploration/findings/{id}/defense/validations", s.addFindingDefenseValidation)
	mux.HandleFunc("GET /api/purple/overview", s.purpleOverview)
}

func decodePurpleRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	return decodePurpleRequestLimit(w, r, target, maxPurpleRequestBytes)
}

func decodePurpleRequestLimit(w http.ResponseWriter, r *http.Request, target any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	err := decoder.Decode(target)
	if err == nil {
		var extra any
		if err = decoder.Decode(&extra); err == io.EOF {
			return true
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("요청 본문은 %d KiB 이하여야 합니다", limit/1024))
	} else {
		writeErr(w, http.StatusBadRequest, "올바른 JSON 객체와 필드를 입력해 주세요")
	}
	return false
}

func purpleFindingID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "올바른 취약점 ID를 입력해 주세요")
		return 0, false
	}
	return id, true
}

func writePurpleError(w http.ResponseWriter, err error) {
	code, msg := purpleErrorStatus(err)
	writeErr(w, code, msg)
}

// purpleErrorStatus is the status of a failure and the text the user reads.
func purpleErrorStatus(err error) (int, string) {
	var refused *purpleHTTPError
	switch {
	case errors.As(err, &refused):
		return refused.code, refused.msg
	case errors.Is(err, db.ErrDefenseExecutionNotFound):
		return http.StatusNotFound, "방어 검증 실행을 찾을 수 없습니다"
	case errors.Is(err, db.ErrFindingNotFound):
		return http.StatusNotFound, "취약점을 찾을 수 없습니다"
	case errors.Is(err, db.ErrTaskArchiveState):
		return http.StatusConflict, "보관 중인 작업의 방어 검증 정보는 변경할 수 없습니다"
	case errors.Is(err, db.ErrDefenseConflict):
		return http.StatusConflict, err.Error()
	case errors.Is(err, db.ErrDefenseVerdictKept):
		return http.StatusUnprocessableEntity, err.Error()
	case errors.Is(err, db.ErrDefenseInvalid):
		return http.StatusBadRequest, err.Error()
	default:
		log.Printf("[purple] database operation failed: %v", err)
		return http.StatusInternalServerError, "방어 검증 정보를 처리하지 못했습니다"
	}
}

func (s *Server) getFindingDefense(w http.ResponseWriter, r *http.Request) {
	id, ok := purpleFindingID(w, r)
	if !ok {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out, err := pg.GetFindingDefense(r.Context(), id)
	if err != nil {
		writePurpleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) saveFindingDefense(w http.ResponseWriter, r *http.Request) {
	id, ok := purpleFindingID(w, r)
	if !ok {
		return
	}
	var in db.DefensePlanInput
	if !decodePurpleRequest(w, r, &in) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out, err := pg.SaveDefensePlan(r.Context(), id, in)
	if err != nil {
		writePurpleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) addFindingDefenseValidation(w http.ResponseWriter, r *http.Request) {
	id, ok := purpleFindingID(w, r)
	if !ok {
		return
	}
	var in db.DefenseValidationInput
	if !decodePurpleRequest(w, r, &in) {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out, err := pg.AddDefenseValidation(r.Context(), id, in)
	if err != nil {
		writePurpleError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) purpleOverview(w http.ResponseWriter, r *http.Request) {
	page, limit := 1, 20
	for _, p := range []struct {
		name   string
		target *int
		max    int
	}{{"page", &page, 1000000}, {"limit", &limit, 100}} {
		if raw := r.URL.Query().Get(p.name); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > p.max {
				writeErr(w, http.StatusBadRequest, "페이지는 1~1000000, 표시 개수는 1~100 범위여야 합니다")
				return
			}
			*p.target = n
		}
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	out, err := pg.GetPurpleOverview(r.Context(), page, limit, normFilter(r.URL.Query().Get("filter")))
	if err != nil {
		writePurpleError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
