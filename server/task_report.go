package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/cvecheck"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

var errTaskReportNoTask = errors.New("작업을 찾을 수 없습니다")

// buildTaskReport gathers what a task's report holds.
func (s *Server) buildTaskReport(r *http.Request, pg *db.DB, id int64) (*report.Task, error) {
	task, err := pg.GetTask(id)
	if err != nil {
		return nil, err
	}
	if task == nil {
		return nil, errTaskReportNoTask
	}
	out := &report.Task{ID: task.ID, Title: strings.TrimSpace(task.Name), Goal: strings.TrimSpace(task.Goal), Status: task.Status,
		StartedAt: task.CreatedAt, FinishedAt: task.CompletedAt, GeneratedAt: time.Now().UTC()}
	if out.Title == "" {
		out.Title = strings.TrimSpace(task.Description)
	}
	if task.FirstRunAt != nil {
		out.StartedAt = *task.FirstRunAt
	}
	found, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: strconv.FormatInt(id, 10)}, nil)
	if err != nil {
		return nil, err
	}
	ids := make([]int64, len(found))
	for i, f := range found {
		ids[i] = f.ID
	}
	retests, err := pg.LastRetestVerdicts(r.Context(), ids)
	if err != nil {
		return nil, err
	}
	out.SetFindings(found, retests)
	if assets := s.m.Assets(); assets != nil && task.CoverageEnabled {
		covered, err := assets.TaskCoverageWithSources(id)
		if err != nil {
			return nil, err
		}
		// Its count of tested ones is a rough guess, which a report should not state.
		out.Assets = covered.Denominator
	}
	groups, err := pg.ListCVEChecks(r.Context(), id, "")
	if err != nil {
		return nil, err
	}
	targets := make([]cvecheck.Progress, 0, len(groups))
	for _, checks := range groups {
		targets = append(targets, cvecheck.Compare(checks[0].Target, checks))
	}
	out.SetCVE(targets)
	return out, nil
}

func (s *Server) writeTaskReport(w http.ResponseWriter, r *http.Request, id int64, markdown bool) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	offset, ok := siemOffset(w, r)
	if !ok {
		return
	}
	out, err := s.buildTaskReport(r, pg, id)
	switch {
	case errors.Is(err, errTaskReportNoTask):
		writeErr(w, 404, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	case markdown:
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(out.Markdown(siemZone(offset))))
	default:
		writeJSON(w, 200, out)
	}
}

// taskReport serves a task's report: what the screen shows, or a Markdown
// document whose times are in the zone tz minutes east of UTC.
//
//	GET /api/tasks/{id}/report?format=md&tz=540
func (s *Server) taskReport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "작업 번호가 올바르지 않습니다")
		return
	}
	format := r.URL.Query().Get("format")
	if format != "" && format != "json" && format != "md" {
		writeErr(w, 400, "보고서 형식은 json 또는 md 로 골라 주세요")
		return
	}
	s.writeTaskReport(w, r, id, format == "md")
}

// getReport is the same document under its older address, which takes the
// active task when none is named.
//
//	GET /api/report?task=1
func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, errTaskReportNoTask.Error())
		return
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, 404, errTaskReportNoTask.Error())
		return
	}
	s.writeTaskReport(w, r, id, true)
}
