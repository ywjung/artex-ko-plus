package server

import (
	"context"
	"encoding/csv"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

// siemSource loads an enabled OpenSearch connection with saved credentials
// for the in-app SIEM screens, writing the error response when it cannot.
func (s *Server) siemSource(w http.ResponseWriter, r *http.Request) (securitysource.Config, securitysource.Credentials, bool) {
	id, ok := pathInt(r, "sourceID")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "연결 ID를 확인해 주세요")
		return securitysource.Config{}, securitysource.Credentials{}, false
	}
	pg := s.pg(w)
	if pg == nil {
		return securitysource.Config{}, securitysource.Credentials{}, false
	}
	source, err := pg.GetSecuritySource(r.Context(), id)
	if err != nil {
		sourceError(w, err)
		return securitysource.Config{}, securitysource.Credentials{}, false
	}
	if !securitysource.IsOpenSearch(source.Config) {
		writeErr(w, http.StatusBadRequest, "SIEM 개요는 OpenSearch 연결에서만 볼 수 있습니다")
		return securitysource.Config{}, securitysource.Credentials{}, false
	}
	if !source.Enabled || !source.CredentialSet {
		writeErr(w, http.StatusConflict, "사용 중이고 인증 정보가 저장된 연결만 볼 수 있습니다. 로그 연결에서 확인해 주세요")
		return securitysource.Config{}, securitysource.Credentials{}, false
	}
	auth, err := s.securitySourceCredentials(source)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return securitysource.Config{}, securitysource.Credentials{}, false
	}
	return source.Config, auth, true
}

// siemOffset reads tz, the viewer's UTC offset in minutes east.
func siemOffset(w http.ResponseWriter, r *http.Request) (int, bool) {
	tz := r.URL.Query().Get("tz")
	if tz == "" {
		return 0, true
	}
	offset, err := strconv.Atoi(tz)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "시간대 오프셋을 확인해 주세요")
		return 0, false
	}
	return offset, true
}

// siemRuns reads ARTEX's own defense verification runs for a SIEM view, so
// that its requests are told apart from anyone else's that carry the header.
func (s *Server) siemRuns(ctx context.Context) securitysource.VerificationRuns {
	pg := s.m.pg
	if pg == nil {
		return nil
	}
	return func(start, end time.Time) ([]securitysource.VerificationRun, error) {
		// One more than the view uses, so it can say the list was cut.
		found, err := pg.SIEMVerificationRuns(ctx, start, end, securitysource.VerificationRunsMax+1)
		if err != nil {
			return nil, err
		}
		runs := make([]securitysource.VerificationRun, len(found))
		for i, run := range found {
			runs[i] = securitysource.VerificationRun{ID: run.ID, Start: run.Start, End: run.End}
		}
		return runs, nil
	}
}

func writeSIEM(w http.ResponseWriter, out any, err error) {
	if err != nil {
		if errors.Is(err, securitysource.ErrInvalid) {
			writeErr(w, http.StatusBadRequest, err.Error())
		} else {
			writeErr(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, out)
}

// securitySourceOverview serves the in-app SIEM overview of one enabled
// OpenSearch connection: read-only aggregations over its saved streams.
//
//	GET /api/purple/sources/{sourceID}/overview?range=24h&tz=540&index=practice-juice-shop-*
//
// range is 1h, 24h, 7d or 30d; tz is the viewer's UTC offset in minutes east;
// index, when given, must be one of the connection's saved stream indexes.
func (s *Server) securitySourceOverview(w http.ResponseWriter, r *http.Request) {
	offset, ok := siemOffset(w, r)
	if !ok {
		return
	}
	config, auth, ok := s.siemSource(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	out, err := securitysource.OpenSearchOverview(ctx, config, auth, securitysource.OverviewRequest{Range: query.Get("range"),
		Index: query.Get("index"), OffsetMinutes: offset, Runs: s.siemRuns(ctx)})
	writeSIEM(w, out, err)
}

// securitySourceTrace serves the overview's drill-down: the audit log
// requests matching exact values, with their breakdown.
//
//	GET /api/purple/sources/{sourceID}/trace?range=24h&tz=540&from=2026-12-21T03:30:00Z&to=2026-12-21T04:00:00Z&source_ip=10.0.0.7&status=auth
//
// from and to (RFC 3339) narrow the range; source_ip, user_agent and path are
// exact values; status is 4xx, 5xx or auth (401 and 403); origin is artex
// (ARTEX's own verification requests), unverified (a verification ID ARTEX
// did not issue) or other (all but ARTEX's own). All are optional.
func (s *Server) securitySourceTrace(w http.ResponseWriter, r *http.Request) {
	req, ok := siemTraceRequest(w, r)
	if !ok {
		return
	}
	config, auth, ok := s.siemSource(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	req.Runs = s.siemRuns(ctx)
	out, err := securitysource.OpenSearchTrace(ctx, config, auth, req)
	writeSIEM(w, out, err)
}

// siemTraceRequest reads a trace's parameters, as documented above.
func siemTraceRequest(w http.ResponseWriter, r *http.Request) (securitysource.TraceRequest, bool) {
	offset, ok := siemOffset(w, r)
	if !ok {
		return securitysource.TraceRequest{}, false
	}
	query := r.URL.Query()
	req := securitysource.TraceRequest{Range: query.Get("range"), Index: query.Get("index"), OffsetMinutes: offset,
		TraceFilter: securitysource.TraceFilter{SourceIP: query.Get("source_ip"), UserAgent: query.Get("user_agent"),
			Path: query.Get("path"), Status: query.Get("status"), Origin: query.Get("origin")}}
	for _, p := range []struct {
		name string
		dst  *time.Time
	}{{"from", &req.From}, {"to", &req.To}} {
		if v := query.Get(p.name); v != "" {
			at, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeErr(w, http.StatusBadRequest, "추적 구간의 시각 형식을 확인해 주세요")
				return securitysource.TraceRequest{}, false
			}
			*p.dst = at
		}
	}
	return req, true
}

// siemTraceExport is a trace's JSON download: what was asked, what was found
// and the requests.
type siemTraceExport struct {
	ExportedAt time.Time                      `json:"exported_at"`
	SourceID   int64                          `json:"source_id"`
	Range      string                         `json:"range"`
	Start      time.Time                      `json:"start"`
	End        time.Time                      `json:"end"`
	Index      string                         `json:"index,omitempty"`
	Filter     securitysource.TraceFilter     `json:"filter"`
	Streams    []string                       `json:"streams"`
	Total      int                            `json:"total"`
	Exported   int                            `json:"exported"`
	Truncated  bool                           `json:"truncated"` // more requests matched than were listed
	Warnings   []string                       `json:"warnings"`
	Events     []securitysource.OverviewEvent `json:"events"`
}

var siemTraceCSVHeader = []string{"time", "index", "method", "path", "query", "status", "source_ip", "user_agent", "action", "run", "origin"}

// csvCell keeps a spreadsheet from reading a logged value as a formula: the
// values come from requests anyone can send.
func csvCell(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}

// securitySourceTraceExport downloads a trace's requests, newest first, up
// to securitysource.TraceExportEvents.
//
//	GET /api/purple/sources/{sourceID}/trace/export?format=csv&range=24h&source_ip=10.0.0.7
//
// format is csv or json; the rest is as for the trace. X-Trace-Total and
// X-Trace-Exported say how many requests matched and how many are listed.
func (s *Server) securitySourceTraceExport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "json" {
		writeErr(w, http.StatusBadRequest, "내보내기 형식은 csv 또는 json 으로 골라 주세요")
		return
	}
	req, ok := siemTraceRequest(w, r)
	if !ok {
		return
	}
	sourceID, _ := pathInt(r, "sourceID")
	config, auth, ok := s.siemSource(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	req.Runs = s.siemRuns(ctx)
	req.Events = securitysource.TraceExportEvents
	out, err := securitysource.OpenSearchTrace(ctx, config, auth, req)
	if err != nil {
		writeSIEM(w, nil, err)
		return
	}
	now := time.Now().UTC()
	name := "siem-trace-" + now.Format("20060102-150405")
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Trace-Total", strconv.Itoa(out.Total))
	h.Set("X-Trace-Exported", strconv.Itoa(len(out.Events)))
	if format == "json" {
		h.Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
		writeJSON(w, http.StatusOK, siemTraceExport{ExportedAt: now, SourceID: sourceID, Range: out.Range, Start: out.Start,
			End: out.End, Index: out.Index, Filter: out.Filter, Streams: out.Streams, Total: out.Total, Exported: len(out.Events),
			Truncated: out.Total > len(out.Events), Warnings: out.Warnings, Events: out.Events})
		return
	}
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
	w.WriteHeader(http.StatusOK)
	_ = writeSIEMTraceCSV(w, out.Events)
}

// writeSIEMTraceCSV writes the requests with a header row. The byte order
// mark lets spreadsheet programs read the UTF-8 as such.
func writeSIEMTraceCSV(w io.Writer, events []securitysource.OverviewEvent) error {
	if _, err := io.WriteString(w, "\ufeff"); err != nil {
		return err
	}
	cw := csv.NewWriter(w)
	_ = cw.Write(siemTraceCSVHeader)
	for _, e := range events {
		row := []string{e.Time.UTC().Format(time.RFC3339Nano), e.Index, e.Method, e.Path, e.Query, e.Status, e.SourceIP,
			e.UserAgent, e.Action, e.Run, e.Origin}
		for i := range row {
			row[i] = csvCell(row[i])
		}
		_ = cw.Write(row)
	}
	cw.Flush()
	return cw.Error()
}
