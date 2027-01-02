package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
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

// siemTime reads an optional RFC 3339 time from a query parameter. A missing
// value is the zero time and ok; a malformed one is a 400 and not ok.
func siemTime(w http.ResponseWriter, r *http.Request, name string) (time.Time, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return time.Time{}, true
	}
	at, err := time.Parse(time.RFC3339, v)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "기간의 시각 형식을 확인해 주세요 (예: 2026-12-20T00:00:00+09:00)")
		return time.Time{}, false
	}
	return at, true
}

// siemPeriod reads the period of a SIEM view: range, and for custom its start
// (required) and end (the current time when left out), both RFC 3339. A
// malformed time is a 400 and not ok.
func siemPeriod(w http.ResponseWriter, r *http.Request) (period string, start, end time.Time, ok bool) {
	period = r.URL.Query().Get("range")
	if period != "custom" {
		return period, start, end, true
	}
	if start, ok = siemTime(w, r, "start"); !ok {
		return period, start, end, false
	}
	end, ok = siemTime(w, r, "end")
	return period, start, end, ok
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

// practiceRulesEnv names the file the practice lab's setup script leaves its
// detectors' rules in: the lab's connection account may not read them from
// OpenSearch, and needs no wider role for it.
const practiceRulesEnv = "ARTEX_PRACTICE_RULES"

const practiceRulesMax = 4 << 20 // bytes

// siemRules reads the rules the practice lab left. They stand in only for the
// rules a connection's own detectors use, told by their IDs.
func siemRules() ([]securitysource.RuleDefinition, error) {
	path := strings.TrimSpace(os.Getenv(practiceRulesEnv))
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out struct {
		Rules []securitysource.RuleDefinition `json:"rules"`
	}
	if err := json.NewDecoder(io.LimitReader(f, practiceRulesMax)).Decode(&out); err != nil {
		return nil, err
	}
	return out.Rules, nil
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
//	GET /api/purple/sources/{sourceID}/overview?range=custom&start=2026-12-20T00:00:00%2B09:00&end=2026-12-25T00:00:00%2B09:00&tz=540
//
// range is 1h, 24h, 7d, 30d or custom; tz is the viewer's UTC offset in minutes
// east; index, when given, must be one of the connection's saved stream
// indexes. For custom, start (RFC 3339) is required and end (RFC 3339) defaults
// to now; the window is at most 31 days and its buckets are sized to its span.
func (s *Server) securitySourceOverview(w http.ResponseWriter, r *http.Request) {
	offset, ok := siemOffset(w, r)
	if !ok {
		return
	}
	config, auth, ok := s.siemSource(w, r)
	if !ok {
		return
	}
	period, start, end, ok := siemPeriod(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	req := securitysource.OverviewRequest{Range: period, Start: start, Now: end, Index: r.URL.Query().Get("index"), OffsetMinutes: offset,
		Runs: s.siemRuns(ctx), Ingest: true, IngestAt: time.Now(), Coverage: true, Retro: true, Rules: siemRules}
	out, err := securitysource.OpenSearchOverview(ctx, config, auth, req)
	if err == nil {
		id, _ := pathInt(r, "sourceID")
		s.joinSIEMDetectors(ctx, id, config.BaseURL, out)
		s.joinSIEMTriage(ctx, id, out)
		s.joinSIEMIncidents(ctx, id, out)
	}
	writeSIEM(w, out, err)
}

// securitySourceTrace serves the overview's drill-down: the audit log
// requests matching exact values, with their breakdown.
//
//	GET /api/purple/sources/{sourceID}/trace?range=24h&tz=540&from=2026-12-21T03:30:00Z&to=2026-12-21T04:00:00Z&source_ip=10.0.0.7&status=auth
//
// range is as for the overview, custom with its start and end included.
// from and to (RFC 3339) narrow it; source_ip, user_agent, user (an
// account) and path are exact values; status is 4xx, 5xx or auth (401 and 403); origin is artex
// (ARTEX's own verification requests), unverified (a verification ID ARTEX
// did not issue) or other (all but ARTEX's own); rule is a detection rule's
// name, keeping the requests its findings name. All are optional.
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

// securitySourceTraceEvents lists the next page of a trace's requests.
//
//	GET /api/purple/sources/{sourceID}/trace/events?range=24h&from=...&to=...&source_ip=10.0.0.7&before=2026-12-21T03:41:07.123Z
//
// The parameters are the trace's, its window pinned with from and to, and
// before is the next of the page above (the trace's or the last page's).
func (s *Server) securitySourceTraceEvents(w http.ResponseWriter, r *http.Request) {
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
	out, err := securitysource.OpenSearchTraceEvents(ctx, config, auth, req)
	writeSIEM(w, out, err)
}

// siemTraceRequest reads a trace's parameters, as documented above.
func siemTraceRequest(w http.ResponseWriter, r *http.Request) (securitysource.TraceRequest, bool) {
	offset, ok := siemOffset(w, r)
	if !ok {
		return securitysource.TraceRequest{}, false
	}
	period, start, end, ok := siemPeriod(w, r)
	if !ok {
		return securitysource.TraceRequest{}, false
	}
	query := r.URL.Query()
	req := securitysource.TraceRequest{Range: period, Start: start, Now: end, Index: query.Get("index"), OffsetMinutes: offset, Retro: true, Rules: siemRules,
		TraceFilter: securitysource.TraceFilter{SourceIP: query.Get("source_ip"), UserAgent: query.Get("user_agent"), User: query.Get("user"),
			Path: query.Get("path"), Status: query.Get("status"), Origin: query.Get("origin"), Rule: query.Get("rule")}}
	for _, p := range []struct {
		name string
		dst  *time.Time
	}{{"from", &req.From}, {"to", &req.To}, {"before", &req.Before}} {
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

// siemTraceExport is the head of a trace's JSON download: what was asked
// and what was found. The requests follow it (see siemTraceExportTail).
type siemTraceExport struct {
	ExportedAt time.Time                  `json:"exported_at"`
	SourceID   int64                      `json:"source_id"`
	Range      string                     `json:"range"`
	Start      time.Time                  `json:"start"`
	End        time.Time                  `json:"end"`
	Index      string                     `json:"index,omitempty"`
	Filter     securitysource.TraceFilter `json:"filter"`
	Streams    []string                   `json:"streams"`
	Total      int                        `json:"total"`

	offset int // the viewer's zone in minutes east, for the times of the CSV
}

// siemTraceExportTail ends the JSON download, after the requests: only then
// is it known how many were listed and what went wrong on the way.
type siemTraceExportTail struct {
	Exported  int      `json:"exported"`
	Truncated bool     `json:"truncated"` // more requests matched than were listed
	Warnings  []string `json:"warnings"`
}

var siemTraceCSVHeader = []string{"time", "index", "method", "path", "query", "status", "source_ip", "user_agent", "action", "run", "origin", "user"}

// csvCell keeps a spreadsheet from reading a logged value as a formula: the
// values come from requests anyone can send.
func csvCell(value string) string {
	if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
		return "'" + value
	}
	return value
}

// securitySourceTraceExport downloads a trace's requests, newest first, up
// to securitysource.TraceExportEvents, read and written a page at a time.
//
//	GET /api/purple/sources/{sourceID}/trace/export?format=csv&range=24h&source_ip=10.0.0.7
//
// format is csv or json; the rest is as for the trace. X-Trace-Total says how
// many requests matched and X-Trace-Exported how many the file lists, unless
// the logs change while it is read; the JSON's exported is exact. A search
// that fails after the first page cuts the download off, so a short file is
// never taken for a whole one.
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
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	req.Runs = s.siemRuns(ctx)
	req.Events = securitysource.TraceEventsPage
	first, err := securitysource.OpenSearchTrace(ctx, config, auth, req)
	if err != nil {
		writeSIEM(w, nil, err)
		return
	}
	// The pages read the first one's window, however long the export takes.
	req.Now, req.From, req.To = first.End, first.Start, first.End
	now := time.Now().UTC()
	head := siemTraceExport{ExportedAt: now, SourceID: sourceID, Range: first.Range, Start: first.Start, End: first.End,
		Index: first.Index, Filter: first.Filter, Streams: first.Streams, Total: first.Total}
	head.offset = req.OffsetMinutes
	if req.Range == "custom" { // the trace names the preset its bars are labelled like
		head.Range = req.Range
	}
	writeSIEMTraceExport(w, format, "siem-trace-"+now.Format("20060102-150405"), head, first,
		securitysource.TraceExportEvents, func(before time.Time) (*securitysource.TraceEvents, error) {
			req.Before = before
			return securitysource.OpenSearchTraceEvents(ctx, config, auth, req)
		})
}

// writeSIEMTraceExport writes an export file: the first page of a trace,
// then the pages more reads, up to limit requests.
func writeSIEMTraceExport(w http.ResponseWriter, format, name string, head siemTraceExport, first *securitysource.Trace,
	limit int, more func(before time.Time) (*securitysource.TraceEvents, error)) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Trace-Total", strconv.Itoa(first.Total))
	h.Set("X-Trace-Exported", strconv.Itoa(min(first.Total, limit)))
	var write func([]securitysource.OverviewEvent) error
	listed := 0
	if format == "json" {
		h.Set("Content-Type", "application/json; charset=utf-8")
		h.Set("Content-Disposition", `attachment; filename="`+name+`.json"`)
		raw, _ := json.Marshal(head)
		w.WriteHeader(http.StatusOK)
		if _, err := w.Write(append(raw[:len(raw)-1], `,"events":[`...)); err != nil {
			return
		}
		write = func(events []securitysource.OverviewEvent) error {
			for _, e := range events {
				line, err := json.Marshal(e)
				if err != nil {
					return err
				}
				if listed > 0 {
					line = append([]byte{','}, line...)
				}
				if _, err := w.Write(line); err != nil {
					return err
				}
				listed++
			}
			return nil
		}
	} else {
		h.Set("Content-Type", "text/csv; charset=utf-8")
		h.Set("Content-Disposition", `attachment; filename="`+name+`.csv"`)
		w.WriteHeader(http.StatusOK)
		// The byte order mark lets spreadsheet programs read the UTF-8 as such.
		if _, err := io.WriteString(w, "\ufeff"); err != nil {
			return
		}
		cw := csv.NewWriter(w)
		_ = cw.Write(siemTraceCSVHeader)
		zone := time.UTC
		if head.offset != 0 {
			zone = time.FixedZone("", head.offset*60)
		}
		write = func(events []securitysource.OverviewEvent) error {
			for _, e := range events {
				if err := cw.Write(siemTraceCSVRow(e, zone)); err != nil {
					return err
				}
				listed++
			}
			cw.Flush()
			return cw.Error()
		}
	}
	warnings := slices.Clone(first.Warnings)
	events, next := first.Events, first.Next
	for {
		if err := write(events[:min(len(events), limit-listed)]); err != nil {
			return // the client went away
		}
		if next == nil || listed >= limit {
			break
		}
		page, err := more(*next)
		if err != nil {
			log.Printf("[siem] trace export stopped after %d of %d requests: %v", listed, first.Total, err)
			panic(http.ErrAbortHandler)
		}
		for _, warning := range page.Warnings {
			if !slices.Contains(warnings, warning) {
				warnings = append(warnings, warning)
			}
		}
		events, next = page.Events, page.Next
	}
	if format == "json" {
		tail, _ := json.Marshal(siemTraceExportTail{Exported: listed, Truncated: first.Total > listed, Warnings: warnings})
		_, _ = w.Write(append([]byte("],"), tail[1:]...))
	}
}

// siemTraceCSVRow is a request's CSV row, in siemTraceCSVHeader's order. Its
// time is the one the screen shows, in the viewer's zone, with the offset.
func siemTraceCSVRow(e securitysource.OverviewEvent, zone *time.Location) []string {
	row := []string{e.Time.In(zone).Format(time.RFC3339Nano), e.Index, e.Method, e.Path, e.Query, e.Status, e.SourceIP,
		e.UserAgent, e.Action, e.Run, e.Origin, e.User}
	for i := range row {
		row[i] = csvCell(row[i])
	}
	return row
}
