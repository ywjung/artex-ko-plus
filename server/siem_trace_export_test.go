package server

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

func TestWriteSIEMTraceCSV(t *testing.T) {
	at := time.Date(2026, 12, 21, 3, 4, 5, 0, time.UTC)
	rec := httptest.NewRecorder()
	writeSIEMTraceExport(rec, "csv", "trace", siemTraceExport{}, &securitysource.Trace{Total: 2, Events: []securitysource.OverviewEvent{
		{Time: at, Index: "logs-1", Method: "GET", Path: "/a,b", Query: `q="x"`, Status: "200", SourceIP: "10.0.0.7",
			UserAgent: "=HYPERLINK(\"http://evil\")", Action: "-1+1", Run: "@SUM(A1)", Origin: "artex", User: "=cmd@x.y"},
		{Time: at, Path: "/한글", UserAgent: "\tcmd", Status: "404"},
	}}, 10, nil)
	raw := rec.Body.String()
	if !strings.HasPrefix(raw, "\ufefftime,index,") || rec.Header().Get("Content-Disposition") != `attachment; filename="trace.csv"` {
		t.Fatalf("header = %q, %v", raw[:min(len(raw), 40)], rec.Header())
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(raw, "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows = %v, %v", rows, err)
	}
	// Logged values that a spreadsheet would run as formulas are kept as text.
	got := rows[1]
	if got[0] != "2026-12-21T03:04:05Z" || got[3] != "/a,b" || got[4] != `q="x"` || got[7] != `'=HYPERLINK("http://evil")` ||
		got[8] != "'-1+1" || got[9] != "'@SUM(A1)" || got[10] != "artex" || got[11] != "'=cmd@x.y" {
		t.Fatalf("row = %q", got)
	}
	if rows[2][3] != "/한글" || rows[2][7] != "'\tcmd" {
		t.Fatalf("row 2 = %q", rows[2])
	}
}

// A person reads the CSV beside the screen, so its times are the screen's: the
// viewer's clock, with the offset that says so. The JSON is for programs.
func TestSIEMTraceCSVKeepsTheViewersClock(t *testing.T) {
	trace := &securitysource.Trace{Total: 1, Events: []securitysource.OverviewEvent{
		{Time: time.Date(2026, 12, 21, 18, 4, 5, 120_000_000, time.UTC), Path: "/a"},
	}}
	for _, c := range []struct {
		format string
		offset int
		want   string
	}{
		{"csv", 540, "2026-12-22T03:04:05.12+09:00"},
		{"csv", -210, "2026-12-21T14:34:05.12-03:30"},
		{"csv", 0, "2026-12-21T18:04:05.12Z"},
		{"json", 540, `"time":"2026-12-21T18:04:05.12Z"`},
	} {
		rec := httptest.NewRecorder()
		writeSIEMTraceExport(rec, c.format, "trace", siemTraceExport{offset: c.offset}, trace, 10, nil)
		if !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s, %d minutes: no %s in %q", c.format, c.offset, c.want, rec.Body.String())
		}
	}
}

// traceExportPages is a trace of n requests, one a second back from base,
// read a page at a time.
func traceExportPages(base time.Time, n, page int) (*securitysource.Trace, func(time.Time) (*securitysource.TraceEvents, error), *int) {
	events := make([]securitysource.OverviewEvent, n)
	for i := range events {
		events[i] = securitysource.OverviewEvent{Time: base.Add(-time.Duration(i) * time.Second), Path: fmt.Sprintf("/%d", i)}
	}
	cut := func(from int) ([]securitysource.OverviewEvent, *time.Time) {
		end := min(from+page, n)
		if end == n {
			return events[from:end], nil
		}
		next := events[end-1].Time
		return events[from:end], &next
	}
	first, next := cut(0)
	calls := 0
	return &securitysource.Trace{Total: n, Events: first, Next: next, Warnings: []string{"first"}},
		func(before time.Time) (*securitysource.TraceEvents, error) {
			calls++
			from := int(base.Sub(before)/time.Second) + 1
			events, next := cut(from)
			return &securitysource.TraceEvents{Events: events, Next: next, Warnings: []string{"page"}}, nil
		}, &calls
}

func TestWriteSIEMTraceExportPages(t *testing.T) {
	base := time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)
	// JSON: every page, in order, between the head and the tail.
	first, more, calls := traceExportPages(base, 7, 3)
	rec := httptest.NewRecorder()
	writeSIEMTraceExport(rec, "json", "trace", siemTraceExport{SourceID: 4, Total: 7}, first, 100, more)
	var doc struct {
		SourceID  int64                          `json:"source_id"`
		Total     int                            `json:"total"`
		Events    []securitysource.OverviewEvent `json:"events"`
		Exported  int                            `json:"exported"`
		Truncated bool                           `json:"truncated"`
		Warnings  []string                       `json:"warnings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("json: %v\n%s", err, rec.Body)
	}
	var paths []string
	for _, e := range doc.Events {
		paths = append(paths, e.Path)
	}
	if doc.SourceID != 4 || doc.Exported != 7 || doc.Truncated || *calls != 2 ||
		strings.Join(paths, " ") != "/0 /1 /2 /3 /4 /5 /6" || !slices.Equal(doc.Warnings, []string{"first", "page"}) ||
		rec.Header().Get("X-Trace-Exported") != "7" {
		t.Fatalf("export = %+v (%d pages read)", doc, *calls)
	}

	// CSV past the limit: cut there, without reading pages it does not need.
	first, more, calls = traceExportPages(base, 10, 3)
	rec = httptest.NewRecorder()
	writeSIEMTraceExport(rec, "csv", "trace", siemTraceExport{}, first, 5, more)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(rec.Body.String(), "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 6 || rows[5][3] != "/4" || *calls != 1 ||
		rec.Header().Get("X-Trace-Total") != "10" || rec.Header().Get("X-Trace-Exported") != "5" {
		t.Fatalf("rows %d (%v), %d pages read, headers %v", len(rows), err, *calls, rec.Header())
	}

	// A page that cannot be read cuts the download off rather than end it short.
	first, _, _ = traceExportPages(base, 7, 3)
	defer func() {
		if r := recover(); r != http.ErrAbortHandler {
			t.Fatalf("recovered %v, want ErrAbortHandler", r)
		}
	}()
	writeSIEMTraceExport(httptest.NewRecorder(), "csv", "trace", siemTraceExport{}, first, 100,
		func(time.Time) (*securitysource.TraceEvents, error) { return nil, errors.New("timeout") })
	t.Fatal("a failed page did not abort the export")
}

func TestSIEMTraceExportFormat(t *testing.T) {
	s := &Server{}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/purple/sources/1/trace/export?format=xlsx", nil)
	req.SetPathValue("sourceID", "1")
	s.securitySourceTraceExport(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "csv") {
		t.Fatalf("format xlsx = %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/purple/sources/1/trace/export?format=csv&from=yesterday", nil)
	req.SetPathValue("sourceID", "1")
	s.securitySourceTraceExport(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad from = %d %s", rec.Code, rec.Body.String())
	}
}

// Every condition a trace link carries reaches the trace request, the rule
// one included.
func TestSIEMTraceRequestFilter(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/purple/sources/1/trace?range=24h&tz=540&index=logs-*"+
		"&source_ip=10.0.0.7&user_agent=sqlmap%2F1.8&path=%2Frest&status=auth&origin=other"+
		"&rule=ARTEX+practice+-+SQL+injection+attempt&from=2026-12-21T03:00:00Z&to=2026-12-21T03:30:00Z", nil)
	got, ok := siemTraceRequest(httptest.NewRecorder(), r)
	want := securitysource.TraceFilter{SourceIP: "10.0.0.7", UserAgent: "sqlmap/1.8", Path: "/rest", Status: "auth",
		Origin: "other", Rule: "ARTEX practice - SQL injection attempt"}
	if !ok || got.TraceFilter != want || got.Range != "24h" || got.Index != "logs-*" || got.OffsetMinutes != 540 ||
		!got.From.Equal(time.Date(2026, 12, 21, 3, 0, 0, 0, time.UTC)) || !got.To.Equal(time.Date(2026, 12, 21, 3, 30, 0, 0, time.UTC)) {
		t.Fatalf("request = %+v, ok %v", got, ok)
	}
}

// A directly-chosen window reaches the trace as it reaches the overview:
// range=custom with its start and end.
func TestSIEMTraceRequestCustomWindow(t *testing.T) {
	const path = "/api/purple/sources/1/trace?range=custom&tz=540"
	start, end := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	got, ok := siemTraceRequest(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, path+"&start=2026-12-01T09:00:00%2B09:00&end=2026-12-01T03:00:00Z&source_ip=10.0.0.7", nil))
	if !ok || got.Range != "custom" || !got.Start.Equal(start) || !got.Now.Equal(end) || got.SourceIP != "10.0.0.7" {
		t.Fatalf("request = %+v, ok %v", got, ok)
	}
	rec := httptest.NewRecorder()
	if _, ok := siemTraceRequest(rec, httptest.NewRequest(http.MethodGet, path+"&start=yesterday", nil)); ok || rec.Code != http.StatusBadRequest {
		t.Fatalf("a malformed start: ok %v, %d %s", ok, rec.Code, rec.Body.String())
	}
	// A preset range takes no window of its own.
	got, ok = siemTraceRequest(httptest.NewRecorder(),
		httptest.NewRequest(http.MethodGet, "/api/purple/sources/1/trace?range=24h&start=2026-12-01T00:00:00Z", nil))
	if !ok || !got.Start.IsZero() || !got.Now.IsZero() {
		t.Fatalf("a preset range = %+v, ok %v", got, ok)
	}
}
