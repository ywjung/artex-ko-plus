package server

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/securitysource"
)

func TestWriteSIEMTraceCSV(t *testing.T) {
	at := time.Date(2026, 12, 21, 3, 4, 5, 0, time.UTC)
	var buf bytes.Buffer
	err := writeSIEMTraceCSV(&buf, []securitysource.OverviewEvent{
		{Time: at, Index: "logs-1", Method: "GET", Path: "/a,b", Query: `q="x"`, Status: "200", SourceIP: "10.0.0.7",
			UserAgent: "=HYPERLINK(\"http://evil\")", Action: "-1+1", Run: "@SUM(A1)", Origin: "artex"},
		{Time: at, Path: "/한글", UserAgent: "\tcmd", Status: "404"},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw := buf.String()
	if !strings.HasPrefix(raw, "\ufefftime,index,") {
		t.Fatalf("header = %q", raw[:min(len(raw), 40)])
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(raw, "\ufeff"))).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows = %v, %v", rows, err)
	}
	// Logged values that a spreadsheet would run as formulas are kept as text.
	got := rows[1]
	if got[0] != "2026-12-21T03:04:05Z" || got[3] != "/a,b" || got[4] != `q="x"` || got[7] != `'=HYPERLINK("http://evil")` ||
		got[8] != "'-1+1" || got[9] != "'@SUM(A1)" || got[10] != "artex" {
		t.Fatalf("row = %q", got)
	}
	if rows[2][3] != "/한글" || rows[2][7] != "'\tcmd" {
		t.Fatalf("row 2 = %q", rows[2])
	}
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
