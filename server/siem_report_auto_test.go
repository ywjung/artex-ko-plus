package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMReportPeriod(t *testing.T) {
	kst := siemZone(540)
	for _, tc := range []struct{ kind, now, start, end string }{
		// 2026-12-21 is a Monday.
		{db.SIEMReportWeekly, "2026-12-23T07:00", "2026-12-14", "2026-12-21"},
		{db.SIEMReportWeekly, "2026-12-21T00:00", "2026-12-14", "2026-12-21"},
		{db.SIEMReportWeekly, "2026-12-20T23:59", "2026-12-07", "2026-12-14"},
		{db.SIEMReportWeekly, "2027-01-02T12:00", "2026-12-21", "2026-12-28"},
		{db.SIEMReportMonthly, "2026-12-23T07:00", "2026-11-01", "2026-12-01"},
		{db.SIEMReportMonthly, "2027-01-01T00:00", "2026-12-01", "2027-01-01"},
		{db.SIEMReportMonthly, "2027-03-31T12:00", "2027-02-01", "2027-03-01"},
	} {
		now, err := time.ParseInLocation("2006-01-02T15:04", tc.now, kst)
		if err != nil {
			t.Fatal(err)
		}
		start, end := siemReportPeriod(tc.kind, now.UTC(), kst)
		if got := start.Format("2006-01-02T15:04") + " " + end.Format("2006-01-02T15:04"); got != tc.start+"T00:00 "+tc.end+"T00:00" {
			t.Errorf("%s at %s = %s", tc.kind, tc.now, got)
		}
	}
}

func TestSIEMReportDue(t *testing.T) {
	at := func(s string) time.Time {
		v, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	monday := at("2026-12-21T00:00:00+09:00")
	s := &db.SIEMReportSchedule{Weekly: true, OffsetMinutes: 540}
	for name, tc := range map[string]struct {
		through   *time.Time
		now       string
		end, made string
	}{
		"just switched on":         {nil, "2026-12-23T07:00:00+09:00", "2026-12-21T00:00:00+09:00", "2026-12-21T01:00:00+09:00"},
		"its last logs settle":     {nil, "2026-12-21T00:59:00+09:00", "2026-12-14T00:00:00+09:00", "2026-12-14T01:00:00+09:00"},
		"made, the next one":       {&monday, "2026-12-23T07:00:00+09:00", "2026-12-28T00:00:00+09:00", "2026-12-28T01:00:00+09:00"},
		"made, a week later":       {&monday, "2026-12-28T01:00:00+09:00", "2026-12-28T00:00:00+09:00", "2026-12-28T01:00:00+09:00"},
		"weeks while switched off": {&monday, "2027-01-20T01:00:00+09:00", "2027-01-18T00:00:00+09:00", "2027-01-18T01:00:00+09:00"},
	} {
		s.WeeklyThrough = tc.through
		start, end, made := siemReportDue(s, db.SIEMReportWeekly, at(tc.now))
		if !end.Equal(at(tc.end)) || !made.Equal(at(tc.made)) || end.Sub(start) != 7*24*time.Hour {
			t.Errorf("%s: %s ~ %s made at %s", name, start, end, made)
		}
	}
	// The same week seen from another time zone is not made twice.
	s.WeeklyThrough, s.OffsetMinutes = &monday, 0
	if _, end, _ := siemReportDue(s, db.SIEMReportWeekly, at("2026-12-23T07:00:00+09:00")); !end.Equal(at("2026-12-28T00:00:00Z")) {
		t.Errorf("after a change of time zone: %s", end)
	}
}

func TestSIEMReportsMadeOnTheirOwn(t *testing.T) {
	f := newNotifyFixture(t)
	source, err := f.pg.SaveSecuritySource(t.Context(), 0, 0, "자동 보고서 연결", securitysource.Config{
		Type: securitysource.TypeOpenSearch, BaseURL: "https://search.example.test:9200",
		Streams: []securitysource.LogStream{{Index: "practice-juice-shop-*", Kind: "audit"}}}, true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.pg.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	base := fmt.Sprintf("/api/purple/sources/%d/reports", source.ID)
	var read []string
	var fails error
	var warnings []string
	f.s.siemReports.read = func(_ context.Context, src *db.SecuritySource, req securitysource.OverviewRequest) (*siemReport, error) {
		if src.ID != source.ID {
			return nil, errors.New("another test's connection")
		}
		read = append(read, req.Range+" "+req.Start.Format(time.DateOnly)+" "+req.Now.Format(time.DateOnly))
		if fails != nil {
			return nil, fails
		}
		r := siemReportFixture()
		r.zone, r.source = siemZone(req.OffsetMinutes), src.Name
		r.overview.Range, r.overview.Start, r.overview.End, r.overview.Warnings = req.Range, req.Start, req.Now, warnings
		return &r, nil
	}
	type view struct {
		Schedule siemReportScheduleView `json:"schedule"`
		Reports  []db.SIEMReport        `json:"reports"`
	}
	list := func() view {
		t.Helper()
		var v view
		r := f.request("GET", base, "")
		if err := json.Unmarshal(r.Body.Bytes(), &v); r.Code != 200 || err != nil {
			t.Fatalf("list = %d %s", r.Code, r.Body)
		}
		return v
	}
	step := func(now time.Time) string {
		t.Helper()
		read = nil
		f.s.siemReports.step(t.Context(), now)
		return strings.Join(read, ", ")
	}

	now := time.Date(2026, 12, 23, 7, 0, 0, 0, siemZone(540))
	if v := list(); v.Schedule.Weekly || v.Schedule.Monthly || v.Schedule.NextWeekly != nil || len(v.Reports) != 0 || step(now) != "" {
		t.Fatalf("made without being asked: %+v, read %v", v, read)
	}
	if r := f.request("PUT", base+"/schedule", `{"weekly":true,"monthly":true,"tz":900}`); r.Code != 400 {
		t.Fatalf("time zone = %d %s", r.Code, r.Body)
	}
	if r := f.request("PUT", base+"/schedule", `{"weekly":true,"monthly":true,"tz":540}`); r.Code != 200 {
		t.Fatalf("schedule = %d %s", r.Code, r.Body)
	}
	// A connection that cannot be read is tried again an hour later, and says why.
	fails = errors.New("OpenSearch에 연결하지 못했습니다")
	if got := step(now); got != "7d 2026-12-14 2026-12-21, 30d 2026-11-01 2026-12-01" {
		t.Fatalf("read %s", got)
	}
	if v := list(); !strings.Contains(v.Schedule.Error, "주간 보고서: OpenSearch에 연결하지") || !strings.Contains(v.Schedule.Error, "월간 보고서") {
		t.Fatalf("failure = %q", v.Schedule.Error)
	}
	if got := step(now.Add(10 * time.Minute)); got != "" || list().Schedule.Error == "" {
		t.Fatalf("tried again too soon: %s", got)
	}

	// No channel asked for reports: they are made and nothing is queued.
	fails = nil
	if got := step(now.Add(time.Hour)); !strings.HasPrefix(got, "7d 2026-12-14") {
		t.Fatalf("read %s", got)
	}
	v := list()
	if v.Schedule.Error != "" || len(v.Reports) != 2 || v.Reports[0].Kind != db.SIEMReportWeekly || v.Reports[1].Kind != db.SIEMReportMonthly {
		t.Fatalf("made = %+v", v)
	}
	queued := func() (n int, name, link string) {
		t.Helper()
		if err := f.pg.QueryRow(`SELECT count(*), COALESCE(max(snapshot->>'name'), ''), COALESCE(max(snapshot->>'link'), '')
FROM notification_events WHERE id > $1 AND kind = $2`, f.cleanupMark, notify.EventSIEMReport).Scan(&n, &name, &link); err != nil {
			t.Fatal(err)
		}
		return n, name, link
	}
	if n, _, _ := queued(); n != 0 {
		t.Fatalf("queued %d notices for nobody", n)
	}
	if got := step(now.Add(2 * time.Hour)); got != "" {
		t.Fatalf("made again: %s", got)
	}

	// A part that could not be read is waited for, for a day.
	if _, err := f.pg.Exec(`INSERT INTO notification_channels(name, kind, enabled, mode, config, filter)
VALUES('보고서 채널', 'webhook', true, 'realtime', '{}', '{"on_siem_report":true}')`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM notification_channels WHERE name = '보고서 채널'`) })
	warnings = []string{"경보 스트림 하나를 읽지 못했습니다"}
	next := time.Date(2026, 12, 28, 1, 0, 0, 0, siemZone(540))
	if got := step(next); got != "7d 2026-12-21 2026-12-28" || len(list().Reports) != 2 || !strings.Contains(list().Schedule.Error, warnings[0]) {
		t.Fatalf("read %s, %+v", got, list())
	}
	step(next.Add(24 * time.Hour))
	v = list()
	if len(v.Reports) != 3 || v.Schedule.Error != "" {
		t.Fatalf("after a day = %+v", v)
	}
	latest := v.Reports[0]
	if n, name, link := queued(); n != 1 || name != "주간 보고서 · 2026-12-21 ~ 2026-12-27" ||
		link != fmt.Sprintf("/defensive/siem/?source=%d&report=%d", source.ID, latest.ID) {
		t.Fatalf("queued %d, %q, %q", n, name, link)
	}

	// Opened, it is no longer new.
	one := fmt.Sprintf("%s/%d", base, latest.ID)
	if r := f.request("GET", one+"?format=md", ""); r.Code != 200 || !strings.HasPrefix(r.Body.String(), "# SIEM 주간 보고서\n") ||
		!strings.Contains(r.Body.String(), warnings[0]) ||
		r.Header().Get("Content-Disposition") != `attachment; filename="siem-report-20261221-20261227.md"` {
		t.Fatalf("open = %d %q %.200s", r.Code, r.Header().Get("Content-Disposition"), r.Body)
	}
	if r := f.request("GET", one+"?format=html", ""); r.Code != 200 || !strings.Contains(r.Body.String(), "<h1>SIEM 주간 보고서</h1>") {
		t.Fatalf("open html = %d %.200s", r.Code, r.Body)
	}
	if v := list(); v.Reports[0].OpenedAt == nil || v.Reports[1].OpenedAt != nil {
		t.Fatalf("opened = %+v", v.Reports)
	}
	if r := f.request("GET", one, ""); r.Code != 400 {
		t.Fatalf("no format = %d", r.Code)
	}
	if r := f.request("DELETE", one, ""); r.Code != 204 {
		t.Fatalf("delete = %d %s", r.Code, r.Body)
	}
	if r := f.request("GET", one+"?format=md", ""); r.Code != 404 {
		t.Fatalf("deleted = %d", r.Code)
	}
	if got := step(next.Add(25 * time.Hour)); got != "" {
		t.Fatalf("a deleted report was made again: %s", got)
	}
}
