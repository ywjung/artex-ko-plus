package db

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

func TestSIEMReports(t *testing.T) {
	d, _ := purpleDB(t)
	source, err := d.SaveSecuritySource(t.Context(), 0, 0, "siem report fixture", securitysource.Config{Type: securitysource.TypeOpenSearch,
		BaseURL: "https://opensearch.example.invalid:9200", Streams: []securitysource.LogStream{{Index: "logs-*", Kind: "audit"}}},
		true, []byte("cipher-placeholder"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteSecuritySource(context.Background(), source.ID, source.Revision) })
	listed := func() bool {
		t.Helper()
		all, err := d.ListSIEMReportSchedules(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range all {
			if s.SourceID == source.ID {
				return true
			}
		}
		return false
	}

	// Nothing is made until it is asked for.
	if s, err := d.GetSIEMReportSchedule(t.Context(), source.ID); err != nil || s.Weekly || s.Monthly || listed() {
		t.Fatalf("no schedule = %+v, %v", s, err)
	}
	end := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	week := SIEMReport{SourceID: source.ID, Kind: SIEMReportWeekly, Start: end.AddDate(0, 0, -7), End: end, OffsetMinutes: 540,
		Markdown: "# 주간\x00", HTML: "<h1>주간</h1>\xff"}
	if id, err := d.SaveSIEMReport(t.Context(), week, nil); err != nil || id != 0 {
		t.Fatalf("saved without a schedule: %d, %v", id, err)
	}
	if s, err := d.SetSIEMReportSchedule(t.Context(), source.ID, true, false, 540); err != nil || !s.Weekly || s.Monthly || s.OffsetMinutes != 540 ||
		s.WeeklyThrough != nil || !listed() {
		t.Fatalf("schedule = %+v, %v", s, err)
	}
	if err := d.SetSIEMReportError(t.Context(), source.ID, "연결 실패"); err != nil {
		t.Fatal(err)
	}

	var mark int64
	if err := d.QueryRow(`SELECT COALESCE(max(id), 0) FROM notification_events`).Scan(&mark); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE id > $1 AND kind = 'siem_report'`, mark) })
	notice := func(id int64) notify.Snapshot {
		return notify.Snapshot{Kind: notify.EventSIEMReport, Severity: "info", Link: fmt.Sprintf("/r/%d", id)}
	}
	events := func() (n int, link string) {
		t.Helper()
		if err := d.QueryRow(`SELECT count(*), COALESCE(max(snapshot->>'link'), '') FROM notification_events WHERE id > $1 AND kind = 'siem_report'`,
			mark).Scan(&n, &link); err != nil {
			t.Fatal(err)
		}
		return n, link
	}
	id, err := d.SaveSIEMReport(t.Context(), week, notice)
	if err != nil || id == 0 {
		t.Fatalf("save = %d, %v", id, err)
	}
	if n, link := events(); n != 1 || link != fmt.Sprintf("/r/%d", id) {
		t.Fatalf("notices = %d, %q", n, link)
	}
	// The same period again, and a kind that is off, keep nothing.
	if again, err := d.SaveSIEMReport(t.Context(), week, notice); err != nil || again != 0 {
		t.Fatalf("again = %d, %v", again, err)
	}
	month := week
	month.Kind = SIEMReportMonthly
	if id, err := d.SaveSIEMReport(t.Context(), month, notice); err != nil || id != 0 {
		t.Fatalf("a kind that is off = %d, %v", id, err)
	}
	if n, _ := events(); n != 1 {
		t.Fatalf("notices after what was not kept = %d", n)
	}
	if s, err := d.GetSIEMReportSchedule(t.Context(), source.ID); err != nil || s.WeeklyThrough == nil || !s.WeeklyThrough.Equal(end) ||
		s.MonthlyThrough != nil || s.Error != "연결 실패" {
		t.Fatalf("schedule after a report = %+v, %v", s, err)
	}

	list, err := d.ListSIEMReports(t.Context(), source.ID, 10)
	if err != nil || len(list) != 1 || list[0].ID != id || list[0].OpenedAt != nil || list[0].Markdown != "" || !list[0].End.Equal(end) {
		t.Fatalf("list = %+v, %v", list, err)
	}
	opened, err := d.OpenSIEMReport(t.Context(), source.ID, id)
	if err != nil || opened.Markdown != "# 주간" || opened.HTML != "<h1>주간</h1>\uFFFD" || opened.OpenedAt == nil {
		t.Fatalf("opened = %+v, %v", opened, err)
	}
	if twice, err := d.OpenSIEMReport(t.Context(), source.ID, id); err != nil || !twice.OpenedAt.Equal(*opened.OpenedAt) {
		t.Fatalf("opened again = %+v, %v", twice, err)
	}
	if _, err := d.OpenSIEMReport(t.Context(), source.ID+1, id); !errors.Is(err, ErrSIEMReportNotFound) {
		t.Fatalf("another connection's = %v", err)
	}

	// Deleted, it stays deleted: the schedule remembers the period is done.
	if err := d.DeleteSIEMReport(t.Context(), source.ID, id); err != nil {
		t.Fatal(err)
	}
	if err := d.DeleteSIEMReport(t.Context(), source.ID, id); !errors.Is(err, ErrSIEMReportNotFound) {
		t.Fatalf("deleted twice = %v", err)
	}
	s, err := d.SetSIEMReportSchedule(t.Context(), source.ID, false, false, 0)
	if err != nil || s.WeeklyThrough == nil || s.Error != "" || listed() {
		t.Fatalf("switched off = %+v, %v", s, err)
	}
	if _, err := d.SetSIEMReportSchedule(t.Context(), 999_999_999, true, true, 0); !errors.Is(err, ErrSecuritySourceNotFound) {
		t.Fatalf("unknown connection = %v", err)
	}
}
