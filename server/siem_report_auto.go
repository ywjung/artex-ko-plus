package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
	"github.com/Autumn-27/artex/securitysource"
)

// Reports made on their own: for a connection that asked for them, the period
// report (siem_report.go) of each finished week or calendar month, kept in the
// database so that it outlives the logs it was made from.

const (
	// siemReportCheckInterval is how often a report is looked for that is due.
	siemReportCheckInterval = 10 * time.Minute
	// siemReportFirstDelay lets the server settle before the first check.
	siemReportFirstDelay = time.Minute
	// siemReportSettle is how long after its period a report is made, so that
	// the last requests have been shipped and matched against the rules.
	siemReportSettle = time.Hour
	// siemReportRetry is how long a failed try waits for the next one.
	siemReportRetry = time.Hour
	// siemReportPatience is how long a report waits for a part that could not
	// be read. After that it is made without it, and says so.
	siemReportPatience = 24 * time.Hour
	// siemReportNewPeriod tells the next period's end from the same one's in
	// another time zone, when the schedule's was changed.
	siemReportNewPeriod = 48 * time.Hour
	// siemReportsListed caps the kept reports listed: more than a year of both.
	siemReportsListed = 100
)

var siemReportKinds = []string{db.SIEMReportWeekly, db.SIEMReportMonthly}

var siemReportKindLabels = map[string]string{db.SIEMReportWeekly: "주간", db.SIEMReportMonthly: "월간"}

// siemReportPeriod is the last period of a kind that is over at now: the week
// from Monday, or the calendar month, by zone's days.
func siemReportPeriod(kind string, now time.Time, zone *time.Location) (start, end time.Time) {
	at := now.In(zone)
	day := time.Date(at.Year(), at.Month(), at.Day(), 0, 0, 0, 0, zone)
	if kind == db.SIEMReportMonthly {
		end = day.AddDate(0, 0, 1-day.Day())
		return end.AddDate(0, -1, 0), end
	}
	end = day.AddDate(0, 0, -(int(day.Weekday())+6)%7)
	return end.AddDate(0, 0, -7), end
}

// siemReportDue is the period a schedule's kind has no report of yet, and
// when that report is made: at or before now when one is due.
func siemReportDue(s *db.SIEMReportSchedule, kind string, now time.Time) (start, end, at time.Time) {
	through := s.WeeklyThrough
	if kind == db.SIEMReportMonthly {
		through = s.MonthlyThrough
	}
	start, end = siemReportPeriod(kind, now.Add(-siemReportSettle), siemZone(s.OffsetMinutes))
	if through != nil && end.Sub(*through) < siemReportNewPeriod {
		start = end
		if kind == db.SIEMReportMonthly {
			end = start.AddDate(0, 1, 0)
		} else {
			end = start.AddDate(0, 0, 7)
		}
	}
	return start, end, end.Add(siemReportSettle)
}

type siemReportKey struct {
	source int64
	kind   string
}

type siemReportFailure struct {
	at      time.Time
	message string
}

// siemReportMaker makes the reports that are due. Without a schedule it asks
// OpenSearch nothing.
type siemReportMaker struct {
	s    *Server
	pg   *db.DB
	read func(ctx context.Context, source *db.SecuritySource, req securitysource.OverviewRequest) (*siemReport, error)
	wake chan struct{} // a schedule was set

	mu sync.Mutex // one step at a time
	// failed keeps the last try of what could not be made, for its next one.
	failed map[siemReportKey]siemReportFailure
}

func newSIEMReportMaker(s *Server) *siemReportMaker {
	m := &siemReportMaker{s: s, pg: s.m.pg, wake: make(chan struct{}, 1), failed: map[siemReportKey]siemReportFailure{}}
	m.read = func(ctx context.Context, source *db.SecuritySource, req securitysource.OverviewRequest) (*siemReport, error) {
		auth, err := s.securitySourceCredentials(source)
		if err != nil {
			return nil, err
		}
		return s.readSIEMReport(ctx, source, auth, req)
	}
	return m
}

// Run makes reports until ctx ends. server.New starts it once.
func (m *siemReportMaker) Run(ctx context.Context) {
	if m.pg == nil {
		return
	}
	t := time.NewTimer(siemReportFirstDelay)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-t.C:
		}
		m.step(ctx, time.Now())
		t.Reset(siemReportCheckInterval)
	}
}

// scheduled has a connection's reports looked at again at once, a kind that
// failed lately included.
func (m *siemReportMaker) scheduled(sourceID int64) {
	m.mu.Lock()
	for _, kind := range siemReportKinds {
		delete(m.failed, siemReportKey{sourceID, kind})
	}
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default: // about to look anyway
	}
}

// step makes every report that is due at now and reports how many.
func (m *siemReportMaker) step(ctx context.Context, now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	schedules, err := m.pg.ListSIEMReportSchedules(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[siem-report] 자동 보고서 설정 읽기 실패: %v", err)
		}
		return 0
	}
	made := 0
	for _, s := range schedules {
		var failures []string
		for _, kind := range siemReportKinds {
			if kind == db.SIEMReportWeekly && !s.Weekly || kind == db.SIEMReportMonthly && !s.Monthly {
				continue
			}
			start, end, at := siemReportDue(s, kind, now)
			if at.After(now) {
				continue
			}
			key := siemReportKey{s.SourceID, kind}
			last, tried := m.failed[key]
			if !tried || now.Sub(last.at) >= siemReportRetry {
				ok, err := m.make(ctx, s, kind, start, end, now)
				if ctx.Err() != nil {
					return made // stopping: left to the next start
				}
				if err == nil {
					delete(m.failed, key)
					if ok {
						made++
					}
					continue
				}
				last = siemReportFailure{now, siemReportKindLabels[kind] + " 보고서: " + err.Error()}
				m.failed[key] = last
				log.Printf("[siem-report] 연결 %d %s", s.SourceID, last.message)
			}
			failures = append(failures, last.message)
		}
		if message := strings.Join(failures, " / "); message != s.Error {
			if err := m.pg.SetSIEMReportError(ctx, s.SourceID, message); err != nil {
				log.Printf("[siem-report] 연결 %d 실패 이유 저장 실패: %v", s.SourceID, err)
			}
		}
	}
	return made
}

// make makes and keeps one report, and reports whether it was kept.
func (m *siemReportMaker) make(ctx context.Context, s *db.SIEMReportSchedule, kind string, start, end, now time.Time) (bool, error) {
	source, err := m.pg.GetSecuritySource(ctx, s.SourceID)
	if err != nil {
		return false, err
	}
	if !securitysource.IsOpenSearch(source.Config) || !source.Enabled || !source.CredentialSet {
		return false, errors.New("로그 연결이 꺼져 있거나 인증 정보가 없습니다")
	}
	length := "7d"
	if kind == db.SIEMReportMonthly {
		length = "30d"
	}
	out, err := m.read(ctx, source, securitysource.OverviewRequest{Range: length, Start: start, Now: end, OffsetMinutes: s.OffsetMinutes})
	if err != nil {
		return false, err
	}
	if w := out.overview.Warnings; len(w) > 0 && now.Before(end.Add(siemReportSettle+siemReportPatience)) {
		return false, fmt.Errorf("일부를 읽지 못했습니다(%s). 하루가 지나도 그대로면 그 부분을 뺀 채로 만듭니다", w[0])
	}
	out.label = siemReportKindLabels[kind]
	doc := out.document()
	var notice func(int64) notify.Snapshot
	if m.noticeWanted(ctx) {
		notice = func(id int64) notify.Snapshot { return siemReportNotice(source, id, out) }
	}
	id, err := m.pg.SaveSIEMReport(ctx, db.SIEMReport{SourceID: source.ID, Kind: kind, Start: start, End: end, OffsetMinutes: s.OffsetMinutes,
		Markdown: doc.Markdown(), HTML: doc.HTML()}, notice)
	if err != nil {
		return false, fmt.Errorf("저장하지 못했습니다: %w", err)
	}
	if id != 0 {
		log.Printf("[siem-report] 연결 %d(%s): %s 보고서를 만들었습니다", source.ID, source.Name, out.label)
	}
	return id != 0, nil
}

// noticeWanted reports whether a channel takes reports. Without one none is
// queued, so that switching one on later sends no old news.
func (m *siemReportMaker) noticeWanted(ctx context.Context) bool {
	if !m.pg.GetBool(settingNotifyEnabled, true) {
		return false
	}
	channels, err := m.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[siem-report] 알림 채널 읽기 실패: %v", err)
		return false
	}
	for _, ch := range channels {
		if ch.IsEnabled() && notify.ParseFilter(ch.Filter).OnSIEMReport {
			return true
		}
	}
	return false
}

// siemReportNotice says a report is ready and what is still open in it.
func siemReportNotice(source *db.SecuritySource, id int64, r *siemReport) notify.Snapshot {
	const day = "2006-01-02"
	points := "먼저 확인할 것이 남아 있지 않습니다"
	if found := r.points(); len(found) > 0 {
		points = strings.Join(found[:min(len(found), 3)], " · ")
	}
	return notify.Snapshot{Kind: notify.EventSIEMReport, Severity: "info", VulnClass: "SIEM 보고서",
		Name: fmt.Sprintf("%s 보고서 · %s ~ %s", r.label, r.overview.Start.In(r.zone).Format(day),
			r.overview.End.In(r.zone).Add(-time.Second).Format(day)),
		Summary: strings.ReplaceAll(source.Name+": "+points, "\x00", ""),
		Link:    "/defensive/siem/?source=" + strconv.FormatInt(source.ID, 10) + "&report=" + strconv.FormatInt(id, 10)}
}

func (s *Server) registerSIEMReports(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/purple/sources/{sourceID}/reports", s.listSIEMReports)
	mux.HandleFunc("PUT /api/purple/sources/{sourceID}/reports/schedule", s.saveSIEMReportSchedule)
	mux.HandleFunc("GET /api/purple/sources/{sourceID}/reports/{reportID}", s.openSIEMReport)
	mux.HandleFunc("DELETE /api/purple/sources/{sourceID}/reports/{reportID}", s.deleteSIEMReport)
}

// siemReportScheduleView is a schedule as the screen shows it. Next is when
// the next report is made; a time that has passed says it is being made.
type siemReportScheduleView struct {
	Weekly      bool       `json:"weekly"`
	Monthly     bool       `json:"monthly"`
	NextWeekly  *time.Time `json:"next_weekly,omitempty"`
	NextMonthly *time.Time `json:"next_monthly,omitempty"`
	Error       string     `json:"error,omitempty"`
}

func newSIEMReportScheduleView(s *db.SIEMReportSchedule, now time.Time) siemReportScheduleView {
	v := siemReportScheduleView{Weekly: s.Weekly, Monthly: s.Monthly}
	if s.Weekly {
		_, _, at := siemReportDue(s, db.SIEMReportWeekly, now)
		v.NextWeekly = &at
	}
	if s.Monthly {
		_, _, at := siemReportDue(s, db.SIEMReportMonthly, now)
		v.NextMonthly = &at
	}
	if s.Weekly || s.Monthly {
		v.Error = s.Error
	}
	return v
}

// listSIEMReports lists a connection's kept reports and its schedule.
//
//	GET /api/purple/sources/{sourceID}/reports
func (s *Server) listSIEMReports(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.siemMuteSource(w, r)
	if !ok {
		return
	}
	schedule, err := pg.GetSIEMReportSchedule(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "자동 보고서 설정을 읽지 못했습니다")
		return
	}
	reports, err := pg.ListSIEMReports(r.Context(), id, siemReportsListed)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "보관한 보고서를 읽지 못했습니다")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"schedule": newSIEMReportScheduleView(schedule, time.Now()), "reports": reports})
}

// saveSIEMReportSchedule sets which reports a connection makes on its own.
// One switched on starts with the last finished period.
//
//	PUT /api/purple/sources/{sourceID}/reports/schedule {"weekly":true,"monthly":false,"tz":540}
func (s *Server) saveSIEMReportSchedule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Weekly  bool `json:"weekly"`
		Monthly bool `json:"monthly"`
		TZ      int  `json:"tz"`
	}
	if !decodePurpleRequestLimit(w, r, &in, 4<<10) {
		return
	}
	if in.TZ < -14*60 || in.TZ > 14*60 {
		writeErr(w, http.StatusBadRequest, "시간대 오프셋을 확인해 주세요")
		return
	}
	pg, id, ok := s.siemMuteSource(w, r)
	if !ok {
		return
	}
	schedule, err := pg.SetSIEMReportSchedule(r.Context(), id, in.Weekly, in.Monthly, in.TZ)
	if err != nil {
		if errors.Is(err, db.ErrSecuritySourceNotFound) {
			sourceError(w, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, "자동 보고서 설정을 저장하지 못했습니다")
		return
	}
	go s.siemReports.scheduled(id) // it may wait for a report being made
	writeJSON(w, http.StatusOK, newSIEMReportScheduleView(schedule, time.Now()))
}

// openSIEMReport downloads a kept report and notes that it has been opened.
//
//	GET /api/purple/sources/{sourceID}/reports/{reportID}?format=md
func (s *Server) openSIEMReport(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	if format != "md" && format != "html" {
		writeErr(w, http.StatusBadRequest, "보고서 형식은 md 또는 html 로 골라 주세요")
		return
	}
	pg, id, reportID, ok := s.siemKeptReport(w, r)
	if !ok {
		return
	}
	kept, err := pg.OpenSIEMReport(r.Context(), id, reportID)
	if err != nil {
		writeSIEMReportErr(w, err, "보관한 보고서를 읽지 못했습니다")
		return
	}
	body := kept.Markdown
	if format == "html" {
		body = kept.HTML
	}
	writeSIEMReport(w, format, body, kept.Start, kept.End, siemZone(kept.OffsetMinutes))
}

// deleteSIEMReport deletes a kept report; it is not made again.
//
//	DELETE /api/purple/sources/{sourceID}/reports/{reportID}
func (s *Server) deleteSIEMReport(w http.ResponseWriter, r *http.Request) {
	pg, id, reportID, ok := s.siemKeptReport(w, r)
	if !ok {
		return
	}
	if err := pg.DeleteSIEMReport(r.Context(), id, reportID); err != nil {
		writeSIEMReportErr(w, err, "보관한 보고서를 지우지 못했습니다")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) siemKeptReport(w http.ResponseWriter, r *http.Request) (pg *db.DB, sourceID, reportID int64, ok bool) {
	reportID, ok = pathInt(r, "reportID")
	if !ok || reportID <= 0 {
		writeErr(w, http.StatusBadRequest, "보고서 ID를 확인해 주세요")
		return nil, 0, 0, false
	}
	pg, sourceID, ok = s.siemMuteSource(w, r)
	return pg, sourceID, reportID, ok
}

func writeSIEMReportErr(w http.ResponseWriter, err error, message string) {
	if errors.Is(err, db.ErrSIEMReportNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeErr(w, http.StatusInternalServerError, message)
}
