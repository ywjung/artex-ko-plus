package server

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/securitysource"
)

// The period report: what the SIEM overview shows for one period, with the
// reviews and blocks kept for it, as one document to file or hand on.

const (
	siemReportBlocks  = 20 // blocks listed; each one's effect takes a search
	siemReportReviews = 50 // triage reviews listed
	siemReportNames   = 5  // rules, paths or sources named in one cell
	siemReportTime    = "2006-01-02 15:04"
)

// siemReportRanges are the periods a report covers, as the document names them.
var siemReportRanges = map[string]string{"24h": "하루", "7d": "7일", "30d": "30일"}

var siemLevelLabels = map[string]string{"critical": "치명", "high": "높음", "medium": "중간", "low": "낮음", "informational": "정보"}

var siemVerdictLabels = map[string]string{"true_positive": "실제 공격", "false_positive": "오탐", "benign": "정상 활동", "test": "검증 트래픽"}

var siemGroupStateLabels = map[string]string{
	securitysource.TriageStateNew:        "새 탐지",
	securitysource.TriageStateReopened:   "다시 탐지됨",
	securitysource.TriageStateInProgress: "검토 중",
	securitysource.TriageStateClosed:     "닫힘",
	securitysource.TriageStateARTEX:      "ARTEX 진단",
}

var siemIncidentStateLabels = map[string]string{
	securitysource.TriageStateNew:        "새 사건",
	securitysource.TriageStateReopened:   "다시 이어짐",
	securitysource.TriageStateInProgress: "조사 중",
	securitysource.TriageStateClosed:     "종료",
}

var siemIngestLabels = map[string]string{
	securitysource.IngestReceiving: "수신 중",
	securitysource.IngestStopped:   "멈춤",
	securitysource.IngestSporadic:  "간헐적",
	securitysource.IngestEmpty:     "30일 동안 없음",
	securitysource.IngestError:     "읽기 실패",
}

var siemCoverageLabels = map[string]string{
	securitysource.CoverageValidated: "ARTEX 검증",
	securitysource.CoverageDetected:  "탐지됨",
	securitysource.CoverageRuleOnly:  "규칙만",
}

var siemTacticLabels = map[string]string{"reconnaissance": "정찰", "resource_development": "자원 개발", "initial_access": "초기 침투",
	"execution": "실행", "persistence": "지속성", "privilege_escalation": "권한 상승", "defense_evasion": "방어 회피",
	"credential_access": "자격 증명 접근", "discovery": "탐색", "lateral_movement": "내부 이동", "collection": "수집",
	"command_and_control": "명령·제어", "exfiltration": "유출", "impact": "영향"}

// siemReportBlock is a block in force during the period, with what the logs
// show of its address from when the proxy enforced it to when it, or the
// period, ended.
type siemReportBlock struct {
	*db.PracticeBlock
	effect *practiceBlockEffect
	err    error
}

type siemReport struct {
	source      string // the connection's name
	label       string // what the period is called; empty names its length
	generatedAt time.Time
	zone        *time.Location
	overview    *securitysource.Overview
	blocks      []siemReportBlock
	blockTotal  int
	blocksErr   error
}

// securitySourceReport downloads the period report.
//
//	GET /api/purple/sources/{sourceID}/report?format=md&range=7d&until=2026-12-21T15:00:00Z&tz=540
//
// format is md, or html for a page laid out for printing. range is 24h, 7d or
// 30d, the time up to until (RFC 3339, now when left out); tz and index are as
// for the overview.
func (s *Server) securitySourceReport(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	format := query.Get("format")
	if format != "md" && format != "html" {
		writeErr(w, http.StatusBadRequest, "보고서 형식은 md 또는 html 로 골라 주세요")
		return
	}
	period := cmp.Or(query.Get("range"), "7d")
	if siemReportRanges[period] == "" {
		writeErr(w, http.StatusBadRequest, "보고서 기간은 24h·7d·30d 중에서 골라 주세요")
		return
	}
	now := time.Now()
	until := now
	if raw := query.Get("until"); raw != "" {
		at, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "보고서가 끝나는 시각을 확인해 주세요")
			return
		}
		if at.After(now) {
			at = now // the rest of the day has not happened yet
		}
		until = at
	}
	offset, ok := siemOffset(w, r)
	if !ok {
		return
	}
	config, auth, ok := s.siemSource(w, r)
	if !ok {
		return
	}
	id, _ := pathInt(r, "sourceID")
	source, err := s.m.pg.GetSecuritySource(r.Context(), id)
	if err != nil {
		sourceError(w, err)
		return
	}
	source.Config = config
	out, err := s.readSIEMReport(r.Context(), source, auth, securitysource.OverviewRequest{Range: period, Now: until,
		Index: query.Get("index"), OffsetMinutes: offset})
	if err != nil {
		writeSIEM(w, nil, err)
		return
	}
	doc := out.document()
	body := doc.Markdown()
	if format == "html" {
		body = doc.HTML()
	}
	writeSIEMReport(w, format, body, out.overview.Start, out.overview.End, out.zone)
}

// readSIEMReport reads what a report of the period req gives says.
func (s *Server) readSIEMReport(ctx context.Context, source *db.SecuritySource, auth securitysource.Credentials,
	req securitysource.OverviewRequest) (*siemReport, error) {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	req.Runs, req.Ingest, req.Coverage = s.siemRuns(ctx), true, true
	req.Retro, req.Rules = true, siemRules
	overview, err := securitysource.OpenSearchOverview(ctx, source.Config, auth, req)
	if err != nil {
		return nil, err
	}
	s.joinSIEMDetectors(ctx, source.ID, source.Config.BaseURL, overview)
	s.joinSIEMTriage(ctx, source.ID, overview)
	s.joinSIEMIncidents(ctx, source.ID, overview)
	out := &siemReport{source: source.Name, generatedAt: time.Now(), zone: siemZone(req.OffsetMinutes), overview: overview}
	out.blocks, out.blockTotal, out.blocksErr = siemReportBlocksOf(ctx, s.m.pg, source.ID, source.Config, auth, overview.Start, overview.End)
	if out.blocksErr != nil {
		log.Printf("[siem] report: reading the practice blocks: %v", out.blocksErr)
	}
	return out, nil
}

// writeSIEMReport sends a report's document, md or html, as a download.
func writeSIEMReport(w http.ResponseWriter, format, body string, start, end time.Time, zone *time.Location) {
	contentType := "text/markdown; charset=utf-8"
	if format == "html" {
		contentType = "text/html; charset=utf-8"
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", contentType)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", `attachment; filename="siem-report-`+start.In(zone).Format("20060102")+"-"+
		end.In(zone).Add(-time.Second).Format("20060102")+"."+format+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

// siemZone is the viewer's time zone, named as its offset.
func siemZone(offset int) *time.Location {
	sign, minutes := "+", offset
	if offset < 0 {
		sign, minutes = "-", -offset
	}
	return time.FixedZone(fmt.Sprintf("UTC%s%02d:%02d", sign, minutes/60, minutes%60), offset*60)
}

// siemReportBlocksOf reads the connection's blocks in force from start to
// end, and what the logs show of the first siemReportBlocks.
func siemReportBlocksOf(ctx context.Context, pg *db.DB, sourceID int64, config securitysource.Config, auth securitysource.Credentials,
	start, end time.Time) ([]siemReportBlock, int, error) {
	found, err := pg.ListPracticeBlocksBetween(ctx, sourceID, start, end)
	if err != nil {
		return nil, 0, err
	}
	out := make([]siemReportBlock, 0, min(len(found), siemReportBlocks))
	for _, b := range found[:min(len(found), siemReportBlocks)] {
		item := siemReportBlock{PracticeBlock: b}
		if b.AppliedAt != nil {
			from, to := *b.AppliedAt, b.End()
			if from.Before(start) {
				from = start
			}
			if to.After(end) {
				to = end
			}
			item.effect, item.err = practiceBlockEffectOf(ctx, config, auth, b.IP, from, to)
		}
		out = append(out, item)
	}
	return out, len(found), nil
}

func (r *siemReport) at(t time.Time) string { return t.In(r.zone).Format(siemReportTime) }

func (r *siemReport) atOrDash(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return r.at(*t)
}

// document writes the report. A part whose data could not be read says so
// rather than being left out, so that a gap is never taken for "none".
func (r *siemReport) document() *report.Document {
	o := r.overview
	doc := &report.Document{Title: "SIEM " + cmp.Or(r.label, "기간") + " 보고서"}
	index := cmp.Or(o.Index, "전체")
	doc.List(
		fmt.Sprintf("기간: %s ~ %s (%s, %s)", r.at(o.Start), r.at(o.End), cmp.Or(r.label, siemReportRanges[o.Range]), r.zone),
		"로그 연결: "+r.source,
		"인덱스: "+index,
		fmt.Sprintf("만든 시각: %s (분류 상태는 이 시각 기준)", r.at(r.generatedAt)),
	)

	doc.Section("요약")
	doc.Subsection("확인할 점")
	if points := r.points(); len(points) > 0 {
		doc.List(points...)
	} else {
		doc.Para("먼저 확인할 것이 남아 있지 않습니다.")
	}
	r.numbers(doc)
	r.daily(doc)
	r.scope(doc)

	d := o.Detections
	doc.Section("사건")
	doc.Para("한 출발지의 탐지가 1시간 넘게 끊기지 않고 이어지면 사건 하나로 묶었습니다. ARTEX 진단 요청은 뺍니다.")
	if d == nil {
		doc.Para(siemReportNoDetections)
	} else {
		r.incidents(doc, d)
	}
	doc.Section("탐지 규칙")
	if d == nil {
		doc.Para(siemReportNoDetections)
	} else {
		r.rules(doc, d)
	}
	doc.Section("탐지 분류 현황")
	if d == nil {
		doc.Para(siemReportNoDetections)
	} else {
		r.triage(doc, d)
	}
	doc.Section("출발지별 위험도")
	if d == nil {
		doc.Para(siemReportNoDetections)
	} else {
		r.attackers(doc, d)
	}
	doc.Section("이상 징후")
	r.anomalies(doc)
	doc.Section("실습 프록시 차단")
	r.blocked(doc)
	doc.Section("MITRE ATT&CK 커버리지")
	r.coverage(doc)
	doc.Section("로그 수집 상태")
	r.ingest(doc)

	doc.Section("읽는 법과 한계")
	notes := []string{
		"성공 응답은 정찰이 아닌 중간 등급 이상의 공격 시도가 2xx로 응답받은 수입니다. 침해가 확정됐다는 뜻은 아닙니다.",
		"공격 연쇄는 정찰, 공격 시도, 성공 응답이 30분 안에 차례로 이어진 사건입니다.",
		"비밀번호 대입 뒤 로그인은 한 출발지가 같은 계정에 10번 이상(여러 출발지가 함께 노린 계정이면 3번 이상), 또는 계정 10개 이상에 실패한 뒤 로그인한 것입니다. 비밀번호를 맞힌 것인지 계정 주인인지는 로그만으로 가릴 수 없습니다.",
		"위험도는 탐지·이상 징후·성공 응답을 더한 0~100점이고, 60점부터 높음입니다.",
		"대응 시간은 ARTEX에 사건 분류를 저장한 시각으로 잽니다. 처리 시작은 처음 조사 중이나 종료로 바꾼 때이고, 다시 이어져 또 종료했으면 마지막 종료까지입니다. 탐지 분류의 묶음만 모두 닫은 사건은 마지막 묶음을 닫은 때를 종료로 봅니다.",
		"로그와 탐지 결과는 보관 기간이 지나면 지워집니다. 지난 기간의 보고서는 그때 남아 있는 로그로만 만듭니다.",
	}
	if d != nil && d.Retro != nil {
		switch {
		case d.Retro.Rules > 0:
			notes = append(notes, fmt.Sprintf("소급 탐지는 탐지기가 놓쳤거나 탐지 결과가 지워진 요청을, 보고서를 만들 때 지금 규칙 %d개로 저장된 로그를 다시 검사해 찾은 것입니다.", d.Retro.Rules))
			if d.Retro.Truncated {
				notes = append(notes, "규칙에 걸리는 요청이 많아 소급 탐지는 최근 것부터 일부만 셌습니다. 기간을 좁혀 다시 만들면 정확해집니다.")
			}
			if d.Retro.Note != "" {
				notes = append(notes, "소급 탐지: "+d.Retro.Note)
			}
		default:
			notes = append(notes, "저장된 로그를 지금 규칙으로 다시 검사하지 못해, 남아 있는 탐지 결과만 셌습니다: "+cmp.Or(d.Retro.Note, "검사할 규칙이 없습니다"))
		}
	}
	if o.Approximate {
		notes = append(notes, "필드 구성이 다른 인덱스를 나눠 조회해 더했으므로 상위 목록과 고유 값 수는 근삿값입니다.")
	}
	if d != nil && d.Truncated {
		notes = append(notes, "탐지 결과가 조회 한도를 넘어 일부만 셌습니다. 기간을 좁혀 다시 만들면 정확해집니다.")
	}
	if d != nil && d.Missing > 0 {
		notes = append(notes, fmt.Sprintf("원본 문서가 지워진 탐지 %s건은 뺐습니다.", siemCount(d.Missing)))
	}
	for _, w := range o.Warnings {
		notes = append(notes, "조회 경고: "+w)
	}
	doc.List(notes...)
	return doc
}

const siemReportNoDetections = "탐지 로그 유형을 지정한 경보 스트림이 없거나 탐지 결과를 읽지 못해 채우지 못했습니다."

// points are what is still open, those to look at first on top.
func (r *siemReport) points() []string {
	o, out := r.overview, []string{}
	add := func(n int, format string) {
		if n > 0 {
			out = append(out, fmt.Sprintf(format, siemCount(n)))
		}
	}
	if d := o.Detections; d != nil {
		chains, signIns, open, groups, risky := 0, 0, 0, 0, 0
		for _, i := range d.Incidents {
			if i.State != securitysource.TriageStateClosed {
				open++
				if i.Chain != nil {
					chains++
				}
				if len(i.SignIns) > 0 {
					signIns++
				}
			}
		}
		for _, g := range d.Groups {
			if g.State != securitysource.TriageStateClosed && g.State != securitysource.TriageStateARTEX {
				groups++
			}
		}
		for _, a := range d.Attackers {
			if a.Risk.Score >= securitysource.RiskHigh && !a.ARTEXOnly() {
				risky++
			}
		}
		add(signIns, "비밀번호 대입 뒤 로그인에 성공한 사건 %s건")
		add(chains, "종료하지 않은 공격 연쇄 %s건")
		add(open, "종료하지 않은 사건 %s건")
		add(groups, "닫지 않은 탐지 묶음 %s개")
		add(risky, "위험도가 높은 출발지 %s곳")
		if w := d.Watch; w != nil {
			switch {
			case w.Detectors == 0:
				out = append(out, "켜진 탐지기가 없어 지금 들어오는 로그를 검사하지 않음")
			case w.Missed > 0:
				out = append(out, fmt.Sprintf("탐지기가 켜져 있는데도 탐지 결과에서 빠진 요청 %s건", siemCount(w.Missed)))
			}
			if n := len(w.Stopped); n > 0 && w.Detectors > 0 {
				out = append(out, fmt.Sprintf("이 기간에 꺼져 지금도 꺼져 있는 탐지기 %s개", siemCount(n)))
			}
			if n := len(w.Deleted); n > 0 && w.Detectors > 0 {
				out = append(out, fmt.Sprintf("이 기간에 지워진 탐지기 %s개", siemCount(n)))
			}
			if from, to := r.unchecked(); from.Before(to) {
				out = append(out, fmt.Sprintf("탐지 규칙으로 검사하지 못한 로그: %s ~ %s", r.at(from), r.at(to)))
			}
		}
	} else {
		out = append(out, "탐지 결과를 읽지 못해 탐지·사건·분류를 채우지 못함")
	}
	stopped, failed := []string{}, []string{}
	for _, s := range o.Ingest {
		switch s.Status {
		case securitysource.IngestStopped:
			stopped = append(stopped, s.Name())
		case securitysource.IngestError:
			failed = append(failed, s.Name())
		}
	}
	if len(stopped) > 0 {
		out = append(out, "로그 수집이 멈춘 스트림: "+strings.Join(stopped, ", "))
	}
	if len(failed) > 0 {
		out = append(out, "상태를 읽지 못한 스트림: "+strings.Join(failed, ", "))
	}
	for _, b := range r.blocks {
		if b.effect != nil && b.effect.Passed > 0 {
			out = append(out, fmt.Sprintf("%s: 차단한 뒤에도 막히지 않은 요청 %s건", b.IP, siemCount(b.effect.Passed)))
		}
	}
	return out
}

// numbers is the summary tiles, beside the same length of time before.
func (r *siemReport) numbers(doc *report.Document) {
	o := r.overview
	doc.Subsection("주요 수치")
	rows := [][]string{}
	if l := o.Logs; l != nil {
		var p *securitysource.OverviewPeriod
		// With no request before there is nothing to compare with.
		if l.Baseline != nil && l.Baseline.Previous.Total > 0 {
			p = &l.Baseline.Previous
		}
		row := func(name string, now *int, before func(*securitysource.OverviewPeriod) *int) {
			if now == nil {
				rows = append(rows, []string{name, "필드 없음", "-", "-"})
				return
			}
			var was *int
			if p != nil {
				was = before(p)
			}
			if was == nil {
				rows = append(rows, []string{name, siemCount(*now), "-", "-"})
				return
			}
			change := siemCount(*now - *was)
			if *now > *was {
				change = "+" + change
			}
			rows = append(rows, []string{name, siemCount(*now), siemCount(*was), change})
		}
		row("요청", &l.Total, func(p *securitysource.OverviewPeriod) *int { return &p.Total })
		row("출발지 IP", l.Sources, func(p *securitysource.OverviewPeriod) *int { return p.Sources })
		row("4xx 응답", l.ClientErrors, func(p *securitysource.OverviewPeriod) *int { return p.ClientErrors })
		row("5xx 응답", l.ServerErrors, func(p *securitysource.OverviewPeriod) *int { return p.ServerErrors })
		row("인증 실패(401·403)", l.AuthFailures, func(p *securitysource.OverviewPeriod) *int { return p.AuthFailures })
		if l.Artex != nil {
			rows = append(rows, []string{"그중 ARTEX 진단 요청", siemCount(*l.Artex), "-", "-"})
		}
	}
	if d := o.Detections; d != nil {
		found := func(n int) string { return cmp.Or(r.nothing(n), siemCount(n)) }
		rows = append(rows, []string{"탐지 결과", found(d.Total), "-", "-"})
		if d.Retro != nil && d.Retro.Count > 0 {
			rows = append(rows, []string{"그중 소급 탐지", siemCount(d.Retro.Count), "-", "-"})
		}
		rows = append(rows, []string{"사건", found(d.IncidentTotal), "-", "-"})
	}
	if len(rows) == 0 {
		doc.Para("읽을 수 있는 감사 로그와 탐지 결과가 없습니다.")
		return
	}
	doc.Table([]report.Column{{Name: "항목"}, {Name: "이번 기간", Right: true}, {Name: "직전 같은 길이 기간", Right: true},
		{Name: "차이", Right: true}}, rows)
	if o.Logs != nil && o.Logs.Baseline != nil && o.Logs.Baseline.Previous.Total == 0 {
		doc.Para("직전 기간에는 남아 있는 로그가 없어 비교하지 않았습니다.")
	}
}

// What a report says instead of 0 where nothing could have been found.
const (
	siemReportNoLogs    = "로그 없음"
	siemReportUnchecked = "검사 안 함"
)

// rechecked is whether the stored logs were checked again with the rules.
func (r *siemReport) rechecked() bool {
	d := r.overview.Detections
	return d != nil && d.Retro != nil && d.Retro.Rules > 0
}

// unchecked is the part of the period no rule was run over, as far as is
// known: what came before the detectors were enabled, unless the stored logs
// were checked again. Empty when there is none, or the detectors are unknown.
func (r *siemReport) unchecked() (from, to time.Time) {
	o := r.overview
	if o.Detections == nil || o.Detections.Watch == nil || r.rechecked() || (o.Logs != nil && o.Logs.Total == 0) {
		return
	}
	since := o.Detections.Watch.Since
	switch {
	case since != nil:
		if since.After(o.Start) {
			from, to = o.Start, *since
		}
	case o.Detections.Watch.Detectors == 0:
		from, to = o.Start, o.End
	}
	if to.After(o.End) {
		to = o.End
	}
	return
}

// nothing is what stands for a period's count of 0 that does not mean "none":
// no logs, or none of them checked. Empty when the count holds.
func (r *siemReport) nothing(n int) string {
	if n > 0 {
		return ""
	}
	if l := r.overview.Logs; l != nil && l.Total == 0 {
		return siemReportNoLogs
	}
	if from, to := r.unchecked(); from.Before(to) && from.Equal(r.overview.Start) && to.Equal(r.overview.End) {
		return siemReportUnchecked
	}
	return ""
}

// none is the line of a part with nothing in it, saying so when that is only
// because nothing was looked at.
func (r *siemReport) none(text string) string {
	switch r.nothing(0) {
	case siemReportNoLogs:
		return "이 기간에 남아 있는 로그가 없어 알 수 없습니다."
	case siemReportUnchecked:
		return "이 기간의 로그를 탐지 규칙으로 검사하지 못해 알 수 없습니다."
	}
	return text
}

type siemReportDay struct{ requests, client, server, detections, high, retro int }

// checked says how the rules were run over the day's logs, from start to end.
func (r *siemReport) checked(d *siemReportDay, start, end time.Time) string {
	o := r.overview
	if o.Logs != nil && d.requests == 0 && d.detections == 0 {
		return siemReportNoLogs
	}
	if o.Detections == nil {
		return "-"
	}
	again := r.rechecked()
	w := o.Detections.Watch
	switch {
	case w == nil && again:
		return "소급"
	case w == nil || (w.Since == nil && w.Detectors > 0):
		return "알 수 없음"
	case w.Since != nil && !w.Since.After(start):
		if d.retro > 0 {
			return "실시간 · 빠진 것 있음"
		}
		return "실시간"
	case w.Since != nil && w.Since.Before(end):
		if again {
			return "소급 + 실시간"
		}
		return "실시간 일부"
	case again:
		return "소급"
	case d.detections > 0:
		return "이전 탐지기"
	}
	return siemReportUnchecked
}

// scope says which of the period's logs the rules were run over, and when: a
// day checked only now is one on which nobody would have been told.
func (r *siemReport) scope(doc *report.Document) {
	o := r.overview
	d := o.Detections
	if d == nil || (o.Logs != nil && o.Logs.Total == 0) {
		return
	}
	before := "저장된 로그를 지금 규칙으로 다시 검사하지 못했으므로, 그 전에는 이전 탐지기가 찾아 남아 있는 것만 있습니다."
	if r.rechecked() {
		before = "그 전 로그는 이 보고서를 만들 때 지금 규칙으로 다시 검사했습니다(소급). 그때는 알림이 가지 않았을 수 있습니다."
		if d.Retro.Truncated {
			before += " 다만 규칙에 걸리는 요청이 많아 오래된 쪽은 일부만 검사했습니다."
		}
	}
	w := d.Watch
	switch {
	case w == nil:
		doc.Para("검사 범위: 탐지기 목록을 읽지 못해, 탐지기가 언제부터 로그를 실시간으로 검사했는지 알 수 없습니다.")
	case w.Detectors == 0:
		doc.Para("검사 범위: 켜진 탐지기가 없습니다. 남아 있는 탐지 결과는 이전 탐지기가 찾은 것입니다.")
	case w.Since == nil:
		doc.Para("검사 범위: 탐지기가 켜진 시각을 읽지 못해, 언제부터 로그를 실시간으로 검사했는지 알 수 없습니다.")
	case !w.Since.After(o.Start):
		doc.Para("검사 범위: 기간 내내 탐지기가 켜져 있었습니다.")
	case w.Since.Before(o.End):
		doc.Para(fmt.Sprintf("검사 범위: 지금 탐지기는 %s부터 켜져 있습니다. %s", r.at(*w.Since), before))
	default:
		doc.Para(fmt.Sprintf("검사 범위: 지금 탐지기는 이 기간이 끝난 뒤(%s)에 켰습니다. %s", r.at(*w.Since), before))
	}
	if w != nil && len(w.Stopped) > 0 && w.Detectors > 0 {
		doc.Para("다음 탐지기는 이 기간에 꺼져 지금도 꺼져 있습니다. 꺼진 뒤의 로그는 그 탐지기의 규칙으로 검사하지 않았습니다.")
		items := make([]string, len(w.Stopped))
		for i, d := range w.Stopped {
			items[i] = fmt.Sprintf("%s: %s부터, 규칙 %s개", cmp.Or(d.Name, d.ID), r.at(d.At), siemCount(d.Rules))
		}
		doc.List(items...)
	}
	if w != nil && len(w.Deleted) > 0 && w.Detectors > 0 {
		doc.Para("다음 탐지기는 이 기간에 지워졌습니다. 그 뒤의 로그는 그 탐지기의 규칙으로 검사하지 않았습니다.")
		items := make([]string, len(w.Deleted))
		for i, d := range w.Deleted {
			items[i] = fmt.Sprintf("%s: 마지막 확인 %s, 없어진 것을 확인 %s, 규칙 %s개", cmp.Or(d.Name, d.ID), r.at(d.SeenAt), r.at(d.At), siemCount(d.Rules))
		}
		doc.List(items...)
	}
}

// daily adds the timelines up by the viewer's day. Their bars start on the
// viewer's day boundaries, so none falls in two days.
func (r *siemReport) daily(doc *report.Document) {
	o := r.overview
	if o.Range == "24h" {
		return
	}
	days := map[string]*siemReportDay{}
	// Every day of the period, so that one without logs shows as such.
	for at := o.Start; at.Before(o.End); at = at.Add(time.Hour) {
		days[at.In(r.zone).Format(time.DateOnly)] = &siemReportDay{}
	}
	days[o.End.Add(-time.Second).In(r.zone).Format(time.DateOnly)] = &siemReportDay{}
	day := func(at time.Time) *siemReportDay {
		if at.Before(o.Start) {
			at = o.Start // the first bar is cut to the period
		}
		return days[at.In(r.zone).Format(time.DateOnly)]
	}
	if o.Logs != nil {
		for _, b := range o.Logs.Timeline {
			if d := day(b.Time); d != nil {
				d.requests += b.Total
				d.client += b.ClientErrors
				d.server += b.ServerErrors
			}
		}
	}
	if o.Detections != nil {
		for _, b := range o.Detections.Timeline {
			if d := day(b.Time); d != nil {
				d.detections += b.Total
				d.high += b.Levels["high"] + b.Levels["critical"]
				d.retro += b.Retro
			}
		}
	}
	names := make([]string, 0, len(days))
	for name := range days {
		names = append(names, name)
	}
	slices.Sort(names)
	cell := func(known bool, n int) string {
		if !known {
			return "-"
		}
		return siemCount(n)
	}
	rows := make([][]string, 0, len(names))
	for _, name := range names {
		d := days[name]
		// The period's part of the day.
		start, _ := time.ParseInLocation(time.DateOnly, name, r.zone)
		end := start.AddDate(0, 0, 1)
		if start.Before(o.Start) {
			start = o.Start
		}
		if end.After(o.End) {
			end = o.End
		}
		checked := r.checked(d, start, end)
		found := o.Detections != nil && checked != siemReportNoLogs && checked != siemReportUnchecked
		rows = append(rows, []string{name, cell(o.Logs != nil, d.requests), cell(o.Logs != nil, d.client), cell(o.Logs != nil, d.server),
			cell(found, d.detections), cell(found, d.high), checked})
	}
	doc.Subsection("날짜별 추이")
	doc.Table([]report.Column{{Name: "날짜"}, {Name: "요청", Right: true}, {Name: "4xx", Right: true}, {Name: "5xx", Right: true},
		{Name: "탐지", Right: true}, {Name: "높음 이상 탐지", Right: true}, {Name: "탐지 규칙 검사"}}, rows)
	if start := o.Start.In(r.zone); start.Hour() != 0 || start.Minute() != 0 {
		doc.Para("첫날과 마지막 날은 기간에 든 시간만 셌습니다.")
	}
}

func siemReportTerms(terms []securitysource.OverviewTerm) string {
	parts := make([]string, 0, siemReportNames)
	for _, t := range terms[:min(len(terms), siemReportNames)] {
		parts = append(parts, fmt.Sprintf("%s (%s)", t.Key, siemCount(t.Count)))
	}
	if n := len(terms) - siemReportNames; n > 0 {
		parts = append(parts, fmt.Sprintf("외 %d개", n))
	}
	return cmp.Or(strings.Join(parts, ", "), "-")
}

// siemReportOutcomes is how requests were answered, leaving zeros out.
func siemReportOutcomes(o securitysource.OverviewOutcomes) string {
	parts := []string{}
	for _, p := range []struct {
		label string
		n     int
	}{{"2xx", o.OK}, {"4xx", o.Rejected}, {"5xx", o.Error}, {"차단", o.Blocked}, {"기타", o.Other}} {
		if p.n > 0 {
			parts = append(parts, p.label+" "+siemCount(p.n))
		}
	}
	return cmp.Or(strings.Join(parts, " · "), "-")
}

func siemReportSuccess(o securitysource.OverviewOutcomes) string {
	if o.Large > 0 {
		return fmt.Sprintf("%s (큰 응답 %s)", siemCount(o.Success), siemCount(o.Large))
	}
	return siemCount(o.Success)
}

func siemReportState(labels map[string]string, state string, review *securitysource.DetectionTriage) string {
	label := cmp.Or(labels[state], state)
	if state == securitysource.TriageStateClosed && review != nil && review.Verdict != "" {
		label += " · " + cmp.Or(siemVerdictLabels[review.Verdict], review.Verdict)
	}
	return label
}

func (r *siemReport) incidents(doc *report.Document, d *securitysource.OverviewDetections) {
	if len(d.Incidents) == 0 {
		doc.Para(r.none("이 기간에 사건이 없습니다."))
		return
	}
	rows := make([][]string, 0, len(d.Incidents))
	for _, i := range d.Incidents {
		stage := siemStage(i.Stage)
		if i.Chain != nil {
			stage += " · 공격 연쇄"
		}
		if len(i.SignIns) > 0 {
			stage += " · " + siemSignIns(i.SignIns, r.at)
		}
		rules := make([]securitysource.OverviewTerm, len(i.Rules))
		for n, rule := range i.Rules {
			rules[n] = securitysource.OverviewTerm{Key: rule.Rule, Count: rule.Count}
		}
		var review *securitysource.DetectionTriage
		note := "-"
		if i.Review != nil {
			review = &i.Review.DetectionTriage
			note = cmp.Or(review.Note, "-")
		}
		took := siemReportHandling(i.Handling)
		if i.Late {
			took = "소급 탐지"
		}
		rows = append(rows, []string{r.at(i.Start) + " ~ " + r.at(i.End), i.SourceIP, stage, siemCount(i.Risk.Score), siemCount(i.Count),
			siemReportSuccess(i.Outcomes), siemReportTerms(rules), siemReportState(siemIncidentStateLabels, i.State, review),
			took, note})
	}
	doc.Table([]report.Column{{Name: "시간"}, {Name: "출발지"}, {Name: "진행"}, {Name: "위험도", Right: true}, {Name: "탐지", Right: true},
		{Name: "성공 응답", Right: true}, {Name: "규칙"}, {Name: "상태"}, {Name: "첫 탐지부터"}, {Name: "메모"}}, rows)
	if d.IncidentTotal > len(d.Incidents) {
		doc.Para(fmt.Sprintf("사건 %s건 중 먼저 볼 %s건만 적었습니다.", siemCount(d.IncidentTotal), siemCount(len(d.Incidents))))
	}
	r.handling(doc, d.Incidents)
}

// siemReportHandling is how long after an incident's first detection an
// analyst took it up and closed it.
func siemReportHandling(h *securitysource.IncidentHandling) string {
	parts := []string{}
	if h != nil && h.Started != nil && (h.Closed == nil || h.Closed.After(*h.Started)) {
		parts = append(parts, "처리 시작 "+siemReportElapsed(h.Started.Sub(h.Detected)))
	}
	if h != nil && h.Closed != nil {
		parts = append(parts, "종료 "+siemReportElapsed(h.Closed.Sub(h.Detected)))
	}
	return cmp.Or(strings.Join(parts, " · "), "-")
}

func siemReportElapsed(d time.Duration) string {
	if d < time.Minute {
		return "1분 미만"
	}
	return siemElapsed(d)
}

// handling is how long the incidents listed took to be taken up and closed,
// and how long the oldest still open has waited. The median rather than the
// mean: one incident left over a holiday would hide how the rest went. One
// no detector reported when it began is left out: nobody could have known.
func (r *siemReport) handling(doc *report.Document, incidents []securitysource.OverviewIncident) {
	var started, closed, chains []time.Duration
	open, oldest, late := 0, r.generatedAt, 0
	for _, i := range incidents {
		if i.Late {
			late++
			continue
		}
		detected := i.Start
		if h := i.Handling; h != nil {
			detected = h.Detected
			if h.Started != nil {
				started = append(started, h.Started.Sub(detected))
			}
			if h.Closed != nil {
				closed = append(closed, h.Closed.Sub(detected))
				if i.Chain != nil {
					chains = append(chains, h.Closed.Sub(detected))
				}
			}
		}
		if i.State != securitysource.TriageStateClosed {
			open++
			if detected.Before(oldest) {
				oldest = detected
			}
		}
	}
	doc.Subsection("대응 시간")
	if len(started)+len(closed) == 0 {
		doc.Para("처리를 시작하거나 종료한 사건이 없어 계산하지 않았습니다.")
	} else {
		rows := [][]string{}
		for _, row := range []struct {
			name string
			took []time.Duration
		}{{"첫 탐지 → 처리 시작", started}, {"첫 탐지 → 종료", closed}, {"그중 공격 연쇄 → 종료", chains}} {
			if len(row.took) == 0 {
				rows = append(rows, []string{row.name, "0", "-", "-"})
				continue
			}
			slices.Sort(row.took)
			n := len(row.took)
			median := (row.took[(n-1)/2] + row.took[n/2]) / 2
			rows = append(rows, []string{row.name, siemCount(n), siemReportElapsed(median), siemReportElapsed(row.took[n-1])})
		}
		doc.Table([]report.Column{{Name: "구간"}, {Name: "사건", Right: true}, {Name: "중앙값", Right: true}, {Name: "가장 긴 것", Right: true}}, rows)
	}
	if open > 0 {
		doc.Para(fmt.Sprintf("종료하지 않은 사건 %s건 중 가장 오래된 것은 첫 탐지 뒤 %s 지났습니다.", siemCount(open),
			siemReportElapsed(r.generatedAt.Sub(oldest))))
	}
	if late > 0 {
		doc.Para(fmt.Sprintf("소급 탐지로 시작한 사건 %s건은 탐지된 때를 알 수 없어 대응 시간에서 뺐습니다.", siemCount(late)))
	}
}

func (r *siemReport) rules(doc *report.Document, d *securitysource.OverviewDetections) {
	if len(d.Rules) == 0 {
		doc.Para(r.none("이 기간에 걸린 규칙이 없습니다."))
		return
	}
	rows := make([][]string, 0, len(d.Rules))
	for _, rule := range d.Rules {
		rows = append(rows, []string{rule.Name, cmp.Or(siemLevelLabels[rule.Level], "알 수 없음"), siemCount(rule.Count), siemCount(rule.Retro), siemCount(rule.Artex),
			siemReportOutcomes(rule.Outcomes), siemReportSuccess(rule.Outcomes), siemReportTerms(rule.Sources), r.at(rule.Last)})
	}
	doc.Table([]report.Column{{Name: "규칙"}, {Name: "등급"}, {Name: "탐지", Right: true}, {Name: "그중 소급", Right: true}, {Name: "그중 ARTEX 진단", Right: true},
		{Name: "응답"}, {Name: "성공 응답", Right: true}, {Name: "많이 걸린 출발지"}, {Name: "마지막"}}, rows)
}

func (r *siemReport) triage(doc *report.Document, d *securitysource.OverviewDetections) {
	if len(d.Groups) == 0 {
		doc.Para(r.none("이 기간에 분류할 탐지가 없습니다."))
		return
	}
	type tally struct{ groups, matches int }
	counts := map[string]*tally{}
	order := []string{}
	reviewed := []securitysource.OverviewDetectionGroup{}
	for _, g := range d.Groups { // in queue order, so the states come in it too
		label := siemReportState(siemGroupStateLabels, g.State, g.Triage)
		t := counts[label]
		if t == nil {
			t = &tally{}
			counts[label] = t
			order = append(order, label)
		}
		t.groups++
		t.matches += g.Count
		if g.Triage != nil && g.Triage.Status != securitysource.TriageOpen {
			reviewed = append(reviewed, g)
		}
	}
	doc.Para("규칙과 출발지가 같은 탐지를 한 묶음으로 셉니다.")
	rows := make([][]string, 0, len(order))
	for _, label := range order {
		rows = append(rows, []string{label, siemCount(counts[label].groups), siemCount(counts[label].matches)})
	}
	doc.Table([]report.Column{{Name: "상태"}, {Name: "묶음", Right: true}, {Name: "탐지", Right: true}}, rows)
	if d.GroupsTruncated {
		doc.Para(fmt.Sprintf("묶음이 많아 먼저 볼 %s개만 셌습니다.", siemCount(len(d.Groups))))
	}
	if len(reviewed) == 0 {
		return
	}
	slices.SortStableFunc(reviewed, func(a, b securitysource.OverviewDetectionGroup) int {
		return b.Triage.UpdatedAt.Compare(a.Triage.UpdatedAt)
	})
	doc.Subsection("분류 기록")
	rows = make([][]string, 0, min(len(reviewed), siemReportReviews))
	for _, g := range reviewed[:min(len(reviewed), siemReportReviews)] {
		rows = append(rows, []string{r.at(g.Triage.UpdatedAt), g.Rule, cmp.Or(g.SourceIP, "출발지 없음"), siemCount(g.Count),
			siemReportState(siemGroupStateLabels, g.State, g.Triage), cmp.Or(g.Triage.Note, "-")})
	}
	doc.Table([]report.Column{{Name: "분류한 시각"}, {Name: "규칙"}, {Name: "출발지"}, {Name: "탐지", Right: true}, {Name: "상태"},
		{Name: "메모"}}, rows)
	if len(reviewed) > siemReportReviews {
		doc.Para(fmt.Sprintf("분류 기록 %s개 중 최근 %d개만 적었습니다.", siemCount(len(reviewed)), siemReportReviews))
	}
}

func siemAnomalyNames(kinds []string) string {
	names := make([]string, len(kinds))
	for i, kind := range kinds {
		names[i] = cmp.Or(siemAnomalyLabels[kind], kind)
	}
	return cmp.Or(strings.Join(names, ", "), "-")
}

func (r *siemReport) attackers(doc *report.Document, d *securitysource.OverviewDetections) {
	if len(d.Attackers) == 0 {
		doc.Para(r.none("이 기간에 탐지되거나 이상 징후가 있는 출발지가 없습니다."))
		return
	}
	rows := make([][]string, 0, len(d.Attackers))
	for _, a := range d.Attackers {
		ip, stage := a.SourceIP, siemStage(a.Stage)
		if a.ARTEXOnly() {
			ip += " (ARTEX 진단)"
		}
		if len(a.SignIns) > 0 {
			stage += " · 비밀번호 대입 뒤 로그인"
		}
		rows = append(rows, []string{ip, siemCount(a.Risk.Score), stage, r.atOrDash(a.Recon), r.atOrDash(a.Attempt),
			r.atOrDash(a.Success), siemCount(a.Detections), siemReportSuccess(a.Outcomes), siemAnomalyNames(a.Anomalies)})
	}
	doc.Table([]report.Column{{Name: "출발지"}, {Name: "위험도", Right: true}, {Name: "진행"}, {Name: "정찰"}, {Name: "공격 시도"},
		{Name: "성공 응답 시각"}, {Name: "탐지", Right: true}, {Name: "성공 응답", Right: true}, {Name: "이상 징후"}}, rows)
	if d.AttackerTotal > len(d.Attackers) {
		doc.Para(fmt.Sprintf("출발지 %s곳 중 위험도가 높은 %s곳만 적었습니다.", siemCount(d.AttackerTotal), siemCount(len(d.Attackers))))
	}
}

func (r *siemReport) anomalies(doc *report.Document) {
	l := r.overview.Logs
	if l == nil {
		doc.Para("감사 로그 스트림이 없거나 읽지 못해 확인하지 못했습니다.")
		return
	}
	if len(l.Anomalies) == 0 {
		doc.Para("이 기간에 이상 징후가 없습니다.")
	} else {
		rows := make([][]string, 0, len(l.Anomalies))
		for _, a := range l.Anomalies {
			var notes []string
			switch a.Kind {
			case securitysource.AnomalyAccountAttack:
				notes = append(notes, "출발지 "+siemCount(a.SourceCount)+"곳")
				if a.Succeeded > 0 {
					notes = append(notes, fmt.Sprintf("실패하고 2xx도 받은 출발지 %s곳: %s", siemCount(a.Succeeded), siemTermNames(a.SucceededBy)))
				}
			case securitysource.AnomalyPasswordSpray:
				notes = append(notes, "계정 "+siemCount(a.Accounts)+"개")
				if a.Succeeded > 0 {
					notes = append(notes, fmt.Sprintf("2xx를 받은 계정 %s개: %s", siemCount(a.Succeeded), siemTermNames(a.SucceededBy)))
				}
			}
			switch {
			case a.ARTEXOnly():
				notes = append(notes, "모두 ARTEX 진단")
			case a.Artex > 0:
				notes = append(notes, "일부 ARTEX 진단 "+siemCount(a.Artex))
			}
			rows = append(rows, []string{cmp.Or(siemAnomalyLabels[a.Kind], a.Kind), cmp.Or(siemLevelLabels[a.Severity], a.Severity),
				cmp.Or(a.Subject, "-"), r.atOrDash(a.Time), siemCount(a.Count), cmp.Or(strings.Join(notes, " · "), "-")})
		}
		doc.Table([]report.Column{{Name: "종류"}, {Name: "정도"}, {Name: "대상"}, {Name: "시각"}, {Name: "건수", Right: true},
			{Name: "비고"}}, rows)
	}
	doc.Para("확인한 항목: " + siemAnomalyNames(l.AnomalyChecks))
}

func siemApprovedFrom(from string) string {
	switch {
	case from == "local":
		return "이 기기"
	case from == "cli":
		return "CLI"
	default:
		return cmp.Or(strings.TrimPrefix(from, "remote "), "-")
	}
}

func (r *siemReport) blocked(doc *report.Document) {
	if r.blocksErr != nil {
		doc.Para("차단 기록을 읽지 못했습니다.")
		return
	}
	if len(r.blocks) == 0 {
		doc.Para("이 기간에 이 연결에서 승인한 차단이 없습니다.")
		return
	}
	rows := make([][]string, 0, len(r.blocks))
	for _, b := range r.blocks {
		effect := "적용을 확인하지 못함"
		switch {
		case b.err != nil:
			effect = "로그로 확인하지 못함"
		case b.effect != nil && b.effect.Total == 0:
			effect = "이후 요청 없음"
		case b.effect != nil:
			effect = fmt.Sprintf("막힘 %s · 통과 %s", siemCount(b.effect.Blocked), siemCount(b.effect.Passed))
		}
		until := r.at(b.End())
		if b.RevokedAt != nil && b.RevokedAt.Before(b.Until) {
			until += " (해제)"
		}
		rows = append(rows, []string{b.IP, r.at(b.CreatedAt), siemApprovedFrom(b.ApprovedFrom), r.atOrDash(b.AppliedAt), until, effect,
			cmp.Or(b.Reason, "-")})
	}
	doc.Table([]report.Column{{Name: "출발지"}, {Name: "승인"}, {Name: "승인한 곳"}, {Name: "적용"}, {Name: "끝"},
		{Name: "기간 안의 효과"}, {Name: "이유"}}, rows)
	if r.blockTotal > len(r.blocks) {
		doc.Para(fmt.Sprintf("차단 %s건 중 먼저 승인한 %s건만 적었습니다.", siemCount(r.blockTotal), siemCount(len(r.blocks))))
	}
}

func (r *siemReport) coverage(doc *report.Document) {
	var c *securitysource.OverviewCoverage
	if r.overview.Detections != nil {
		c = r.overview.Detections.Coverage
	}
	if c == nil {
		doc.Para("켜진 탐지기의 규칙을 읽지 못해 채우지 못했습니다.")
		return
	}
	counts := map[string]int{}
	rows := make([][]string, 0, len(c.Techniques))
	for _, t := range c.Techniques {
		counts[t.Status]++
		tactics := make([]string, len(t.Tactics))
		for i, tactic := range t.Tactics {
			tactics[i] = cmp.Or(siemTacticLabels[tactic], tactic)
		}
		matches, rules := 0, []string{}
		for _, rule := range t.Rules {
			matches += rule.Count
			// A rule set up again has a second ID under the same name.
			if !slices.Contains(rules, rule.Name) {
				rules = append(rules, rule.Name)
			}
		}
		rows = append(rows, []string{cmp.Or(strings.Join(tactics, ", "), "-"), t.ID, cmp.Or(siemCoverageLabels[t.Status], t.Status),
			siemCount(matches), strings.Join(rules, ", ")})
	}
	if c.Read {
		doc.Para(fmt.Sprintf("켜진 탐지기 %d개의 규칙 %d개가 기법 %d개를 다룹니다: ARTEX 검증 %d개, 탐지됨 %d개, 규칙만 있음 %d개.",
			c.Detectors, c.Rules, len(c.Techniques), counts[securitysource.CoverageValidated], counts[securitysource.CoverageDetected],
			counts[securitysource.CoverageRuleOnly]))
	} else {
		doc.Para("규칙 정의를 읽지 못해 이 기간에 걸린 규칙이 다루는 기법만 적었습니다. 걸리지 않은 규칙의 기법은 빠져 있습니다.")
	}
	if len(rows) > 0 {
		doc.Table([]report.Column{{Name: "전술"}, {Name: "기법"}, {Name: "상태"}, {Name: "탐지", Right: true}, {Name: "규칙"}}, rows)
	}
	if len(c.Untagged) > 0 {
		names := make([]string, len(c.Untagged))
		for i, rule := range c.Untagged {
			names[i] = rule.Name
		}
		doc.Para("기법 표시가 없는 규칙: " + strings.Join(names, ", "))
	}
}

func (r *siemReport) ingest(doc *report.Document) {
	if len(r.overview.Ingest) == 0 {
		doc.Para("확인할 스트림이 없습니다.")
		return
	}
	doc.Para(fmt.Sprintf("%s 기준입니다.", r.at(r.overview.End)))
	rows := make([][]string, 0, len(r.overview.Ingest))
	for _, s := range r.overview.Ingest {
		rhythm := "-"
		if s.Last != nil {
			rhythm = fmt.Sprintf("%d/24시간 · %s건", s.ActiveHours, siemCount(s.Count))
		}
		rows = append(rows, []string{s.Stream, cmp.Or(s.Label, "-"), cmp.Or(siemIngestLabels[s.Status], s.Status), r.atOrDash(s.Last), rhythm})
	}
	doc.Table([]report.Column{{Name: "스트림"}, {Name: "이름"}, {Name: "상태"}, {Name: "마지막 수신"},
		{Name: "마지막 수신까지 24시간"}}, rows)
}
