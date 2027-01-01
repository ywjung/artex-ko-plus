package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

// SIEM detection triage: the overview groups a connection's detections by
// rule and source address, and an analyst marks each group in progress or
// closes it with a verdict (real attack, false positive, benign activity, or
// test traffic). The review lives in the app, not in OpenSearch: the
// connection's account only reads. A closed group opens again when the rule
// matches that source after the latest match the analyst saw.

const (
	siemTriageMaxGroups = 200  // groups one save may set
	siemTriageNoteMax   = 500  // characters
	siemTriageRuleMax   = 1024 // bytes, as the table allows
	siemTriageSourceMax = 256  // bytes
)

func (s *Server) registerSIEMTriage(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/purple/sources/{sourceID}/triage", s.listSIEMTriage)
	mux.HandleFunc("PUT /api/purple/sources/{sourceID}/triage", s.saveSIEMTriage)
	mux.HandleFunc("GET /api/purple/sources/{sourceID}/rule-examples", s.siemRuleExamples)
	mux.HandleFunc("GET /api/purple/sources/{sourceID}/detection-gaps", s.siemDetectionGaps)
}

// listSIEMTriage lists a connection's reviews.
//
//	GET /api/purple/sources/{sourceID}/triage
func (s *Server) listSIEMTriage(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.siemMuteSource(w, r)
	if !ok {
		return
	}
	list, err := pg.ListSIEMTriage(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "탐지 분류를 읽지 못했습니다")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, list)
}

type siemTriageRequest struct {
	Groups  []siemTriageGroupInput `json:"groups"`
	Status  string                 `json:"status"`
	Verdict string                 `json:"verdict"`
	Note    string                 `json:"note"`
}

type siemTriageGroupInput struct {
	Rule            string    `json:"rule"`
	SourceIP        string    `json:"source_ip"`
	ReviewedThrough time.Time `json:"reviewed_through"`
}

// saveSIEMTriage sets one review on one or more groups.
//
//	PUT /api/purple/sources/{sourceID}/triage
//	{"groups":[{"rule":"SQL injection attempt","source_ip":"10.0.0.7","reviewed_through":"2026-12-22T03:41:07Z"}],
//	 "status":"closed","verdict":"true_positive","note":"..."}
func (s *Server) saveSIEMTriage(w http.ResponseWriter, r *http.Request) {
	var in siemTriageRequest
	if !decodePurpleRequestLimit(w, r, &in, 256<<10) {
		return
	}
	groups, note, msg := siemTriageValues(in, time.Now())
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	pg, id, ok := s.siemMuteSource(w, r)
	if !ok {
		return
	}
	verdict := in.Verdict
	if in.Status != securitysource.TriageClosed {
		verdict = ""
	}
	saved, err := pg.SaveSIEMTriage(r.Context(), id, groups, in.Status, verdict, note)
	if err != nil {
		if errors.Is(err, db.ErrSecuritySourceNotFound) {
			sourceError(w, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, "탐지 분류를 저장하지 못했습니다")
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

// siemTriageValues checks a save and returns its groups and the note to
// store, or what is wrong.
func siemTriageValues(in siemTriageRequest, now time.Time) ([]db.SIEMTriageGroup, string, string) {
	switch {
	case len(in.Groups) == 0 || len(in.Groups) > siemTriageMaxGroups:
		return nil, "", "분류할 탐지를 1개에서 200개까지 골라 주세요"
	case !slices.Contains(securitysource.TriageStatuses, in.Status):
		return nil, "", "상태는 새 탐지·검토 중·닫힘 중에서 골라 주세요"
	case in.Status == securitysource.TriageClosed && !slices.Contains(securitysource.TriageVerdicts, in.Verdict):
		return nil, "", "닫을 때는 판정(실제 공격·오탐·정상 활동·검증 트래픽)을 골라 주세요"
	case in.Status != securitysource.TriageClosed && in.Verdict != "" && !slices.Contains(securitysource.TriageVerdicts, in.Verdict):
		return nil, "", "판정을 확인해 주세요"
	}
	note := strings.TrimSpace(in.Note)
	if utf8.RuneCountInString(note) > siemTriageNoteMax || !utf8.ValidString(note) ||
		strings.IndexFunc(note, func(r rune) bool { return unicode.IsControl(r) && r != '\n' }) >= 0 {
		return nil, "", "메모는 500자 이내로 적어 주세요"
	}
	seen := map[[2]string]bool{}
	groups := make([]db.SIEMTriageGroup, 0, len(in.Groups))
	for _, g := range in.Groups {
		switch {
		case g.Rule == "" || len(g.Rule) > siemTriageRuleMax || !siemTriageText(g.Rule):
			return nil, "", "탐지 규칙 이름을 확인해 주세요"
		case len(g.SourceIP) > siemTriageSourceMax || !siemTriageText(g.SourceIP):
			return nil, "", "출발지를 확인해 주세요"
		case g.ReviewedThrough.IsZero() || g.ReviewedThrough.After(now.Add(5*time.Minute)):
			return nil, "", "마지막으로 본 탐지 시각을 확인해 주세요"
		}
		key := [2]string{g.Rule, g.SourceIP}
		if seen[key] {
			return nil, "", "같은 탐지가 두 번 들어 있습니다"
		}
		seen[key] = true
		groups = append(groups, db.SIEMTriageGroup{Rule: g.Rule, SourceIP: g.SourceIP, ReviewedThrough: g.ReviewedThrough})
	}
	return groups, note, ""
}

// siemRuleExamples drafts "must not match" examples for a rule's check from
// the requests its false positives name.
//
//	GET /api/purple/sources/{sourceID}/rule-examples?rule=SQL+injection+attempt&range=7d&index=practice-juice-shop-*
//
// range and index are as for the overview. Only groups closed as a false
// positive count, up to the latest match their reviewer saw.
func (s *Server) siemRuleExamples(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	rule := query.Get("rule")
	if rule == "" || len(rule) > siemTriageRuleMax || !siemTriageText(rule) {
		writeErr(w, http.StatusBadRequest, "탐지 규칙 이름을 확인해 주세요")
		return
	}
	period, start, end, ok := siemPeriod(w, r)
	if !ok {
		return
	}
	config, auth, ok := s.siemSource(w, r)
	if !ok {
		return
	}
	id, _ := pathInt(r, "sourceID")
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	list, err := s.m.pg.ListSIEMTriage(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "탐지 분류를 읽지 못했습니다")
		return
	}
	sources := siemFalsePositives(list, rule)
	if len(sources) == 0 {
		writeSIEM(w, securitysource.RuleExamples{Examples: []securitysource.RuleExample{}, Warnings: []string{}}, nil)
		return
	}
	out, err := securitysource.OpenSearchRuleExamples(ctx, config, auth, securitysource.RuleExamplesRequest{
		Range: period, Start: start, Now: end, Index: query.Get("index"), Rule: rule, Sources: sources, Runs: s.siemRuns(ctx), Retro: true, Rules: siemRules})
	writeSIEM(w, out, err)
}

// siemFalsePositives maps each source address whose matches of the rule were
// closed as a false positive to the latest match reviewed.
func siemFalsePositives(list []*db.SIEMDetectionTriage, rule string) map[string]time.Time {
	out := map[string]time.Time{}
	for _, t := range list {
		if t.Rule == rule && t.Status == securitysource.TriageClosed && t.Verdict == "false_positive" {
			out[t.SourceIP] = t.ReviewedThrough
		}
	}
	return out
}

func siemTriageText(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// joinSIEMTriage sets the overview's groups from the connection's reviews,
// puts them in queue order, and counts each rule's verdicts. A failed read
// leaves the groups unreviewed with a warning.
func (s *Server) joinSIEMTriage(ctx context.Context, sourceID int64, out *securitysource.Overview) {
	pg := s.m.pg
	if pg == nil || out == nil || out.Detections == nil {
		return
	}
	list, err := pg.ListSIEMTriage(ctx, sourceID)
	if err != nil {
		out.Warnings = append(out.Warnings, "탐지 분류 상태를 읽지 못해 모두 새 탐지로 보입니다")
		return
	}
	applySIEMTriage(out.Detections, list)
}

func detectionTriage(t *db.SIEMDetectionTriage) *securitysource.DetectionTriage {
	return &securitysource.DetectionTriage{Status: t.Status, Verdict: t.Verdict, Note: t.Note,
		ReviewedThrough: t.ReviewedThrough, UpdatedAt: t.UpdatedAt}
}

func applySIEMTriage(d *securitysource.OverviewDetections, list []*db.SIEMDetectionTriage) {
	reviews := make(map[[2]string]*db.SIEMDetectionTriage, len(list))
	verdicts := map[string]map[string]int{}
	for _, t := range list {
		reviews[[2]string{t.Rule, t.SourceIP}] = t
		if t.Status == securitysource.TriageClosed && t.Verdict != "" {
			if verdicts[t.Rule] == nil {
				verdicts[t.Rule] = map[string]int{}
			}
			verdicts[t.Rule][t.Verdict]++
		}
	}
	for i := range d.Groups {
		g := &d.Groups[i]
		var review *securitysource.DetectionTriage
		if t := reviews[[2]string{g.Rule, g.SourceIP}]; t != nil {
			review = detectionTriage(t)
		}
		g.ApplyTriage(review)
	}
	securitysource.SortTriageGroups(d.Groups)
	for i := range d.Rules {
		d.Rules[i].Verdicts = verdicts[d.Rules[i].Name]
	}
}
