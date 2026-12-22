package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

// SIEM incidents: what one source address did in one sitting
// (securitysource/opensearch_incident.go), reviewed as one piece of work. An
// incident's review also sets its rules' groups in the triage queue, so an
// analyst reviews a thing once; it reopens when the address is detected again
// before the incident has been quiet for securitysource.IncidentGap. After
// that a detection is a new incident.

func (s *Server) registerSIEMIncidents(mux *http.ServeMux) {
	mux.HandleFunc("PUT /api/purple/sources/{sourceID}/incidents", s.saveSIEMIncident)
}

type siemIncidentRequest struct {
	SourceIP string    `json:"source_ip"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	// The incident's rules, each with its latest match in it.
	Rules []struct {
		Rule string    `json:"rule"`
		Last time.Time `json:"last"`
	} `json:"rules"`
	Status  string `json:"status"`
	Verdict string `json:"verdict"`
	Note    string `json:"note"`
}

// saveSIEMIncident sets the review of one incident, named by its address and
// the span the screen showed.
//
//	PUT /api/purple/sources/{sourceID}/incidents
//	{"source_ip":"10.0.0.7","start":"2026-12-22T03:12:00Z","end":"2026-12-22T03:41:07Z",
//	 "rules":[{"rule":"SQL injection attempt","last":"2026-12-22T03:41:07Z"}],
//	 "status":"closed","verdict":"true_positive","note":"..."}
func (s *Server) saveSIEMIncident(w http.ResponseWriter, r *http.Request) {
	var in siemIncidentRequest
	if !decodePurpleRequestLimit(w, r, &in, 256<<10) {
		return
	}
	review, rules, msg := siemIncidentValues(in, time.Now())
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	pg, id, ok := s.siemMuteSource(w, r)
	if !ok {
		return
	}
	review.SourceID = id
	saved, err := pg.SaveSIEMIncidentReview(r.Context(), review, rules)
	if err != nil {
		if errors.Is(err, db.ErrSecuritySourceNotFound) {
			sourceError(w, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, "사건 분류를 저장하지 못했습니다")
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

// siemIncidentValues checks a save and returns the review and the triage
// groups to store, or what is wrong. The status, verdict, note and rules
// follow the triage queue's own checks.
func siemIncidentValues(in siemIncidentRequest, now time.Time) (db.SIEMIncidentReview, []db.SIEMTriageGroup, string) {
	none := db.SIEMIncidentReview{}
	if in.SourceIP == "" {
		return none, nil, "출발지를 확인해 주세요"
	}
	if in.Start.IsZero() || in.End.Before(in.Start) || in.End.After(now.Add(5*time.Minute)) {
		return none, nil, "사건의 시작과 끝 시각을 확인해 주세요"
	}
	triage := siemTriageRequest{Status: in.Status, Verdict: in.Verdict, Note: in.Note}
	for _, rule := range in.Rules {
		if rule.Last.Before(in.Start) || rule.Last.After(in.End) {
			return none, nil, "탐지 규칙의 마지막 시각이 사건 밖에 있습니다"
		}
		triage.Groups = append(triage.Groups, siemTriageGroupInput{Rule: rule.Rule, SourceIP: in.SourceIP, ReviewedThrough: rule.Last})
	}
	groups, note, msg := siemTriageValues(triage, now)
	if msg != "" {
		return none, nil, msg
	}
	verdict := in.Verdict
	if in.Status != securitysource.TriageClosed {
		verdict = ""
	}
	return db.SIEMIncidentReview{SourceIP: in.SourceIP, StartedAt: in.Start, ReviewedThrough: in.End, Status: in.Status,
		Verdict: verdict, Note: note}, groups, ""
}

// joinSIEMIncidents sets the overview's incidents from the connection's
// reviews and triage groups, and puts them in the order to look at them. A
// failed read leaves them unreviewed with a warning.
func (s *Server) joinSIEMIncidents(ctx context.Context, sourceID int64, out *securitysource.Overview) {
	pg := s.m.pg
	if pg == nil || out == nil || out.Detections == nil || len(out.Detections.Incidents) == 0 {
		return
	}
	reviews, err := pg.ListSIEMIncidentReviews(ctx, sourceID, out.Start.Add(-securitysource.IncidentGap))
	if err != nil {
		out.Warnings = append(out.Warnings, "사건 분류 상태를 읽지 못해 모두 새 사건으로 보입니다")
		return
	}
	triage, err := pg.ListSIEMTriage(ctx, sourceID)
	if err != nil {
		return // joinSIEMTriage has already said so
	}
	applySIEMIncidents(out.Detections, reviews, triage)
}

func applySIEMIncidents(d *securitysource.OverviewDetections, reviews []*db.SIEMIncidentReview, triage []*db.SIEMDetectionTriage) {
	byAddress := map[string][]securitysource.IncidentReview{}
	for _, r := range reviews {
		byAddress[r.SourceIP] = append(byAddress[r.SourceIP], securitysource.IncidentReview{StartedAt: r.StartedAt,
			DetectionTriage: securitysource.DetectionTriage{Status: r.Status, Verdict: r.Verdict, Note: r.Note,
				ReviewedThrough: r.ReviewedThrough, UpdatedAt: r.UpdatedAt}})
	}
	groups := make(map[[2]string]*securitysource.DetectionTriage, len(triage))
	for _, t := range triage {
		groups[[2]string{t.Rule, t.SourceIP}] = detectionTriage(t)
	}
	for i := range d.Incidents {
		incident := &d.Incidents[i]
		incident.ApplyReviews(byAddress[incident.SourceIP], func(rule string) *securitysource.DetectionTriage {
			return groups[[2]string{rule, incident.SourceIP}]
		})
	}
	securitysource.SortIncidents(d.Incidents)
}
