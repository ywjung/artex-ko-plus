package server

import (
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

// SIEM anomaly mute rules: an analyst marks a recurring anomaly (a known
// scanner, a test account) as expected, by its kind and subject, for a while.
// Muted anomalies are not notified, and the SIEM screen sets them apart.
// Spikes are not muted: each is its own time, and is notified once. A
// detection rule is muted the same way, by its name under siemMuteDetection:
// it is still counted, only not notified; so is a risky source address, by
// itself under siemMuteRisk.

// siemMuteDetection is the mute kind of a detection rule, the rule's name
// its subject.
const siemMuteDetection = "detection"

// siemMuteKinds are the anomaly kinds with a subject to mute, detection
// rules, and source addresses' risk notices (siem_risk.go).
var siemMuteKinds = []string{securitysource.AnomalyAuthFailures, securitysource.AnomalyAccountAttack, securitysource.AnomalyPasswordSpray,
	securitysource.AnomalyPathScan, securitysource.AnomalyAttackTool, siemMuteDetection, siemMuteRisk}

// siemMuteDays are the lengths a rule may last.
var siemMuteDays = []int{1, 7, 30, 90}

const (
	siemMuteSubjectMax = 1024 // bytes, as the table allows
	siemMuteReasonMax  = 200  // characters
)

func (s *Server) registerSIEMAnomalyMutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/purple/sources/{sourceID}/anomaly-mutes", s.listSIEMAnomalyMutes)
	mux.HandleFunc("POST /api/purple/sources/{sourceID}/anomaly-mutes", s.muteSIEMAnomaly)
	mux.HandleFunc("DELETE /api/purple/sources/{sourceID}/anomaly-mutes/{muteID}", s.unmuteSIEMAnomaly)
}

// siemMuteSource reads the connection a rule belongs to: an OpenSearch one,
// enabled or not, since its rules are kept while it is switched off.
func (s *Server) siemMuteSource(w http.ResponseWriter, r *http.Request) (*db.DB, int64, bool) {
	id, ok := pathInt(r, "sourceID")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "연결 ID를 확인해 주세요")
		return nil, 0, false
	}
	pg := s.pg(w)
	if pg == nil {
		return nil, 0, false
	}
	source, err := pg.GetSecuritySource(r.Context(), id)
	if err != nil {
		sourceError(w, err)
		return nil, 0, false
	}
	if !securitysource.IsOpenSearch(source.Config) {
		writeErr(w, http.StatusBadRequest, "이상 징후는 OpenSearch 연결에만 있습니다")
		return nil, 0, false
	}
	return pg, id, true
}

// listSIEMAnomalyMutes lists a connection's rules still in force.
//
//	GET /api/purple/sources/{sourceID}/anomaly-mutes
func (s *Server) listSIEMAnomalyMutes(w http.ResponseWriter, r *http.Request) {
	pg, id, ok := s.siemMuteSource(w, r)
	if !ok {
		return
	}
	mutes, err := pg.ListSIEMAnomalyMutes(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "이상 징후 무시 규칙을 읽지 못했습니다")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, mutes)
}

// muteSIEMAnomaly saves a rule; one for the same kind and subject is replaced.
//
//	POST /api/purple/sources/{sourceID}/anomaly-mutes {"kind":"auth_failures","subject":"10.0.0.7","days":7,"reason":"..."}
func (s *Server) muteSIEMAnomaly(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind    string `json:"kind"`
		Subject string `json:"subject"`
		Days    int    `json:"days"`
		Reason  string `json:"reason"`
	}
	if !decodePurpleRequestLimit(w, r, &in, 8<<10) {
		return
	}
	reason, msg := siemMuteValues(in.Kind, in.Subject, in.Days, in.Reason)
	if msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	pg, id, ok := s.siemMuteSource(w, r)
	if !ok {
		return
	}
	until := time.Now().Add(time.Duration(in.Days) * 24 * time.Hour)
	m, err := pg.MuteSIEMAnomaly(r.Context(), id, in.Kind, in.Subject, reason, until)
	if err != nil {
		if errors.Is(err, db.ErrSecuritySourceNotFound) {
			sourceError(w, err)
			return
		}
		writeErr(w, http.StatusInternalServerError, "이상 징후 무시 규칙을 저장하지 못했습니다")
		return
	}
	writeJSON(w, http.StatusCreated, m)
}

// unmuteSIEMAnomaly deletes a rule.
//
//	DELETE /api/purple/sources/{sourceID}/anomaly-mutes/{muteID}
func (s *Server) unmuteSIEMAnomaly(w http.ResponseWriter, r *http.Request) {
	muteID, ok := pathInt(r, "muteID")
	if !ok || muteID <= 0 {
		writeErr(w, http.StatusBadRequest, "무시 규칙 ID를 확인해 주세요")
		return
	}
	pg, id, ok := s.siemMuteSource(w, r)
	if !ok {
		return
	}
	switch err := pg.UnmuteSIEMAnomaly(r.Context(), id, muteID); {
	case errors.Is(err, db.ErrSIEMAnomalyMuteNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "이상 징후 무시 규칙을 지우지 못했습니다")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// siemMuteValues checks a rule's values and returns the reason to store, or
// what is wrong. The subject is kept as given: it must equal the anomaly's.
func siemMuteValues(kind, subject string, days int, reason string) (string, string) {
	switch {
	case !slices.Contains(siemMuteKinds, kind):
		return "", "무시할 수 있는 것은 인증 실패 반복·경로 탐색·공격 도구 User-Agent 이상 징후, 탐지 규칙과 위험 출발지입니다"
	case subject == "" || len(subject) > siemMuteSubjectMax || !utf8.ValidString(subject) || strings.IndexFunc(subject, unicode.IsControl) >= 0:
		return "", "무시할 대상(출발지 IP, User-Agent 또는 탐지 규칙 이름)을 확인해 주세요"
	case !slices.Contains(siemMuteDays, days):
		return "", "무시할 기간은 1·7·30·90일 중에서 골라 주세요"
	}
	reason = strings.TrimSpace(reason)
	if utf8.RuneCountInString(reason) > siemMuteReasonMax || !utf8.ValidString(reason) || strings.IndexFunc(reason, unicode.IsControl) >= 0 {
		return "", "이유는 줄바꿈 없이 200자 이내로 적어 주세요"
	}
	return reason, ""
}

// siemRuleMuted reports whether a rule silences the detection rule's notices.
func siemRuleMuted(mutes []*db.SIEMAnomalyMute, name string) bool {
	return slices.ContainsFunc(mutes, func(m *db.SIEMAnomalyMute) bool {
		return m.Kind == siemMuteDetection && m.Subject == name && m.Until.After(time.Now())
	})
}

// siemMuted reports whether a rule silences the anomaly.
func siemMuted(mutes []*db.SIEMAnomalyMute, a securitysource.OverviewAnomaly) bool {
	return a.Subject != "" && slices.ContainsFunc(mutes, func(m *db.SIEMAnomalyMute) bool {
		return m.Kind == a.Kind && m.Subject == a.Subject && m.Until.After(time.Now())
	})
}
