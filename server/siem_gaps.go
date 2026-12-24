package server

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

// detectionGap is an open finding whose requests are in the log while no rule matches
// any of them.
type detectionGap struct {
	*db.OpenFinding
	*securitysource.FindingLog
	ID int64 `json:"finding_id,string"` // both embedded types name it
}

// detectionGaps says how the open findings fared against the detection rules, and lists
// the ones the rules would not notice.
type detectionGaps struct {
	Open    int `json:"open"`
	Alerted int `json:"alerted"` // an alert stream holds an alert on their endpoint
	Matched int `json:"matched"` // no such alert, but a rule matches their requests now
	Absent  int `json:"absent"`  // no request to their endpoint in the log
	NoPath  int `json:"no_path"` // name no endpoint to look for
	Setting int `json:"setting"` // a site setting, which no request attacks
	// Unrecorded are the findings whose attack travels in the query or the body while
	// the log kept neither: no rule could have seen it, so none is missing.
	Unrecorded []string       `json:"unrecorded"`
	Rules      int            `json:"rules"`
	Gaps       []detectionGap `json:"gaps"`
	Warnings   []string       `json:"warnings"`
}

// siemDetectionGaps compares the open findings with one OpenSearch connection.
//
//	GET /api/purple/sources/{sourceID}/detection-gaps
func (s *Server) siemDetectionGaps(w http.ResponseWriter, r *http.Request) {
	config, auth, ok := s.siemSource(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	findings, err := s.m.pg.OpenFindings(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "취약점을 읽지 못했습니다")
		return
	}
	var ask []securitysource.FindingRequests
	for _, f := range findings {
		if !f.Setting {
			ask = append(ask, f.Requests)
		}
	}
	logs, err := securitysource.OpenSearchFindingLogs(ctx, config, auth, ask, siemRules)
	if err != nil {
		writeSIEM(w, nil, err)
		return
	}
	writeSIEM(w, joinDetectionGaps(findings, logs), nil)
}

func joinDetectionGaps(findings []*db.OpenFinding, logs *securitysource.FindingLogs) detectionGaps {
	byID := map[int64]*securitysource.FindingLog{}
	for _, l := range logs.Findings {
		byID[l.ID] = l
	}
	out := detectionGaps{Open: len(findings), Rules: logs.Rules, Unrecorded: []string{}, Gaps: []detectionGap{}, Warnings: logs.Warnings}
	for _, f := range findings {
		switch l := byID[f.ID]; {
		case f.Setting:
			out.Setting++
		case l == nil:
			out.NoPath++
		case l.Alerted:
			out.Alerted++
		case len(l.Rules) > 0:
			out.Matched++
		case l.Requests == 0:
			out.Absent++
		case f.Input && l.Input == 0:
			out.Unrecorded = append(out.Unrecorded, strconv.FormatInt(f.ID, 10))
		default:
			out.Gaps = append(out.Gaps, detectionGap{OpenFinding: f, FindingLog: l, ID: f.ID})
		}
	}
	return out
}
