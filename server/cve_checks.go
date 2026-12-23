package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Autumn-27/artex/cvecheck"
	"github.com/Autumn-27/artex/db"
)

// A task's CVE checks: each time the program under test is fixed it is scanned
// again, and the scans line up to show which known vulnerabilities went away.
// The app does not scan. scripts/cve-check.sh runs the scanner on the host,
// where the program is, and hands the result in through the command line tool
// (cmd/artex/cli.go); the screen also takes a result file.

const maxCVECheckBytes = 48 << 20

var cveCheckPath = regexp.MustCompile(`^/api/tasks/[0-9]+/cve-checks$`)

// cveCheckAdd says a request hands in a scan: the one thing about tasks the
// command line tool may do without signing in.
func cveCheckAdd(r *http.Request) bool {
	return r.Method == http.MethodPost && cveCheckPath.MatchString(r.URL.Path)
}

type cveCheckInput struct {
	Target      string          `json:"target"`
	Version     string          `json:"version"`
	Note        string          `json:"note"`
	DBUpdatedAt *time.Time      `json:"db_updated_at"`
	Report      json.RawMessage `json:"report"`
}

// cveLine is a one-line label: spaces for anything that would break the line.
func cveLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	return strings.TrimSpace(s)
}

func (in cveCheckInput) check(now time.Time) (cvecheck.Check, error) {
	c := cvecheck.Check{Target: cveLine(in.Target), Version: cveLine(in.Version), Note: cveLine(in.Note), DBUpdatedAt: in.DBUpdatedAt}
	switch {
	case c.Target == "" || utf8.RuneCountInString(c.Target) > 200:
		return c, errors.New("대상 이름을 200자 이내로 적어 주세요")
	case utf8.RuneCountInString(c.Version) > 100:
		return c, errors.New("버전은 100자 이내로 적어 주세요")
	case utf8.RuneCountInString(c.Note) > 1000:
		return c, errors.New("고친 내용은 1000자 이내로 적어 주세요")
	}
	report, err := cvecheck.Parse(in.Report)
	if err != nil {
		return c, err
	}
	c.Report = *report
	c.ScannedAt = report.ScannedAt
	// A clock that is ahead would keep this scan last for good.
	if c.ScannedAt.IsZero() || c.ScannedAt.After(now) {
		c.ScannedAt = now
	}
	return c, nil
}

// cveReportSum tells one scan from another. It is taken from what was read, with
// the time of the scan in it: the command line tool and the screen send the
// same file spaced and escaped differently.
func cveReportSum(report cvecheck.Report) (string, error) {
	raw, err := json.Marshal(report)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (s *Server) cveCheckTask(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "작업 번호가 올바르지 않습니다")
		return 0, false
	}
	return id, true
}

// GET /api/tasks/{id}/cve-checks
func (s *Server) listCVEChecks(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := s.cveCheckTask(w, r)
	if !ok {
		return
	}
	groups, err := pg.ListCVEChecks(r.Context(), id, "")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	targets := make([]cvecheck.Progress, 0, len(groups))
	for _, checks := range groups {
		targets = append(targets, cvecheck.Compare(checks[0].Target, checks))
	}
	findings, err := pg.ListCVEFindings(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"targets": targets, "findings": findings})
}

// POST /api/tasks/{id}/cve-checks
func (s *Server) addCVECheck(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := s.cveCheckTask(w, r)
	if !ok {
		return
	}
	var in cveCheckInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxCVECheckBytes)).Decode(&in); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, 413, "점검 결과 파일이 너무 큽니다(최대 48MB)")
			return
		}
		writeErr(w, 400, "요청을 읽을 수 없습니다")
		return
	}
	check, err := in.check(time.Now().UTC())
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	sum, err := cveReportSum(check.Report)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	checkID, err := pg.AddCVECheck(r.Context(), id, check, sum)
	switch {
	case errors.Is(err, db.ErrCVECheckTask):
		writeErr(w, 404, err.Error())
		return
	case errors.Is(err, db.ErrCVECheckDuplicate), errors.Is(err, db.ErrCVECheckArtifact), errors.Is(err, db.ErrCVECheckLimit):
		writeErr(w, 409, err.Error())
		return
	case err != nil:
		writeErr(w, 500, err.Error())
		return
	}
	groups, err := pg.ListCVEChecks(r.Context(), id, check.Target)
	if err != nil || len(groups) != 1 {
		// It is kept; only the comparison is missing.
		writeJSON(w, 201, map[string]any{"id": checkID, "target": check.Target})
		return
	}
	progress := cvecheck.Compare(check.Target, groups[0])
	out := map[string]any{"id": checkID, "target": check.Target, "rounds": len(progress.Rounds)}
	for i, round := range progress.Rounds {
		if round.ID != checkID {
			continue
		}
		out["number"], out["round"] = i+1, round
		if i > 0 {
			out["previous_total"] = progress.Rounds[i-1].Total
		}
	}
	writeJSON(w, 201, out)
}

// DELETE /api/tasks/{id}/cve-checks/{cid}
func (s *Server) deleteCVECheck(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := s.cveCheckTask(w, r)
	if !ok {
		return
	}
	checkID, ok := pathInt(r, "cid")
	if !ok || checkID <= 0 {
		writeErr(w, 400, "점검 번호가 올바르지 않습니다")
		return
	}
	switch err := pg.DeleteCVECheck(r.Context(), id, checkID); {
	case errors.Is(err, db.ErrCVECheckNotFound):
		writeErr(w, 404, err.Error())
	case err != nil:
		writeErr(w, 500, err.Error())
	default:
		writeJSON(w, 200, map[string]any{"ok": true})
	}
}
