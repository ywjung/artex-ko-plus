package db

import (
	"errors"
	"math"
	"strings"
)

// A finding's CVSS 3.1 base vector (https://www.first.org/cvss/v3-1/specification-document).
// Only the vector is stored: the score follows from it, so the two cannot disagree.

// ErrCVSS is a vector that is not a complete CVSS 3.1 base vector.
var ErrCVSS = errors.New("CVSS 3.1 기본 벡터를 적어 주세요. 예: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")

const cvssPrefix = "CVSS:3.1/"

// cvssMetrics are the base metrics in the order a vector lists them, each with the
// weights of its values. PR and S are special, see CVSSScore.
var cvssMetrics = []struct {
	name   string
	values map[string]float64
}{
	{"AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}},
	{"AC", map[string]float64{"L": 0.77, "H": 0.44}},
	{"PR", map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}},
	{"UI", map[string]float64{"N": 0.85, "R": 0.62}},
	{"S", map[string]float64{"U": 0, "C": 1}},
	{"C", map[string]float64{"H": 0.56, "L": 0.22, "N": 0}},
	{"I", map[string]float64{"H": 0.56, "L": 0.22, "N": 0}},
	{"A", map[string]float64{"H": 0.56, "L": 0.22, "N": 0}},
}

// NormalizeCVSS writes a base vector the one way findings store it, in the order of the
// specification and without the temporal and environmental metrics. It takes a vector
// without its prefix as 3.1, and refuses another version, whose scores differ.
func NormalizeCVSS(s string) (string, error) {
	s = strings.ToUpper(strings.Trim(strings.TrimSpace(s), "()"))
	if s == "" {
		return "", nil
	}
	if rest, ok := strings.CutPrefix(s, cvssPrefix); ok {
		s = rest
	}
	given := map[string]string{}
	for _, part := range strings.Split(s, "/") {
		name, value, ok := strings.Cut(strings.TrimSpace(part), ":")
		if _, twice := given[name]; !ok || twice || name == "CVSS" {
			return "", ErrCVSS
		}
		given[name] = value
	}
	parts := make([]string, 0, len(cvssMetrics))
	for _, m := range cvssMetrics {
		if _, ok := m.values[given[m.name]]; !ok {
			return "", ErrCVSS
		}
		parts = append(parts, m.name+":"+given[m.name])
	}
	return cvssPrefix + strings.Join(parts, "/"), nil
}

// CVSSScore is the base score of a vector NormalizeCVSS returned, 0 to 10; ok is false
// when there is none.
func CVSSScore(vector string) (score float64, ok bool) {
	rest, ok := strings.CutPrefix(vector, cvssPrefix)
	if !ok {
		return 0, false
	}
	parts := strings.Split(rest, "/")
	if len(parts) != len(cvssMetrics) {
		return 0, false
	}
	w := map[string]float64{}
	for i, m := range cvssMetrics {
		weight, known := m.values[strings.TrimPrefix(parts[i], m.name+":")]
		if !known {
			return 0, false
		}
		w[m.name] = weight
	}
	changed := w["S"] == 1
	if changed { // a privilege weighs more where it reaches past its own component
		switch parts[2] {
		case "PR:L":
			w["PR"] = 0.68
		case "PR:H":
			w["PR"] = 0.5
		}
	}
	iss := 1 - (1-w["C"])*(1-w["I"])*(1-w["A"])
	impact := 6.42 * iss
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	if impact <= 0 {
		return 0, true
	}
	total := impact + 8.22*w["AV"]*w["AC"]*w["PR"]*w["UI"]
	if changed {
		total *= 1.08
	}
	return cvssRoundup(math.Min(total, 10)), true
}

// cvssRoundup is the specification's Roundup (Appendix A): up to one decimal, in whole
// numbers so that 4.02 stored as 4.0200000001 does not become 4.2.
func cvssRoundup(x float64) float64 {
	n := int(math.Round(x * 100000))
	if n%10000 == 0 {
		return float64(n) / 100000
	}
	return float64(n/10000+1) / 10
}

// CVSSSeverity is the rating of a score in the levels findings have; "" for 0.
func CVSSSeverity(score float64) string {
	switch {
	case score >= 9:
		return SeverityCritical
	case score >= 7:
		return SeverityHigh
	case score >= 4:
		return SeverityMedium
	case score > 0:
		return SeverityLow
	}
	return ""
}
