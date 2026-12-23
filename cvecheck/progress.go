package cvecheck

import (
	"slices"
	"strings"
	"time"
)

// Check is one kept scan of a target.
type Check struct {
	ID      int64  `json:"id"`
	Target  string `json:"target"`
	Version string `json:"version"`
	Note    string `json:"note"`
	// DBUpdatedAt is how recent the advisories were; nil when not known.
	DBUpdatedAt *time.Time `json:"db_updated_at,omitempty"`
	ScannedAt   time.Time  `json:"scanned_at"`
	Report      Report     `json:"-"`
}

// Why a vulnerability is no longer in a scan.
const (
	// GoneFixed: no version it applied to is installed any more.
	GoneFixed = "fixed"
	// GoneWithdrawn: the same version is still installed, but the scanner does
	// not report it. The advisory changed, not the program.
	GoneWithdrawn = "withdrawn"
)

// Why a vulnerability is in a scan and was not in the one before.
const (
	// NewChange: it came with a library version the last scan did not have.
	NewChange = "change"
	// NewAdvisory: the version was already there. The advisory is new.
	NewAdvisory = "advisory"
)

// Move is what happened to a library a vulnerability applied to. To is empty
// when the library was removed.
type Move struct {
	Kind string   `json:"kind"`
	Name string   `json:"name"`
	From string   `json:"from"`
	To   []string `json:"to"`
}

type Gone struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
	Moves    []Move `json:"moves,omitempty"`
}

type New struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Reason   string `json:"reason"`
	// Again: an earlier scan had it, and it had gone away since.
	Again bool `json:"again,omitempty"`
}

// Round is a scan and what changed since the one before it.
type Round struct {
	Check
	Scanner  string         `json:"scanner"`
	Artifact string         `json:"artifact"`
	Packages int            `json:"packages"`
	Total    int            `json:"total"`
	Severity map[string]int `json:"severity"`
	Gone     []Gone         `json:"gone"`
	New      []New          `json:"new"`
}

// Tracked is a vulnerability over all of a target's rounds.
type Tracked struct {
	// As its last scan had it.
	Vulnerability
	// Rounds are the indexes of the scans that had it.
	Rounds []int `json:"rounds"`
	Open   bool  `json:"open"`
	// Gone is why it is not open.
	Gone string `json:"gone,omitempty"`
}

// Progress is a target's scans, oldest first.
type Progress struct {
	Target string  `json:"target"`
	Rounds []Round `json:"rounds"`
	// Vulnerabilities seen in any round: the open ones first, worst first.
	Vulnerabilities []Tracked `json:"vulnerabilities"`
}

// Compare lines up a target's scans, given oldest first.
func Compare(target string, checks []Check) Progress {
	out := Progress{Target: target, Rounds: make([]Round, 0, len(checks)), Vulnerabilities: []Tracked{}}
	tracked := map[string]*Tracked{}
	var before *Report
	for i := range checks {
		report := &checks[i].Report
		round := Round{Check: checks[i], Scanner: report.Scanner, Artifact: report.Artifact, Packages: count(report.Packages),
			Total: len(report.Vulnerabilities), Severity: map[string]int{}, Gone: []Gone{}, New: []New{}}
		now := map[string]bool{}
		for _, v := range report.Vulnerabilities {
			now[v.ID] = true
			round.Severity[v.Severity]++
		}
		if before != nil {
			had := map[string]bool{}
			installed := versions(report.Packages)
			for _, v := range before.Vulnerabilities {
				had[v.ID] = true
				if !now[v.ID] {
					gone := goneFrom(v, installed)
					round.Gone = append(round.Gone, gone)
					tracked[v.ID].Gone = gone.Reason
				}
			}
			was := versions(before.Packages)
			for _, v := range report.Vulnerabilities {
				if !had[v.ID] {
					round.New = append(round.New, New{ID: v.ID, Severity: v.Severity, Reason: newReason(v, was), Again: tracked[v.ID] != nil})
				}
			}
		}
		for _, v := range report.Vulnerabilities {
			t := tracked[v.ID]
			if t == nil {
				t = &Tracked{}
				tracked[v.ID] = t
			}
			t.Vulnerability = v
			t.Rounds = append(t.Rounds, i)
			t.Gone = ""
		}
		out.Rounds = append(out.Rounds, round)
		before = report
	}
	for _, t := range tracked {
		t.Open = t.Rounds[len(t.Rounds)-1] == len(checks)-1
		out.Vulnerabilities = append(out.Vulnerabilities, *t)
	}
	slices.SortFunc(out.Vulnerabilities, func(a, b Tracked) int {
		if a.Open != b.Open {
			if a.Open {
				return -1
			}
			return 1
		}
		return bySeverity(a.Vulnerability, b.Vulnerability)
	})
	return out
}

func packageKey(kind, name string) string { return kind + "\x00" + name }

func versions(packages []Package) map[string][]string {
	out := make(map[string][]string, len(packages))
	for _, p := range packages {
		out[packageKey(p.Kind, p.Name)] = p.Versions
	}
	return out
}

func count(packages []Package) int {
	n := 0
	for _, p := range packages {
		n += len(p.Versions)
	}
	return n
}

func goneFrom(v Vulnerability, installed map[string][]string) Gone {
	out := Gone{ID: v.ID, Severity: v.Severity, Reason: GoneFixed}
	for _, a := range v.Affected {
		to := installed[packageKey(a.Kind, a.Name)]
		// One untouched copy is enough: the program did not do this.
		if slices.Contains(to, a.Installed) {
			return Gone{ID: v.ID, Severity: v.Severity, Reason: GoneWithdrawn}
		}
		out.Moves = append(out.Moves, Move{Kind: a.Kind, Name: a.Name, From: a.Installed, To: slices.Clone(to)})
	}
	for i := range out.Moves {
		if out.Moves[i].To == nil {
			out.Moves[i].To = []string{}
		}
	}
	slices.SortStableFunc(out.Moves, func(a, b Move) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func newReason(v Vulnerability, was map[string][]string) string {
	for _, a := range v.Affected {
		if slices.Contains(was[packageKey(a.Kind, a.Name)], a.Installed) {
			return NewAdvisory
		}
	}
	return NewChange
}
