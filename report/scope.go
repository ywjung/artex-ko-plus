package report

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/wstg"
)

// Scope is what the task tested, by the areas of the OWASP Web Security Testing Guide.
type Scope struct {
	Areas []ScopeArea `json:"areas"`
	// Unmarked are facts, and Unplaced findings, that name no area.
	Unmarked int `json:"unmarked"`
	Unplaced int `json:"unplaced"`
	// ByTest says that the facts name single tests, not whole areas as those of older tasks.
	ByTest bool `json:"by_test"`
}

// ScopeArea is one area. State is found (it has a finding), tested, excluded, or none:
// nothing the task recorded, or anyone wrote, says that it was tested.
type ScopeArea struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	State    string `json:"state"`
	Findings int    `json:"findings"`
	Facts    int    `json:"facts"`
	Tested   int    `json:"tested"` // of its tests
	Tests    int    `json:"tests"`
	Note     string `json:"note"` // what someone wrote, with NoteState
	// NoteState is the state someone gave it; the task's own records outweigh it.
	NoteState string `json:"note_state,omitempty"`
	untested  []string
}

const (
	ScopeFound    = "found"
	ScopeTested   = "tested"
	ScopeExcluded = "excluded"
	ScopeNone     = "none"
)

var scopeNames = map[string]string{ScopeFound: "취약점 있음", ScopeTested: "시험함", ScopeExcluded: "해당 없음", ScopeNone: "시험 기록 없음"}

// SetScope counts the task's findings and records by area. Findings must be set before.
func (t *Task) SetScope(records *db.TaskTestRecords) {
	t.Scope = Scope{Unmarked: records.Unmarked, ByTest: len(records.Tests) > 0}
	found := map[string]int{}
	for _, f := range t.Findings {
		if area := wstg.OfCWE(f.CWE); area != "" {
			found[area]++
		} else {
			t.Scope.Unplaced++
		}
	}
	for _, area := range wstg.Areas {
		note := records.Notes[area.Code]
		a := ScopeArea{Code: area.Code, Name: area.Name, Findings: found[area.Code], Facts: records.Facts[area.Code], Note: note.Note, NoteState: note.State, State: ScopeNone}
		switch {
		case a.Findings > 0:
			a.State = ScopeFound
		case a.Facts > 0 || note.State == db.TestAreaTested:
			a.State = ScopeTested
		case note.State == db.TestAreaExcluded:
			a.State = ScopeExcluded
		}
		for _, test := range wstg.Tests {
			if wstg.Code(test.Code) != area.Code {
				continue
			}
			a.Tests++
			if records.Tests[test.Code] {
				a.Tested++
			} else {
				a.untested = append(a.untested, test.Name)
			}
		}
		t.Scope.Areas = append(t.Scope.Areas, a)
	}
}

// markdown is the section of the report on what was tested. The areas without a record
// are named, not left for the reader to notice.
func (s Scope) markdown() string {
	if len(s.Areas) == 0 {
		return ""
	}
	var b strings.Builder
	var none, untested []string
	b.WriteString("## 시험 범위와 한계\n\nOWASP 웹 보안 시험 가이드(WSTG)의 영역으로 나눠, 이 작업에 기록된 시험만 셌습니다.\n\n")
	b.WriteString("| 영역 | 결과 | 취약점 | 시험한 항목 | 확인한 사실 | 근거 |\n| --- | --- | ---: | ---: | ---: | --- |\n")
	for _, a := range s.Areas {
		if a.State == ScopeNone {
			none = append(none, a.Name)
		}
		tests := "-"
		if s.ByTest {
			tests = fmt.Sprintf("%d/%d", a.Tested, a.Tests)
			if a.State != ScopeNone && a.State != ScopeExcluded && len(a.untested) > 0 {
				untested = append(untested, a.Name+"("+strings.Join(a.untested, ", ")+")")
			}
		}
		fmt.Fprintf(&b, "| %s (%s) | %s | %d | %s | %d | %s |\n", a.Name, a.Code, scopeNames[a.State], a.Findings, tests, a.Facts, markdownText(oneLine(a.Note)))
	}
	b.WriteString("\n")
	if len(none) > 0 {
		fmt.Fprintf(&b, "- **시험 기록이 없는 영역**: %s. 이 보고서는 이 영역에 취약점이 없다고 말하지 않습니다.\n", strings.Join(none, ", "))
	}
	if len(untested) > 0 {
		fmt.Fprintf(&b, "- **시험한 영역에서 시험 기록이 없는 항목**: %s.\n", strings.Join(untested, ", "))
	}
	if s.Unmarked > 0 {
		fmt.Fprintf(&b, "- **영역을 적지 않은 사실**: %d건. 위 표에 넣지 못했습니다.\n", s.Unmarked)
	}
	if s.Unplaced > 0 {
		fmt.Fprintf(&b, "- **영역을 정하지 못한 취약점**: %d건. CWE 가 없거나 여러 영역에 걸칩니다.\n", s.Unplaced)
	}
	b.WriteString("\n")
	return b.String()
}
