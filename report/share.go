package report

import (
	"slices"
	"strings"
)

// sharedParts are what the headings say of the sections of a detail report that tell what
// the problem is and how to fix it; privateParts those that show how to attack it, or what
// came back when it was. A section under neither is left out too.
var (
	sharedParts  = []string{"개요", "영향", "위험", "원인", "권고", "수정", "조치", "완화", "대응"}
	privateParts = []string{"재현", "증거", "PoC", "poc", "페이로드", "요청", "응답", "근거", "Evidence"}
)

// Shared is the report for someone outside the team: without the evidence, the steps to
// reproduce, and any code or raw exchange. What is left is as it was written, so a
// summary that quotes a value still does.
func (t *Task) Shared() *Task {
	out := *t
	out.ForSharing = true
	out.Findings = make([]Finding, len(t.Findings))
	for i, f := range t.Findings {
		f.Evidence, f.Report = "", sharedSections(f.Report)
		out.Findings[i] = f
	}
	out.Excluded = []Finding{}
	return &out
}

func sharedSections(text string) string {
	const shared, private = 1, 2
	lines := strings.Split(text, "\n")
	code, _ := fencedLines(lines)
	named := func(line string, parts []string) bool {
		return slices.ContainsFunc(parts, func(part string) bool { return strings.Contains(line, part) })
	}
	var kept []string
	var levels [7]int // of the heading open at each level
	keep := false
	for i, line := range lines {
		if code[i] {
			continue
		}
		if h := mdHeading.FindStringSubmatch(line); h != nil {
			level, above := len(h[1]), 0
			for l := 1; l < level; l++ {
				if levels[l] != 0 {
					above = levels[l]
				}
			}
			is := above
			switch title := level == 1 && i == 0; {
			case title:
			case above == private || named(line, privateParts):
				is = private
			case named(line, sharedParts):
				is = shared
			}
			clear(levels[level:])
			levels[level] = is
			keep = is == shared
		}
		if keep {
			kept = append(kept, line)
		}
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}
