package server

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/securitysource"
)

func TestJoinDetectionGaps(t *testing.T) {
	findings := []*db.OpenFinding{{ID: 8, Input: true}, {ID: 7, Input: true}, {ID: 6, Name: "놓친 것", Hard: true}, {ID: 5, Setting: true}, {ID: 4}, {ID: 3}, {ID: 2}, {ID: 1}}
	out := joinDetectionGaps(findings, &securitysource.FindingLogs{Rules: 8, Findings: []*securitysource.FindingLog{
		{ID: 8, Requests: 3, Input: 1}, {ID: 7, Requests: 3}, {ID: 6, Requests: 3, Rules: []string{}}, {ID: 4, Requests: 2, Rules: []string{"r"}}, {ID: 3}, {ID: 2, Requests: 2, Alerted: true, Rules: []string{"r"}}}})
	if out.Open != 8 || !slices.Equal(out.Unrecorded, []string{"7"}) || out.Matched != 1 || out.Alerted != 1 || out.Absent != 1 || out.NoPath != 1 || out.Setting != 1 || out.Rules != 8 || len(out.Gaps) != 2 {
		t.Fatalf("%+v", out)
	}
	raw, err := json.Marshal(out.Gaps[1])
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"finding_id":"6"`, `"name":"놓친 것"`, `"requests":3`, `"hard":true`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("%s lacks %s", raw, want)
		}
	}
}
