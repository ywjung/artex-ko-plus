package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// However the model writes the class number, the finding is stored. A number that
// cannot be read is said so, instead of just being missing on the screen.
func TestReportFindingReadsTheCWEOrSaysItCannot(t *testing.T) {
	m := diagnosticManagerFixture(t)
	task, err := m.CreateTask("cwe forms", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true}) })
	ts := agent.NewToolSet(task.Store, "worker")
	ts.SetTaskID(mustTaskID(t, task.ID))
	report := workflowTool(t, ts.WorkerTools(), "report_finding")

	for i, c := range []struct {
		cwe  any
		want string
		note bool
	}{
		{"SQL Injection (CWE-89)", "CWE-89", false},
		{89, "CWE-89", false},
		{[]any{"CWE-79", "CWE-80"}, "CWE-79", false},
		{"SQL Injection", "", true},
		{"", "", false},
		{nil, "", false},
	} {
		topic := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot"}[i]
		result := workflowCall(t, t.Context(), report, map[string]any{"vulnclass": topic, "name": topic, "severity": "low", "summary": topic, "confidence": "observed", "cwe": c.cwe}, false)
		var recorded struct {
			db.RecordedFinding
			Note string `json:"cwe_note"`
		}
		if err := json.Unmarshal([]byte(strings.SplitN(result, "\n", 2)[1]), &recorded); err != nil {
			t.Fatal(err)
		}
		stored, err := m.pg.GetFinding(recorded.FindingID)
		if err != nil {
			t.Fatal(err)
		}
		if stored.CWE != c.want || (recorded.Note != "") != c.note {
			t.Errorf("cwe %v: stored %q, note %q", c.cwe, stored.CWE, recorded.Note)
		}
		if c.note && (!strings.Contains(recorded.Note, "SQL Injection") || !strings.Contains(recorded.Note, "다시 등록하지 마세요")) {
			t.Errorf("note: %s", recorded.Note)
		}
	}
}
