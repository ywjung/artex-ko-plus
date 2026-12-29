package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// TestRemindToRecord: a worker that runs command after command without writing anything
// down is reminded, for what it did not record is lost when its time is up.
func TestRemindToRecord(t *testing.T) {
	fail := false
	fake := func(name string) actool.CoreTool {
		return actool.Build(actool.Spec{Name: name, Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			if fail {
				return actool.Errorf("no"), nil
			}
			return actool.Text(name + " output"), nil
		}})
	}
	tools := map[string]actool.CoreTool{}
	for _, tool := range remindToRecord([]actool.CoreTool{fake("Bash"), fake("Read"), fake("record_fact"), fake("report_finding")}) {
		tools[tool.Name()] = tool
	}
	call := func(name string) string {
		t.Helper()
		res, err := tools[name].Call(t.Context(), json.RawMessage(`{}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	// reminded runs commands until one brings the reminder and says which it was.
	reminded := func() int {
		t.Helper()
		for i := 1; i <= 3*recordAfter; i++ {
			if out := call("Bash"); !strings.HasPrefix(out, "Bash output") {
				t.Fatalf("the output of the command is gone: %q", out)
			} else if strings.Contains(out, "report_finding") {
				return i
			}
		}
		return 0
	}
	if n := reminded(); n != recordAfter {
		t.Fatalf("reminded at command %d, want %d", n, recordAfter)
	}
	if n := reminded(); n != recordAfter {
		t.Fatalf("reminded again at command %d, want %d", n, recordAfter)
	}
	for _, record := range []string{"report_finding", "record_fact"} {
		for range recordAfter - 1 {
			call("Bash")
		}
		call(record)
		if n := reminded(); n != recordAfter {
			t.Fatalf("%s: reminded at command %d after it, want %d", record, n, recordAfter)
		}
	}
	// What was refused is not recorded, and reading a file is no test.
	for range recordAfter - 1 {
		call("Bash")
	}
	fail = true
	call("report_finding")
	fail = false
	if out := call("Read"); out != "Read output" {
		t.Fatalf("Read says %q", out)
	}
	if n := reminded(); n != 1 {
		t.Fatalf("a refused report counts: reminded at command %d, want 1", n)
	}
}

// TestWorkerRun: a worker's own run has the reminder, and ends with its share of the time.
func TestWorkerRun(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	expID, err := d.CreateExploration("worker run", "goal")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	ts := d.Exploration(expID)
	run := func(clock TaskClock, first string) []string {
		t.Helper()
		payload := map[string]any{"summary": "x"}
		id, err := ts.AddNode(db.KindIntent, payload, 0, "running", "planner", nil)
		if err != nil {
			t.Fatal(err)
		}
		calls := make([][2]string, recordAfter)
		for i := range calls {
			calls[i] = [2]string{"Bash", `{"command":"echo hi"}`}
		}
		calls[0][1] = `{"command":"` + first + `"}`
		p, raw := newScriptedAgent(calls...), []byte(`{"summary":"x"}`)
		if _, _, err := NewWorker(p, "test", t.TempDir(), nil, 0, 0).Execute(WithTaskClock(t.Context(), clock), "w", expID, nil, ts, &db.Node{ID: id, Payload: raw}, nil, nil, nil, nil); err != nil {
			t.Fatal(err)
		}
		return *p.sent
	}
	sent := run(TaskClock{DeadlineUnix: time.Now().Add(time.Hour).Unix()}, "echo hi")
	if len(sent) != recordAfter+1 || strings.Contains(sent[recordAfter-1], "기록 확인") || !strings.Contains(sent[recordAfter], "기록 확인") {
		t.Fatalf("%d requests, the last: %s", len(sent), sent[len(sent)-1])
	}
	sent = run(TaskClock{DeadlineUnix: time.Now().Add(time.Hour).Unix(), Share: 500 * time.Millisecond}, "sleep 5")
	if len(sent) < 2 || strings.Contains(sent[0], "예산 소진") || !strings.Contains(sent[1], "예산 소진") {
		t.Fatalf("not told to finish after its share: %d requests, the second: %s", len(sent), sent[min(1, len(sent)-1)])
	}
}
