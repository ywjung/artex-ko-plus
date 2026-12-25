package db

import "testing"

// Tool-call ids are only unique per model conversation: OpenAI-compatible
// models hand out ids such as "call_0" again in every task. A tool call must be
// paired with the result of its own task, not with every task's result.
func TestCommandsPairToolResultWithinTheTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	const sharedID = "call_0-commands-pairing"
	newTask := func(output string, isError bool) int64 {
		t.Helper()
		expID, err := d.CreateExploration("commands pairing", "pair within the task")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
		es := d.Exploration(expID)
		if _, err := es.AppendActivity(Activity{Worker: "work#1", Kind: "tool_use", Tool: "PairingProbe", ToolUseID: sharedID, Detail: `{"cmd":"id"}`}); err != nil {
			t.Fatal(err)
		}
		if _, err := es.AppendActivity(Activity{Worker: "work#1", Kind: "tool_result", Tool: "PairingProbe", ToolUseID: sharedID, Detail: output, IsError: isError}); err != nil {
			t.Fatal(err)
		}
		return expID
	}
	mine := newTask("output of my task", false)
	newTask("output of another task", true)

	records, total, err := d.ListCommands(&mine, "", 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(records) != 1 {
		t.Fatalf("task with one tool call lists %d row(s) (total %d): %+v", len(records), total, records)
	}
	if records[0].Output != "output of my task" || records[0].IsError {
		t.Fatalf("tool call was paired with another task's result: %+v", records[0])
	}

	stats, err := d.ToolStats(&mine, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(stats) != 1 || stats[0].Tool != "PairingProbe" || stats[0].Total != 1 || stats[0].Errors != 0 {
		t.Fatalf("tool tally counts another task's result: %+v", stats)
	}
}
