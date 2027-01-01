package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func TestAddIntentRejectsUnknownAssetIDWithoutCreatingIntent(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() }) // after what the test cleans up
	task, err := d.CreateTask("unknown asset id", "verify intent input", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	before, err := store.ListByKind(db.KindIntent, 100)
	if err != nil {
		t.Fatal(err)
	}
	input := json.RawMessage(`{"intents":[{"summary":"verify lab target","asset_ids":[9223372036854775807]}]}`)
	result, err := tools.addIntent().Call(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(result.Flatten(), "asset_ids에는 list_assets") {
		t.Fatalf("missing actionable asset ID error: is_error=%v result=%q", result.IsError, result.Flatten())
	}
	after, err := store.ListByKind(db.KindIntent, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("unknown asset id created an intent: before=%d after=%d", len(before), len(after))
	}
}

// A task is taken up again for what was added to it, so the server is told which that is.
func TestAddedWorkIsNamed(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() }) // after what the test cleans up
	task, err := d.CreateTask("added work", "verify what was added", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	tools := NewToolSet(d.Exploration(task.ExplorationID), "human")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(d.Assets(), d.Companies())
	var added []int64
	tools.SetResumeTask(func(ids []int64) { added = ids })
	for _, test := range []struct {
		tool  actool.CoreTool
		input string
	}{
		{tools.addIntent(), `{"intents":[{"summary":"첫째"},{"summary":"없는 자산","asset_ids":[9223372036854775807]},{"summary":"셋째"}]}`},
		{tools.setGoals(), `{"goals":[{"text":"첫째"},{"text":""},{"text":"셋째"}]}`},
	} {
		added = nil
		result, err := test.tool.Call(t.Context(), json.RawMessage(test.input), nil)
		var out struct {
			IDs []int64 `json:"ids"`
		}
		if err != nil || json.Unmarshal([]byte(result.Flatten()), &out) != nil || len(out.IDs) != 3 || out.IDs[1] != 0 {
			t.Fatalf("%s %v", result.Flatten(), err)
		}
		if !slices.Equal(added, []int64{out.IDs[0], out.IDs[2]}) {
			t.Errorf("the server is told of %v, want the first and the last of %v", added, out.IDs)
		}
	}
}
