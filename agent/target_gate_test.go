package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/targetgate"
	"github.com/Autumn-27/norma/llm"
)

type oneBlockRule struct{}

func (oneBlockRule) ListAssetInterceptRules() ([]db.AssetInterceptRule, error) {
	return []db.AssetInterceptRule{{Kind: "exact_domain", Pattern: "blocked.example", Enabled: true}}, nil
}
func (oneBlockRule) TaskInterceptRulesSplit(int64) (block, allow []db.AssetInterceptRule, err error) {
	return nil, nil, nil
}

// The planner and the main agent run a shell of their own, outside the intercept
// rules. The asset block list has to hold for them as it does for a worker.
func TestPlannerAndMainAgentKeepAwayFromBlockedAssets(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("차단 규칙 시험", "시험")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	ic := intercept.New(d)
	ic.SetTargets(targetgate.New(oneBlockRule{}, nil))
	g := guard.NewWithInterceptor(ic)

	for _, who := range []string{"planner", "mainagent"} {
		t.Run(who, func(t *testing.T) {
			dir := t.TempDir()
			commands := []string{
				"touch '" + filepath.Join(dir, "stopped") + "'; true || curl https://blocked.example/",
				"touch '" + filepath.Join(dir, "ran") + "'",
			}
			turn := 0
			provider := captureUsageProvider{stream: func(_ context.Context, yield func(llm.StreamEvent, error) bool) {
				events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
				if turn < len(commands) {
					input, _ := json.Marshal(map[string]string{"command": commands[turn]})
					events = []llm.StreamEvent{
						{Type: llm.SEToolUseStart, ToolID: fmt.Sprintf("call-%d", turn), ToolName: "Bash"},
						{Type: llm.SEToolInputJSON, Text: string(input)},
						{Type: llm.SEMessageDelta, StopReason: "tool_use"},
					}
				}
				turn++
				for _, event := range events {
					if !yield(event, nil) {
						return
					}
				}
			}}
			label := fmt.Sprintf("%s-%d", who, expID)
			ctx := intercept.WithTaskContext(guard.WithDiagnosticGuard(t.Context(), g), label, who, nil)
			t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, label) })
			if who == "planner" {
				_, _, err = NewPlanner(provider, "test-model", dir, nil, 0, 4).Plan(ctx, expID, d.Assets(), d.Exploration(expID), "시험", nil, nil)
			} else {
				_, err = NewMainAgent(provider, "test-model", dir, nil, 0, 4).Chat(ctx, expID, 0, d.Assets(), d.Exploration(expID), "시험", "실행", nil, func() {}, func([]int64) {}, func([]string) {}, func([]string) {})
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(dir, "stopped")); err == nil {
				t.Error("the command naming a blocked asset ran")
			}
			if _, err := os.Stat(filepath.Join(dir, "ran")); err != nil {
				t.Error("an ordinary command must still run")
			}
			rows, err := d.ListTaskIntercepts(label)
			if err != nil || len(rows) != 1 || rows[0].Status != "denied" || rows[0].AgentName != who || rows[0].DecisionSource != "rule" || rows[0].RuleName != "도메인(정확히 일치): blocked.example" {
				t.Errorf("approval history: %+v (%v)", rows, err)
			}
		})
	}
}
