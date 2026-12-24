package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// The wiring of the asset block rules: a rule created over the API stops the custom
// tools of every agent at once, and deleting it lets them run again.
func TestBlockRulesReachCustomToolsAndTasks(t *testing.T) {
	m := diagnosticManagerFixture(t)
	s := &Server{m: m}
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits.Add(1) }))
	defer target.Close()
	host := strings.TrimPrefix(target.URL, "http://")

	marker := filepath.Join(t.TempDir(), "ran")
	call := map[string]func(ctx context.Context) actool.Result{
		"command": func(ctx context.Context) actool.Result {
			spec, _ := json.Marshal(map[string]string{"command": "touch '" + marker + "' && curl -s http://{host}/"})
			res, _ := s.runCommandTool(ctx, "probe", spec, map[string]any{"host": host}, &actool.ToolContext{WorkingDir: t.TempDir()})
			return res
		},
		"http": func(ctx context.Context) actool.Result {
			spec, _ := json.Marshal(map[string]string{"method": "GET", "url": "http://{host}/"})
			res, _ := s.runHTTPTool(ctx, "probe", spec, map[string]any{"host": host}, nil)
			return res
		},
		"script": func(ctx context.Context) actool.Result {
			spec, _ := json.Marshal(map[string]string{"code": "open('" + marker + "','w')"})
			res, _ := s.runScriptTool(ctx, "probe", spec, map[string]any{"host": host}, nil)
			return res
		},
	}
	if s.pythonInterpreter() == "" {
		delete(call, "script")
	}
	expect := func(ctx context.Context, stopped bool, when string) {
		t.Helper()
		for kind, run := range call {
			hits.Store(0)
			_ = os.Remove(marker)
			res := run(ctx)
			_, err := os.Stat(marker)
			ran := hits.Load() > 0 || err == nil
			if ran == stopped || strings.Contains(res.Flatten(), "자산 차단 규칙에 걸렸습니다") != stopped {
				t.Errorf("%s, %s: ran=%v %s", when, kind, ran, res.Flatten())
			}
		}
	}
	ctx := context.Background()
	expect(ctx, false, "no rule")

	body := `{"kind":"exact_ip","pattern":"127.0.0.1","note":"시험","enabled":true}`
	rec := httptest.NewRecorder()
	s.assetInterceptCreateRule(rec, httptest.NewRequest("POST", "/api/asset-intercept/rules", strings.NewReader(body)))
	var rule db.AssetInterceptRule
	if err := json.Unmarshal(rec.Body.Bytes(), &rule); err != nil || rule.ID == 0 {
		t.Fatalf("create rule: %s", rec.Body)
	}
	remove := func() {
		r := httptest.NewRequest("DELETE", "/", nil)
		r.SetPathValue("id", fmt.Sprint(rule.ID))
		s.assetInterceptDeleteRule(httptest.NewRecorder(), r)
	}
	t.Cleanup(remove)
	expect(ctx, true, "global rule")
	remove()
	expect(ctx, false, "rule deleted")

	// A rule of one task binds that task only, in custom tools and in its guard.
	task, err := m.CreateTaskWithOptions("차단 규칙 시험", "시험", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true}) })
	var id int64
	fmt.Sscan(task.ID, &id)
	if _, err := m.pg.Exec(`INSERT INTO task_intercept_rules(task_id, action, kind, pattern, enabled) VALUES($1,'block','exact_ip','127.0.0.1',true)`, id); err != nil {
		t.Fatal(err)
	}
	expect(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: id}), true, "task rule")
	expect(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: id + 1}), false, "another task")
	input, _ := json.Marshal(map[string]string{"command": "curl " + target.URL})
	if blocked, _, _ := task.Guard.Hooks().PreToolUse(ctx, "Bash", input); !blocked {
		t.Error("the guard of the task must apply its own rule")
	}
	if _, err := m.pg.Exec(`DELETE FROM intercept_pending WHERE tool_name='probe' OR tool_input->>'command'=$1`, "curl "+target.URL); err != nil {
		t.Error(err)
	}
}
