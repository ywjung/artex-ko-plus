package agent

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const testMarkID = "0f8fad5b-d9cb-469f-a165-70867728950e"

// markTarget is a target that keeps "body header header…" of every request.
func markTarget(t *testing.T) (port string, seen func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, strings.TrimSpace(string(body)+" "+strings.Join(r.Header.Values(verificationHeader), " ")))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := got
		got = nil
		return out
	}
}

func TestCurlToATargetCarriesTheID(t *testing.T) {
	port, seen := markTarget(t)
	target, elsewhere := "http://127.0.0.1:"+port, "http://localhost:"+port
	mark := RequestMark{ID: testMarkID, Targets: func(hosts []string) ([]string, error) {
		if slices.Contains(hosts, "fails") {
			return nil, errors.New("no database")
		}
		return slices.DeleteFunc(hosts, func(h string) bool { return h != "127.0.0.1" }), nil
	}}
	bash := func(tools []actool.CoreTool, in map[string]any) actool.Result {
		t.Helper()
		raw, _ := json.Marshal(in)
		res, err := tools[0].Call(t.Context(), raw, &actool.ToolContext{WorkingDir: t.TempDir(), Env: []string{"KEPT=kept"}})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	tools := markRequests([]actool.CoreTool{actool.NewBash()}, mark)
	for name, tc := range map[string]struct {
		command string
		want    []string
	}{
		"without the header":     {"curl -s " + target + "/a", []string{testMarkID}},
		"without the scheme":     {"curl -s 127.0.0.1:" + port + "/a?b=1", []string{testMarkID}},
		"address in a variable":  {"set -eu\nT=" + target + "\nfor i in 1 2; do curl -s \"$T/$i\" | cat; done", []string{testMarkID, testMarkID}},
		"with the header":        {"curl -s -H 'X-ARTEX-Verification-ID: own' " + target, []string{"own"}},
		"header in a variable":   {"H='x-artex-verification-id: own'; curl -s " + target + " -H \"$H\"", []string{"own"}},
		"body from a pipe":       {"printf %s \"$KEPT\" | curl -s --data @- " + target, []string{"kept " + testMarkID}},
		"in a script":            {"cat > s.sh <<'E'\ncurl -s " + target + "\ncurl -s -H 'X-ARTEX-Verification-ID: own' " + target + "\nE\nbash s.sh", []string{testMarkID, "own"}},
		"elsewhere":              {"curl -s " + elsewhere, []string{""}},
		"elsewhere and a target": {"curl -s " + elsewhere + "; curl -s " + target, []string{"", testMarkID}},
		"target only as a value": {"curl -s '" + elsewhere + "/?next=" + target + "'", []string{""}},
		"targets are not known":  {"curl -s " + target + " # fails", []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			res := bash(tools, map[string]any{"command": tc.command, "timeout_ms": 20000})
			if got := seen(); res.IsError || !slices.Equal(got, tc.want) {
				t.Errorf("대상이 받은 것 %q, want %q (%s)", got, tc.want, res.Flatten())
			}
		})
	}
	if res := bash(tools, map[string]any{"command": "curl -s " + target + "; curl -s http://127.0.0.1:1/"}); !strings.Contains(res.Flatten(), "[exit code 7]") {
		t.Errorf("curl의 종료 코드가 바뀌었습니다: %s", res.Flatten())
	}
	seen()
	for _, off := range []RequestMark{{}, {ID: "'; id; '", Targets: mark.Targets}, {ID: testMarkID}} {
		if bash(markRequests([]actool.CoreTool{actool.NewBash()}, off), map[string]any{"command": "curl -s " + target}); !slices.Equal(seen(), []string{""}) {
			t.Errorf("표식 %+v 로 헤더를 붙였습니다", off)
		}
	}
	if got := markingCurl(testMarkID, []string{"a'b", "x y", "$(id)", ""}); got != "" {
		t.Errorf("셸로 읽힐 이름을 넣었습니다: %s", got)
	}
}

// Every agent of a task, and one that tests a finding again.
func TestAgentsMarkTheirRequests(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("mark", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if _, err := d.Assets().AddAgentScope(task.ID, "ip", "127.0.0.1", "", "manual"); err != nil {
		t.Fatal(err)
	}
	port, seen := markTarget(t)
	command, _ := json.Marshal(map[string]string{"command": "curl -s http://127.0.0.1:" + port})
	ts, id := d.Exploration(task.ExplorationID), func() string { return testMarkID }
	for who, start := range map[string]func(p scriptedAgent) error{
		"worker": func(p scriptedAgent) error {
			payload := map[string]any{"summary": "확인"}
			node, err := ts.AddNode("intent", payload, 0, "running", "planner", nil)
			if err != nil {
				return err
			}
			raw, _ := json.Marshal(payload)
			w := NewWorker(p, "test", t.TempDir(), nil, 0, 5)
			w.SetVerificationID(id)
			_, _, err = w.Execute(t.Context(), "work", task.ID, d.Assets(), ts, &db.Node{ID: node, Payload: raw}, nil, nil, nil, nil)
			return err
		},
		"planner": func(p scriptedAgent) error {
			pl := NewPlanner(p, "test", t.TempDir(), nil, 0, 5)
			pl.SetVerificationID(id)
			_, _, err := pl.Plan(t.Context(), task.ID, d.Assets(), ts, "시험", nil, nil)
			return err
		},
		"mainagent": func(p scriptedAgent) error {
			m := NewMainAgent(p, "test", t.TempDir(), nil, 0, 5)
			m.SetVerificationID(id)
			_, err := m.Chat(t.Context(), task.ID, 0, d.Assets(), ts, "시험", "확인", nil, nil, nil, nil, nil)
			return err
		},
		"retester": func(p scriptedAgent) error {
			ctx := WithRequestMark(t.Context(), taskRequestMark(testMarkID, d.Assets(), task.ID))
			_, err := NewChatAgent(p, "test", t.TempDir(), nil, 0).Chat(ctx, "assistant", "s1", "확인", 5, 0, false, nil)
			return err
		},
	} {
		if err := start(newScriptedAgent([2]string{"Bash", string(command)})); err != nil {
			t.Fatal(who, err)
		}
		if got := seen(); !slices.Equal(got, []string{testMarkID}) {
			t.Errorf("%s: 대상이 받은 ID %q", who, got)
		}
	}
}
