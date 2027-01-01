package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

var lastPort atomic.Int64

// freeAddress is one that a proxy can open by itself. It is outside the range that the
// system hands out, where another program may be given it before the proxy has opened it.
func freeAddress(t *testing.T) string {
	t.Helper()
	for range 1000 {
		addr := fmt.Sprint("127.0.0.1:", 10000+(os.Getpid()*100+int(lastPort.Add(1)))%20000)
		if l, err := net.Listen("tcp", addr); err == nil {
			_ = l.Close()
			return addr
		}
	}
	t.Fatal("no port is free")
	return ""
}

// TestTheProxyKnowsTheTask: the app starts the recording proxy and makes the agents of a
// task. What they fetch is judged by the rules of that task, and a rule that comes while a
// connection is open ends it.
func TestTheProxyKnowsTheTask(t *testing.T) {
	if os.Getenv("ARTEX_PG_DSN") == "" {
		t.Skip("isolated ARTEX_PG_DSN required")
	}
	addr := freeAddress(t)
	m, err := NewManager(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	m.trafficOn = true
	soon := func(ok func() bool) bool {
		for range 250 {
			if ok() {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	if !soon(func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}) {
		t.Fatal("the recording proxy did not start")
	}

	var mu sync.Mutex
	open, asked := map[net.Conn]bool{}, 0
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		asked++
		mu.Unlock()
		fmt.Fprint(w, "from the target")
	}))
	target.Config.ConnState = func(c net.Conn, state http.ConnState) {
		mu.Lock()
		defer mu.Unlock()
		if state == http.StateClosed {
			delete(open, c)
		} else {
			open[c] = true
		}
	}
	target.Start()
	t.Cleanup(target.Close)
	count := func(f func() int) int { mu.Lock(); defer mu.Unlock(); return f() }

	var sent string // the last request to the model
	s := &Server{m: m, engine: NewEngine(m), llmHealth: newLLMHealthRegistry(m.pg), taskAgents: map[string]*taskAgentBundle{}, provByProfile: map[int64]*provEntry{}}
	s.llmOn, s.llmCfg = true, agent.Config{Model: "scripted-mock"}
	s.llmProv = retestProvider{func(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		raw, _ := json.Marshal(req.Messages)
		sent = string(raw)
		if strings.Contains(sent, `"WebFetch"`) {
			return says("끝")
		}
		return calls("WebFetch", map[string]any{"url": target.URL})
	}}
	var tasks [2]*Task
	var ids [2]int64
	for i := range tasks {
		if tasks[i], err = m.CreateTaskWithOptions("기록 프록시 시험", "시험", db.TaskCreateOptions{}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(tasks[i].ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true}) })
		ids[i] = mustTaskID(t, tasks[i].ID)
	}
	rule := func(handler http.HandlerFunc, id, rid int64, body string) db.AssetInterceptRule {
		t.Helper()
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.SetPathValue("id", fmt.Sprint(id))
		r.SetPathValue("rid", fmt.Sprint(rid))
		rec := httptest.NewRecorder()
		handler(rec, r)
		var out db.AssetInterceptRule
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		return out
	}

	// What is open when a rule comes, in every way a rule can come.
	tunnel := func(task int64) {
		t.Helper()
		port, stop, err := m.traffic.Relay(task)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		c, err := net.Dial("tcp", fmt.Sprint("127.0.0.1:", port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		in := bufio.NewReader(c)
		host := target.Listener.Addr().String()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		for _, ask := range []string{"CONNECT " + host, "GET /"} {
			fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: %s\r\n\r\n", ask, host)
			method, _, _ := strings.Cut(ask, " ")
			res, err := http.ReadResponse(in, &http.Request{Method: method})
			if err != nil || res.StatusCode != 200 {
				t.Fatal(ask, res, err)
			}
			if method == "GET" {
				_, _ = io.Copy(io.Discard, res.Body)
			}
		}
	}
	opened := func() int { return count(func() int { return len(open) }) }
	const loopback, elsewhere = `"kind":"exact_ip","pattern":"127.0.0.1"`, `"kind":"exact_ip","pattern":"203.0.113.9"`
	for name, comes := range map[string]func() func(){
		"made": func() func() {
			made := rule(s.taskInterceptCreateRule, ids[0], 0, `{"action":"block",`+loopback+`,"enabled":true}`)
			return func() { rule(s.taskInterceptDeleteRule, ids[0], made.ID, "") }
		},
		"changed": func() func() {
			made := rule(s.taskInterceptCreateRule, ids[0], 0, `{"action":"block",`+elsewhere+`,"enabled":true}`)
			rule(s.taskInterceptUpdateRule, ids[0], made.ID, `{"action":"block",`+loopback+`,"enabled":true}`)
			return func() { rule(s.taskInterceptDeleteRule, ids[0], made.ID, "") }
		},
		"switched on": func() func() {
			made := rule(s.taskInterceptCreateRule, ids[0], 0, `{"action":"block",`+loopback+`,"enabled":false}`)
			rule(s.taskInterceptToggleRule, ids[0], made.ID, `{"enabled":true}`)
			return func() { rule(s.taskInterceptDeleteRule, ids[0], made.ID, "") }
		},
		"made for everybody": func() func() {
			made := rule(s.assetInterceptCreateRule, 0, 0, `{`+loopback+`,"enabled":true}`)
			return func() { rule(s.assetInterceptDeleteRule, made.ID, 0, "") }
		},
	} {
		if !soon(func() bool { return opened() == 0 }) {
			t.Fatalf("%s: %d connections before it starts", name, opened())
		}
		tunnel(ids[0])
		tunnel(ids[1])
		if n := opened(); n != 2 {
			t.Fatalf("%s: %d connections", name, n)
		}
		undo := comes()
		left := 1 // that of the other task
		if name == "made for everybody" {
			left = 0
		}
		if !soon(func() bool { return opened() == left }) {
			t.Errorf("a rule is %s: %d connections are left, want %d", name, opened(), left)
		}
		undo()
		target.CloseClientConnections()
	}

	// What the agents of the app fetch.
	rule(s.taskInterceptCreateRule, ids[0], 0, `{"action":"block",`+loopback+`,"enabled":true}`)
	for who, start := range map[string]func(b *taskAgentBundle, task *Task, id int64) error{
		"worker": func(b *taskAgentBundle, task *Task, id int64) error {
			intent, err := task.Store.GetNode(addIntent(t, task))
			if err != nil {
				return err
			}
			_, _, err = b.wk.Execute(t.Context(), "work", id, m.assets, task.Store, intent, nil, nil, nil, nil)
			return err
		},
		"planner": func(b *taskAgentBundle, task *Task, id int64) error {
			_, _, err := b.pl.Plan(t.Context(), id, m.assets, task.Store, "시험", nil, nil)
			return err
		},
		"main agent": func(b *taskAgentBundle, task *Task, id int64) error {
			_, err := b.main.Chat(t.Context(), id, 0, m.assets, task.Store, "시험", "확인", nil, nil, nil, nil, nil)
			return err
		},
	} {
		for i, want := range []string{"자산 차단 규칙", "from the target"} {
			before := count(func() int { return asked })
			if err := start(s.agentsForTask(tasks[i]), tasks[i], ids[i]); err != nil {
				t.Fatal(who, err)
			}
			if n := count(func() int { return asked }) - before; n != i || !strings.Contains(sent, want) {
				t.Errorf("%s of task %d: the target was asked %d times, the model heard %.300s", who, i, n, sent)
			}
		}
	}

	// A tool of the user's own makes a client for each call, and leaves nothing open.
	target.CloseClientConnections()
	if !soon(func() bool { return opened() == 0 }) {
		t.Fatalf("%d connections before the calls", opened())
	}
	spec, _ := json.Marshal(map[string]any{"url": target.URL, "use_recording_proxy": true})
	for range 3 {
		if res, _ := s.runHTTPTool(agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: ids[1]}), "probe", spec, map[string]any{}, nil); res.IsError {
			t.Fatal(res.Flatten())
		}
	}
	if !soon(func() bool { return opened() == 0 }) {
		t.Errorf("%d connections are left by calls of an HTTP tool", opened())
	}
}
