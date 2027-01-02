package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/targetgate"
	"github.com/Autumn-27/artex/traffic"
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

// blockRules is a source of block rules without a database.
type blockRules struct {
	global []db.AssetInterceptRule
	own    map[int64][]db.AssetInterceptRule
}

func (r blockRules) ListAssetInterceptRules() ([]db.AssetInterceptRule, error) { return r.global, nil }

func (r blockRules) TaskInterceptRulesSplit(taskID int64) (block, allow []db.AssetInterceptRule, err error) {
	return r.own[taskID], nil, nil
}

func startRecorder(t *testing.T, gate *targetgate.Gate) *traffic.Traffic {
	t.Helper()
	addr := freeAddress(t)
	recorder, err := traffic.Open(t.TempDir(), addr)
	if err != nil {
		t.Fatal(err)
	}
	judgeBy(recorder, gate)
	go func() { _ = recorder.Start() }()
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return recorder
}

// TestURLRulesOfATask: the proxy reads what goes through a tunnel as long as a rule of the
// task needs the path, also where it would rather pass the host on unread.
func TestURLRulesOfATask(t *testing.T) {
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/odd" {
			fmt.Fprint(w, "from the target")
			return
		}
		if c, _, err := w.(http.Hijacker).Hijack(); err == nil {
			fmt.Fprint(c, "HTTP/1.1 200 OK\r\nno colon in this line\r\n\r\n")
			_ = c.Close()
		}
	}))
	target.StartTLS()
	defer target.Close()
	gate := targetgate.New(blockRules{own: map[int64][]db.AssetInterceptRule{7: {{Enabled: true, Kind: "fuzzy_url", Pattern: "/admin"}}}}, nil)
	recorder := startRecorder(t, gate)
	ask := func(task int64, path string) (int, string) {
		through, err := url.Parse(recorder.ProxyAddrFor(task))
		if err != nil {
			t.Fatal(err)
		}
		c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(through), DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		res, err := c.Get(target.URL + path)
		if err != nil {
			return 0, err.Error()
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(body)
	}
	ask(8, "/odd")
	for range 2 {
		if code, body := ask(7, "/admin"); code != http.StatusForbidden || !strings.Contains(body, "자산 차단 규칙") {
			t.Errorf("a task with the rule: %d %q", code, body)
		}
		if code, body := ask(8, "/admin"); code != 200 || body != "from the target" {
			t.Errorf("a task without it: %d %q", code, body)
		}
		ask(7, "/odd")
	}
}

// TestRedirectsToBlockedTargets: a target decides where it sends a request on to, so that
// place is judged like the first one, by the rules of the task as well.
func TestRedirectsToBlockedTargets(t *testing.T) {
	var hits atomic.Int32
	count := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "from the other target")
	})
	plain, secure := httptest.NewServer(count), httptest.NewTLSServer(count)
	defer plain.Close()
	defer secure.Close()
	open := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/plain":
			http.Redirect(w, r, plain.URL+"/x", http.StatusFound)
		case "/secure":
			http.Redirect(w, r, secure.URL+"/x", http.StatusFound)
		case "/around":
			http.Redirect(w, r, "/around", http.StatusFound)
		case "/here":
			http.Redirect(w, r, "/", http.StatusFound)
		default:
			fmt.Fprint(w, "from the first target")
		}
	}))
	defer open.Close()
	var rules []db.AssetInterceptRule
	for _, srv := range []*httptest.Server{plain, secure} {
		_, address, _ := strings.Cut(srv.URL, "://")
		rules = append(rules, db.AssetInterceptRule{Enabled: true, Kind: "fuzzy_url", Pattern: address})
	}
	gate := targetgate.New(blockRules{own: map[int64][]db.AssetInterceptRule{7: rules}}, nil)

	recorder := startRecorder(t, gate)

	m := diagnosticManagerFixture(t)
	m.targets, m.traffic = gate, recorder
	s := &Server{m: m}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE tool_name='probe'`) })
	ways := map[string]func(ctx context.Context, url string) actool.Result{
		"http tool": func(ctx context.Context, url string) actool.Result {
			spec, _ := json.Marshal(map[string]string{"url": url})
			res, _ := s.runHTTPTool(ctx, "probe", spec, map[string]any{}, nil)
			return res
		},
		"http tool, recorded": func(ctx context.Context, url string) actool.Result {
			spec, _ := json.Marshal(map[string]any{"url": url, "use_recording_proxy": true})
			res, _ := s.runHTTPTool(ctx, "probe", spec, map[string]any{}, nil)
			return res
		},
		"WebFetch, recorded": func(ctx context.Context, url string) actool.Result {
			in, _ := json.Marshal(map[string]string{"url": url})
			fetch := actool.NewWebFetch(actool.WebFetchConfig{Proxy: s.m.FetchProxy(agent.RunInfoFrom(ctx).TaskID), CACert: s.m.ProxyCACert()})
			res, err := fetch.Call(ctx, in, nil)
			if err != nil {
				t.Error(err)
			}
			return res
		},
	}
	for name, way := range ways {
		s.m.trafficOn = name != "http tool"
		seven := agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: 7})
		eight := agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: 8})
		for _, path := range []string{"/", "/here"} {
			if res := way(seven, open.URL+path); res.IsError || !strings.Contains(res.Flatten(), "from the first target") {
				t.Errorf("%s, %s: %s", name, path, res.Flatten())
			}
		}
		for _, path := range []string{"/plain", "/secure"} {
			hits.Store(0)
			if res := way(seven, open.URL+path); hits.Load() != 0 || !strings.Contains(res.Flatten(), "자산 차단 규칙") {
				t.Errorf("%s, %s: %d requests, %s", name, path, hits.Load(), res.Flatten())
			}
			if name == "http tool" && path == "/secure" {
				continue // its certificate is of a test
			}
			if res := way(eight, open.URL+path); hits.Load() != 1 || !strings.Contains(res.Flatten(), "from the other target") {
				t.Errorf("%s, %s of another task: %d requests, %s", name, path, hits.Load(), res.Flatten())
			}
		}
	}
	s.m.trafficOn = false
	if res := ways["http tool"](t.Context(), open.URL+"/around"); !res.IsError || !strings.Contains(res.Flatten(), "리디렉션") {
		t.Errorf("no end of redirects: %s", res.Flatten())
	}
	var noted int
	if err := m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name='probe' AND status='denied'`).Scan(&noted); err != nil || noted == 0 {
		t.Errorf("%d refusals are on record (%v)", noted, err)
	}
}

// TestHTTPToolJudgesTheAddress: without the recording proxy the tool connects by itself. What
// counts is where the name leads then, not only what was known of it before.
func TestHTTPToolJudgesTheAddress(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "from the target")
	}))
	defer target.Close()
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	m := diagnosticManagerFixture(t)
	closed := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_ip", Pattern: "127.0.0.1"}, {Enabled: true, Kind: "exact_ip", Pattern: "::1"}}
	// With a global proxy, names are not looked up here: nothing is known of localhost before.
	m.targets = targetgate.New(blockRules{own: map[int64][]db.AssetInterceptRule{7: closed}}, func() bool { return true })
	s := &Server{m: m}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE tool_name='probe'`) })
	spec, _ := json.Marshal(map[string]string{"url": "http://localhost:" + port + "/"})
	for task, want := range map[int64]string{7: "자산 차단 규칙", 8: "from the target"} {
		hits.Store(0)
		res, err := s.runHTTPTool(agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: task}), "probe", spec, map[string]any{}, nil)
		if err != nil || !strings.Contains(res.Flatten(), want) || (hits.Load() == 0) != (task == 7) {
			t.Errorf("task %d: %d requests, %s (%v)", task, hits.Load(), res.Flatten(), err)
		}
	}
	var noted int
	if err := m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name='probe' AND status='denied'`).Scan(&noted); err != nil || noted != 1 {
		t.Errorf("%d refusals are on record, want 1 (%v)", noted, err)
	}
}

// TestRulesTheNetworkCannotApply: a rule that names no range of addresses only stops what a
// command says. The lists and what a save answers tell which ones these are.
func TestRulesTheNetworkCannotApply(t *testing.T) {
	m := diagnosticManagerFixture(t)
	s := &Server{m: m}
	task, err := m.CreateTaskWithOptions("범위가 없는 규칙", "시험", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true}) })
	type shown struct {
		ID       int64  `json:"id"`
		Pattern  string `json:"pattern"`
		TextOnly bool   `json:"text_only"`
	}
	call := func(handler http.HandlerFunc, method, body string, rule int64) []shown {
		t.Helper()
		r := httptest.NewRequest(method, "/", strings.NewReader(body))
		r.SetPathValue("id", task.ID)
		r.SetPathValue("rid", fmt.Sprint(rule))
		rec := httptest.NewRecorder()
		handler(rec, r)
		var list struct{ Rules []shown }
		var one shown
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		if list.Rules == nil {
			_ = json.Unmarshal(rec.Body.Bytes(), &one)
			return []shown{one}
		}
		return list.Rules
	}
	byPattern := func(rules []shown) map[string]bool {
		out := map[string]bool{}
		for _, r := range rules {
			out[r.Pattern] = r.TextOnly
		}
		return out
	}
	for pattern, want := range map[string]bool{".5.9": true, "203.0.113.": false} {
		body := fmt.Sprintf(`{"kind":"fuzzy_ip","pattern":%q,"enabled":true}`, pattern)
		global := call(s.assetInterceptCreateRule, "POST", body, 0)[0]
		t.Cleanup(func() { _ = m.pg.DeleteAssetInterceptRule(global.ID) })
		own := call(s.taskInterceptCreateRule, "POST", strings.Replace(body, "{", `{"action":"block",`, 1), 0)[0]
		if global.TextOnly != want || own.TextOnly != want {
			t.Errorf("%s, saved: %+v %+v", pattern, global, own)
		}
		if got, ok := byPattern(call(s.assetInterceptListRules, "GET", "", 0))[pattern]; got != want || !ok {
			t.Errorf("%s in the list: %v %v", pattern, got, ok)
		}
		if got, ok := byPattern(call(s.taskInterceptListRules, "GET", "", 0))[pattern]; got != want || !ok {
			t.Errorf("%s in the list of the task: %v %v", pattern, got, ok)
		}
		// The other way round, by an update.
		other := map[bool]string{true: "10.0.5.1", false: ".7.9"}[want]
		changed := call(s.taskInterceptUpdateRule, "PUT", fmt.Sprintf(`{"action":"block","kind":"fuzzy_ip","pattern":%q,"enabled":true}`, other), own.ID)[0]
		if changed.Pattern != other || changed.TextOnly == want {
			t.Errorf("%s, changed: %+v", pattern, changed)
		}
		r := httptest.NewRequest("PUT", "/", strings.NewReader(fmt.Sprintf(`{"kind":"fuzzy_ip","pattern":%q,"enabled":true}`, other)))
		r.SetPathValue("id", fmt.Sprint(global.ID))
		rec := httptest.NewRecorder()
		s.assetInterceptUpdateRule(rec, r)
		if err := json.Unmarshal(rec.Body.Bytes(), &changed); err != nil || changed.Pattern != other || changed.TextOnly == want {
			t.Errorf("%s, changed: %s", pattern, rec.Body)
		}
	}
	// An allow rule says what may be registered. It is no matter of the network.
	if allow := call(s.taskInterceptCreateRule, "POST", `{"action":"allow","kind":"fuzzy_ip","pattern":".5.9","enabled":true}`, 0)[0]; allow.TextOnly {
		t.Errorf("an allow rule: %+v", allow)
	}
}
