package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agentuser"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// alive reports whether the program that wrote its number to file is still there. It
// ends the program, so that a failed test leaves nothing behind.
func alive(t *testing.T, file string) bool {
	t.Helper()
	text, err := os.ReadFile(file)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(text)))
	if err != nil || pid == 0 {
		t.Fatalf("the program did not start: %q %v", text, err)
	}
	for range 50 { // until it is collected
		if syscall.Kill(pid, 0) != nil {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	return true
}

// A script that waits for a scanner ends when its task is stopped, and the scanner with it.
// Both hold the output open, which made the tool wait for the scanner to end by itself.
func TestScriptToolEndsWithItsTask(t *testing.T) {
	python := detectPython()
	if python == "" {
		t.Skip("python3 unavailable")
	}
	for name, apart := range map[string]string{"in the group of the script": "False", "in a session of its own": "True"} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pid")
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			go func() { // once the scanner runs
				for ; ctx.Err() == nil; time.Sleep(10 * time.Millisecond) {
					if pid, _ := os.ReadFile(file); len(pid) > 0 {
						stop()
					}
				}
			}()
			begun := time.Now()
			out, _ := execPython(ctx, python, "scan", `import subprocess, time
print("before", flush=True)
child = subprocess.Popen(["sleep", "60"], start_new_session=`+apart+`)
open("`+file+`", "w").write(str(child.pid))
time.sleep(60)`, nil, t.TempDir(), nil, time.Minute)
			if took := time.Since(begun); took > 30*time.Second || !strings.HasPrefix(out, "before\n") {
				t.Errorf("after %v: %q", took, out)
			}
			if left := alive(t, file); left && apart == "False" { // the end of the run finds the other
				t.Error("the scanner goes on")
			}
		})
	}
}

func TestScriptToolEndsWithItsTime(t *testing.T) {
	python := detectPython()
	if python == "" {
		t.Skip("python3 unavailable")
	}
	begun := time.Now()
	out, err := execPython(t.Context(), python, "scan", `import subprocess
subprocess.run(["sleep", "60"])`, nil, t.TempDir(), nil, time.Second)
	if took := time.Since(begun); err != nil || took > 30*time.Second || !strings.Contains(out, "시간 초과") {
		t.Errorf("after %v: %q %v", took, out, err)
	}
}

// What a script printed through a child that ends after it is still the answer.
func TestScriptToolWaitsForItsOutput(t *testing.T) {
	python := detectPython()
	if python == "" {
		t.Skip("python3 unavailable")
	}
	out, err := execPython(t.Context(), python, "scan", `import subprocess
subprocess.Popen(["sh", "-c", "sleep 0.5; echo late"])`, nil, t.TempDir(), nil, 20*time.Second)
	if err != nil || out != "late\n" {
		t.Errorf("%q %v", out, err)
	}
}

// A command tried out in the editor is over with its shell or its time limit, whoever
// still holds its output open.
func TestCommandTrialDoesNotWaitForWhatItLeft(t *testing.T) {
	for name, c := range map[string]struct {
		command string
		limit   time.Duration
		failed  bool
		want    string
	}{
		"goes on behind it":   {"(sleep 60 &); echo started", time.Minute, false, "started\n"},
		"runs out of time":    {"sleep 60 | cat", time.Second, true, "시간 초과"},
		"fails":               {"echo no; exit 3", time.Minute, true, "no\n\n\n[exit code 3]"},
		"does not print much": {"true", time.Minute, false, "(command produced no output)"},
	} {
		t.Run(name, func(t *testing.T) {
			spec, _ := json.Marshal(commandExec{Command: c.command, TimeoutMs: int(c.limit.Milliseconds())})
			begun := time.Now()
			res, err := (&Server{}).runCommandTool(t.Context(), "test", spec, nil, &actool.ToolContext{WorkingDir: t.TempDir()})
			if took := time.Since(begun); err != nil || took > 30*time.Second || res.IsError != c.failed || !strings.Contains(res.Flatten(), c.want) {
				t.Errorf("after %v: %+v %v", took, res, err)
			}
		})
	}
}

// The server of an MCP is part of the run that connects to it, with its own settings kept.
func TestMCPServerBelongsToTheRun(t *testing.T) {
	python := detectPython()
	if python == "" {
		t.Skip("python3 unavailable")
	}
	file := filepath.Join(t.TempDir(), "env")
	args, _ := json.Marshal([]string{"-c", `import json, os, sys
open(sys.argv[1], "w").write("ARTEX_RUN=" + os.environ.get("ARTEX_RUN", "") + " " + os.environ.get("KEY", ""))
for line in sys.stdin:
    call = json.loads(line)
    if "id" in call:
        print(json.dumps({"jsonrpc": "2.0", "id": call["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "x", "version": "1"}}}), flush=True)
`, file})
	ctx, end := agentuser.Begin(t.Context(), 0)
	defer end()
	client, err := connectMCP(ctx, &db.MCPServer{Name: "x", Transport: "stdio", Command: python, Args: args, Env: json.RawMessage(`{"KEY":"kept"}`)})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if got, _ := os.ReadFile(file); string(got) != agentuser.RunEnv(ctx)[0]+" kept" {
		t.Errorf("environment of the server: %q", got)
	}
}

// Trying a tool out in the editor is a run too.
func TestTryingAToolLeavesNothingBehind(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("programs are found through /proc")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil || m.pg == nil {
		t.Skipf("database unavailable (%v)", err)
	}
	dir := t.TempDir()
	s := New(context.Background(), m, dir, dir, dir)
	defer s.Close()
	for kind, exec := range map[string]string{
		"command":                       `{"command": "setsid sleep 600 >/dev/null 2>&1 & echo $! > FILE"}`,
		"command that holds the output": `{"command": "setsid sleep 600 & echo $! > FILE"}`,
		"script":                        `{"code": "import subprocess\nchild = subprocess.Popen(['sleep', '600'], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\nopen('FILE', 'w').write(str(child.pid))"}`,
	} {
		t.Run(kind, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "pid")
			kind, _, _ := strings.Cut(kind, " ")
			body, _ := json.Marshal(map[string]any{"kind": kind, "exec": json.RawMessage(strings.ReplaceAll(exec, "FILE", file))})
			rec := httptest.NewRecorder()
			s.pgTestCustomTool(rec, httptest.NewRequest(http.MethodPost, "/api/tools/custom/test", bytes.NewReader(body)))
			if rec.Code != 200 || strings.Contains(rec.Body.String(), `"is_error":true`) {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if alive(t, file) {
				t.Error("still running")
			}
		})
	}
}
