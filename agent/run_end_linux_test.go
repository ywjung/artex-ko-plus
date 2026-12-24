package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A paused or deleted task must not go on sending requests: what a command left running,
// even apart from its shell, ends with the run of the agent.
func TestNothingOutlivesTheRunOfAnAgent(t *testing.T) {
	for who, start := range agentRuns(t, func() []TestAccount { return nil }) {
		for how, wait := range map[string]string{"finished": "", "stopped": "\nsleep 60"} {
			t.Run(who+"/"+how, func(t *testing.T) {
				dir := t.TempDir()
				file := filepath.Join(dir, "pid")
				command, _ := json.Marshal(map[string]string{"command": "setsid sh -c 'echo $$ > " + file + "; exec sleep 600' >/dev/null 2>&1 &\nuntil [ -s " + file + " ]; do sleep 0.1; done" + wait})
				ctx, stop := context.WithCancel(t.Context())
				defer stop()
				done := make(chan error, 1)
				go func() { done <- start(ctx, newScriptedAgent([2]string{"Bash", string(command)}), dir) }()
				var pid string
				for deadline := time.Now().Add(20 * time.Second); pid == "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
					text, _ := os.ReadFile(file)
					pid = strings.TrimSpace(string(text))
				}
				if pid == "" {
					t.Fatal("the command did not start")
				}
				if how == "stopped" {
					stop()
				}
				select {
				case err := <-done:
					if how == "finished" && err != nil {
						t.Fatal(err)
					}
				case <-time.After(20 * time.Second):
					t.Fatal("the run did not end")
				}
				if stat, err := os.ReadFile("/proc/" + pid + "/stat"); err == nil && !strings.Contains(string(stat), ") Z ") {
					t.Errorf("still running: %s", stat)
					n, _ := strconv.Atoi(pid)
					_ = syscall.Kill(n, syscall.SIGKILL)
				}
			})
		}
	}
}
