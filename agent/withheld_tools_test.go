package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The SDK gives every session a tool of its own that runs commands. It knows nothing of
// what the app puts around Bash: the block list, the approval of commands, the recording
// proxy and the mark of requests.
func TestCommandsRunThroughBashOnly(t *testing.T) {
	for who, start := range agentRuns(t, func() []TestAccount { return nil }) {
		t.Run(who, func(t *testing.T) {
			dir := t.TempDir()
			past, through := filepath.Join(dir, "monitor"), filepath.Join(dir, "bash")
			command := func(file string) string {
				in, _ := json.Marshal(map[string]string{"command": "touch '" + file + "'"})
				return string(in)
			}
			p := newScriptedAgent([2]string{"Monitor", command(past)}, [2]string{"Bash", `{"command":"sleep 0.3"}`}, [2]string{"Bash", command(through)})
			if err := start(t.Context(), p, dir); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(through); err != nil {
				t.Fatalf("Bash 가 명령을 실행하지 않았습니다: %v", err)
			}
			if _, err := os.Stat(past); err == nil {
				t.Error("Monitor 가 검사 없이 명령을 실행했습니다")
			}
			if sent := strings.Join(*p.sent, "\n"); !strings.Contains(sent, "tool 'Monitor' is disallowed") {
				t.Error("에이전트가 Monitor 를 쓸 수 없다는 말을 듣지 못했습니다")
			}
		})
	}
}
