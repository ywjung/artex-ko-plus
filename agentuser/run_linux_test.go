package agentuser

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/tool"
)

// running are those of the given programs ("sleep 1001") that are still there. A program
// that ended has no command line any more.
func running(programs ...string) (left []string) {
	files, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, file := range files {
		line, _ := os.ReadFile(file)
		if program := strings.TrimRight(strings.ReplaceAll(string(line), "\x00", " "), " "); slices.Contains(programs, program) {
			left = append(left, program)
		}
	}
	slices.Sort(left)
	return left
}

func appear(t *testing.T, programs ...string) {
	t.Helper()
	for range 100 {
		if len(running(programs...)) == len(programs) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("started %v, running %v", programs, running(programs...))
}

// runBash runs a command like the session of an agent does, up to the end of the session.
func runBash(t *testing.T, ctx context.Context, work, command string) {
	t.Helper()
	manager, err := tool.NewManager("run-test")
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Cleanup()
	in, _ := json.Marshal(map[string]any{"command": command})
	res, err := Tools([]tool.CoreTool{tool.NewBash()})[0].Call(ctx, in, &tool.ToolContext{WorkingDir: work, Tasks: manager, Env: RunEnv(ctx)})
	if err != nil || res.IsError {
		t.Fatalf("%s: %s %v", command, res.Flatten(), err)
	}
}

func TestRunEndsWithEverythingItStarted(t *testing.T) {
	work, _ := setup(t)
	first, endFirst := Begin(t.Context(), 0)
	second, endSecond := Begin(t.Context(), 0)
	runBash(t, first, work, `sleep 1001 >/dev/null 2>&1 &
nohup sleep 1002 >/dev/null 2>&1 &
setsid sleep 1003 >/dev/null 2>&1 &
python3 -c 'import subprocess; subprocess.Popen(["sleep", "1004"], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)'
setsid sh -c 'env -i sleep 1005; true' >/dev/null 2>&1 &
env -i setsid sleep 1006 >/dev/null 2>&1 &
`)
	runBash(t, second, work, "setsid sleep 1007 >/dev/null 2>&1 &")
	appear(t, "sleep 1001", "sleep 1002", "sleep 1003", "sleep 1004", "sleep 1005", "sleep 1006", "sleep 1007")

	// 1006 dropped its mark, so it could be a program of the second run too.
	endFirst()
	if left := running("sleep 1001", "sleep 1002", "sleep 1003", "sleep 1004", "sleep 1005", "sleep 1006", "sleep 1007"); !slices.Equal(left, []string{"sleep 1006", "sleep 1007"}) {
		t.Errorf("after the first run: %v", left)
	}
	endSecond()
	if left := running("sleep 1006", "sleep 1007"); len(left) != 0 {
		t.Errorf("after the second run: %v", left)
	}

	// A run that began later cannot own it.
	third, endThird := Begin(t.Context(), 0)
	runBash(t, third, work, "env -i setsid sleep 1008 >/dev/null 2>&1 &")
	appear(t, "sleep 1008")
	time.Sleep(50 * time.Millisecond)
	_, endFourth := Begin(t.Context(), 0)
	defer endFourth()
	endThird()
	if left := running("sleep 1008"); len(left) != 0 {
		t.Errorf("after the third run: %v", left)
	}
}

// groups gives every run a group of its own, as package netguard does.
type groups struct{ last int }

func (g *groups) Enter(context.Context, int64) (int, func()) {
	g.last++
	return FirstGroup + g.last, func() {}
}
func (g *groups) Refused(context.Context, int) string { return "" }

// A run with a group of its own ends with all it started, also while one that began
// before it goes on: its rules go with it, and nothing would hold what is left.
func TestRunWithAGroupEndsWithEverythingItStarted(t *testing.T) {
	work, _ := setup(t)
	SetNetwork(&groups{})
	t.Cleanup(func() { SetNetwork(nil) })
	first, endFirst := Begin(t.Context(), 6)
	defer endFirst()
	second, endSecond := Begin(t.Context(), 7)
	runBash(t, first, work, "setsid sleep 1301 >/dev/null 2>&1 & env -i setsid sleep 1302 >/dev/null 2>&1 &")
	runBash(t, second, work, "nohup sleep 1303 >/dev/null 2>&1 & setsid sleep 1304 >/dev/null 2>&1 & env -i setsid sleep 1305 >/dev/null 2>&1 &")
	appear(t, "sleep 1301", "sleep 1302", "sleep 1303", "sleep 1304", "sleep 1305")
	endSecond()
	if left := running("sleep 1301", "sleep 1302", "sleep 1303", "sleep 1304", "sleep 1305"); !slices.Equal(left, []string{"sleep 1301", "sleep 1302"}) {
		t.Errorf("after the second run: %v", left)
	}
	endFirst()
	if left := running("sleep 1301", "sleep 1302"); len(left) != 0 {
		t.Errorf("after the first run: %v", left)
	}
}

// The app starts again in the same container after a crash, without the runs of before.
func TestSetupEndsWhatACrashLeftBehind(t *testing.T) {
	work, _ := setup(t)
	ctx, end := Begin(t.Context(), 0)
	defer end()
	runBash(t, ctx, work, "setsid sleep 1101 >/dev/null 2>&1 &")
	appear(t, "sleep 1101")
	runs, current = map[string]liveRun{}, nil
	if !Setup(filepath.Dir(work)) {
		t.Fatal("the separation is off")
	}
	if left := running("sleep 1101"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// Without a user of its own, an agent shares one with the app and with whoever started it.
func TestRunLeavesOtherProgramsOfTheUserAlone(t *testing.T) {
	if current != nil {
		t.Fatal("the separation is on")
	}
	ctx, end := Begin(t.Context(), 0)
	other := exec.Command("sleep", "1202")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = other.Process.Kill(); _ = other.Wait() })
	runBash(t, ctx, t.TempDir(), "setsid sleep 1201 >/dev/null 2>&1 &")
	appear(t, "sleep 1201", "sleep 1202")
	end()
	if left := running("sleep 1201", "sleep 1202"); !slices.Equal(left, []string{"sleep 1202"}) {
		t.Errorf("after the run: %v", left)
	}
}

func TestAbandoned(t *testing.T) {
	oldRuns, oldUser := runs, current
	t.Cleanup(func() { runs, current = oldRuns, oldUser })
	runs, current = map[string]liveRun{"live": {began: 100}, "live too": {began: 300, group: 20007}}, &identity{uid: 10001}
	all := map[int]process{
		1:  {pid: 1},
		7:  {pid: 7, ppid: 1},                // the app
		20: {pid: 20, ppid: 7, run: "live"},  // a command
		21: {pid: 21, ppid: 20, start: 50},   // what it started without its environment
		30: {pid: 30, ppid: 1, run: "over"},  // left behind
		31: {pid: 31, ppid: 30, start: 200},  // what that started
		40: {pid: 40, ppid: 1, start: 99},    // from before the run that goes on
		41: {pid: 41, ppid: 1, start: 100},   // could be of that run
		50: {pid: 50, ppid: 0, start: 10},    // docker exec
		51: {pid: 51, ppid: 50, start: 11},   // what somebody runs there
		60: {pid: 60, ppid: 9999, start: 10}, // its parent ended while we looked
		70: {pid: 70, ppid: 71, start: 10},   // numbers given out again
		71: {pid: 71, ppid: 70, start: 10},   // while we looked
		// The group tells the run, whatever else a program dropped.
		80: {pid: 80, ppid: 1, start: 301, gid: 20007},
		81: {pid: 81, ppid: 1, start: 301, gid: 20006},          // of a run that ended
		82: {pid: 82, ppid: 7, start: 301, gid: 20006},          // the app started it
		83: {pid: 83, ppid: 0, start: 301, gid: 10001},          // docker exec
		84: {pid: 84, ppid: 1, start: 301, gid: 10001},          // of a run without a group
		85: {pid: 85, ppid: 0, start: 301, gid: FirstGroup - 1}, // not ours
		86: {pid: 86, ppid: 0, start: 301, gid: FirstGroup + Groups},
	}
	for pid, want := range map[int]bool{20: false, 21: false, 30: true, 31: true, 40: true, 41: false, 50: false, 51: false, 60: false, 70: false,
		80: false, 81: true, 82: true, 83: false, 84: false, 85: false, 86: false} {
		if got := abandoned(all[pid], all); got != want {
			t.Errorf("%d: %v", pid, got)
		}
	}
	current = nil
	for pid, want := range map[int]bool{20: false, 30: true, 31: true, 40: false, 81: false} {
		if got := abandoned(all[pid], all); got != want {
			t.Errorf("without a user of its own, %d: %v", pid, got)
		}
	}
}
