package server

import (
	"sync"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestTerminalHookFiresOncePerTransition pins the auto-retest trigger: the
// manager calls the terminal hook exactly once when a task first reaches a
// terminal status, and not again on a repeat write.
func TestTerminalHookFiresOncePerTransition(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager/DB unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })

	task, err := m.CreateTaskWithOptions("terminal hook", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	id := mustTaskID(t, task.ID)
	t.Cleanup(func() { m.pg.DeleteTask(id) })

	var mu sync.Mutex
	var fired []int64
	m.SetTerminalHook(func(got int64) {
		mu.Lock()
		fired = append(fired, got)
		mu.Unlock()
	})

	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "done"); err != nil { // repeat: must not re-fire
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(fired) != 1 || fired[0] != id {
		t.Fatalf("terminal hook must fire once with %d, got %v", id, fired)
	}
}

// TestAutoRetestOnDoneToggle pins the setting default (off) and that the toggle
// persists through the manager.
func TestAutoRetestOnDoneToggle(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager/DB unavailable: %v", err)
	}
	t.Cleanup(func() { m.Close() })

	if m.AutoRetestOnDone() {
		t.Fatal("auto-retest must default to off")
	}
	if err := m.SetAutoRetestOnDone(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.SetAutoRetestOnDone(false) })
	if !m.AutoRetestOnDone() {
		t.Fatal("auto-retest must be on after enabling it")
	}
}
