package agentuser

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/norma/tool"
)

// These tests need root and the helpers of the app image, so they skip elsewhere.
// scripts/agent-user-test.sh runs them in the image.
func setup(t *testing.T) (work, secret string) {
	t.Helper()
	if _, err := find(); err != nil {
		if os.Getenv("ARTEX_AGENT_USER_TEST") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	data := t.TempDir()
	// t.TempDir sits in a folder only root enters, like a data folder can be.
	for dir := data; dir != os.TempDir(); dir = filepath.Dir(dir) {
		if err := os.Chmod(dir, 0o711); err != nil {
			t.Fatal(err)
		}
	}
	path := os.Getenv("PATH")
	t.Cleanup(func() { current = nil; os.Setenv("PATH", path) })
	if !Setup(data) {
		t.Fatal("the separation is off")
	}
	closed := filepath.Join(data, "private")
	secret = filepath.Join(closed, "key")
	work = filepath.Join(data, "work")
	if err := os.Mkdir(closed, 0o700); err != nil {
		t.Fatal(err)
	}
	// Readable for all: the folder has to protect it, as on Docker Desktop.
	if err := os.WriteFile(secret, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Dir(work); err != nil {
		t.Fatal(err)
	}
	return work, secret
}

func TestAgentReadsSkillsMadeForOneUser(t *testing.T) {
	work, _ := setup(t)
	skills := filepath.Join(filepath.Dir(work), "skills")
	guide := filepath.Join(skills, "web-recon", "SKILL.md")
	if err := os.MkdirAll(filepath.Dir(guide), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(guide, []byte("steps"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() (text []byte, err error) {
		As(func() { text, err = os.ReadFile(guide) })
		return text, err
	}
	if _, err := read(); err == nil {
		t.Fatal("readable from the start, so this test shows nothing")
	}
	LetRead(skills)
	if text, err := read(); err != nil || string(text) != "steps" {
		t.Errorf("%q %v", text, err)
	}
	LetRead(filepath.Join(skills, "not-there")) // the app makes the folder later
}

func TestToolsWorkWithTheRightsOfTheAgent(t *testing.T) {
	work, secret := setup(t)
	manager, err := tool.NewManager("agent-user-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.Cleanup)
	tc := &tool.ToolContext{WorkingDir: work, OutputDir: filepath.Join(work, "cmd-output"), Tasks: manager}
	tools := map[string]tool.CoreTool{}
	for _, ct := range Tools(append(tool.DefaultTools(), tool.ShellSessionTools()...)) {
		tools[ct.Name()] = ct
	}
	call := func(name string, in map[string]any) (string, bool) {
		t.Helper()
		raw, _ := json.Marshal(in)
		res, err := tools[name].Call(context.Background(), raw, tc)
		if err != nil {
			return err.Error(), false
		}
		var b strings.Builder
		for _, c := range res.Content {
			b.WriteString(c.Text)
		}
		return b.String(), !res.IsError
	}
	bash := func(command string) (string, bool) {
		t.Helper()
		return call("Bash", map[string]any{"command": command})
	}

	if out, _ := bash("id -u; echo $HOME; touch $HOME/x && echo home-ok; type -p bash"); !strings.Contains(out, "10001\n/home/agent\nhome-ok\n/usr/bin/bash") {
		t.Errorf("user of a command: %s", out)
	}
	if err := os.Symlink(secret, filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{secret, filepath.Join(work, "link"), "/proc/self/environ", "/proc/1/environ", "/etc/shadow"} {
		if out, ok := bash("cat " + path); ok && path != "/proc/self/environ" {
			t.Errorf("a command read %s: %.40q", path, out)
		}
		if out, ok := call("Read", map[string]any{"file_path": path}); ok {
			t.Errorf("Read opened %s: %.40q", path, out)
		}
	}
	if out, _ := call("Grep", map[string]any{"pattern": "top", "path": filepath.Dir(secret), "output_mode": "content"}); strings.Contains(out, "secret") {
		t.Errorf("Grep searched the closed folder: %s", out)
	}
	if out, ok := call("Write", map[string]any{"file_path": helpers + "/bin/bash", "content": "x"}); ok {
		t.Errorf("Write replaced a helper: %s", out)
	}
	if out, _ := bash("setpriv --reuid=0 true 2>&1; echo x > " + asAgent + "; kill -0 1 2>&1"); strings.Count(out, "not permitted")+strings.Count(out, "denied") != 3 {
		t.Errorf("a command got the rights of root back: %s", out)
	}

	// What one tool writes, the others can change.
	if out, ok := call("Write", map[string]any{"file_path": filepath.Join(work, "a", "note.txt"), "content": "one\n"}); !ok {
		t.Errorf("Write: %s", out)
	}
	if out, ok := bash("echo two >> a/note.txt && cat a/note.txt"); !ok || !strings.Contains(out, "one\ntwo") {
		t.Errorf("a command could not extend the file: %s", out)
	}
	if out, ok := call("Grep", map[string]any{"pattern": "tw.", "path": work, "output_mode": "content"}); !ok || !strings.Contains(out, "two") {
		t.Errorf("Grep: %s", out)
	}

	// Saved output is readable where the agent is told to look for it.
	out, _ := bash("seq 1 20000")
	saved, _ := filepath.Glob(filepath.Join(tc.OutputDir, "*.txt"))
	if len(saved) != 1 || !strings.Contains(out, "cmd-output") {
		t.Fatalf("long output: files %v, result ends %q", saved, out[max(0, len(out)-300):])
	}
	if out, ok := bash("tail -1 " + saved[0]); !ok || !strings.Contains(out, "20000") {
		t.Errorf("saved output: %s", out)
	}
	out, ok := call("Bash", map[string]any{"command": "echo in-background; sleep 5", "run_in_background": true})
	i := strings.Index(out, os.TempDir()+"/norma/")
	if !ok || i < 0 {
		t.Fatalf("background command: %s", out)
	}
	time.Sleep(300 * time.Millisecond)
	if got, _ := bash("cat " + strings.Fields(out[i:])[0]); !strings.Contains(got, "in-background") {
		t.Errorf("output of a background command: %s", got)
	}
	// The app reads this output with a tool the SDK adds, as root.
	output := strings.Fields(out[i:])[0]
	if got, _ := bash("ln -sf " + secret + " " + output + "; rm -rf " + filepath.Dir(filepath.Dir(output)) + "; echo x >> " + output); strings.Count(got, "denied") < 3 {
		t.Errorf("the agent can swap the output file: %s", got)
	}
	if st, err := os.Lstat(output); err != nil || !st.Mode().IsRegular() {
		t.Errorf("the output file changed: %v (%v)", st, err)
	}
	if out, ok := call("shell_open", map[string]any{"command": "id -u > shell-user; tty >> shell-user; sleep 5"}); !ok {
		t.Errorf("shell session: %s", out)
	}
	time.Sleep(300 * time.Millisecond)
	if out, _ := bash("cat shell-user"); !strings.Contains(out, "10001\n/dev/pts/") {
		t.Errorf("user and terminal of a shell session: %s", out)
	}
	if out, ok := bash("nmap -sS -Pn -n -p 9 127.0.0.1"); !ok || !strings.Contains(out, "9/tcp") {
		t.Errorf("a scan with raw sockets: %s", out)
	}

	// The app itself keeps its rights.
	if raw, err := os.ReadFile(secret); err != nil || string(raw) != "top-secret" {
		t.Errorf("the app cannot read its key any more: %v", err)
	}
}

func TestRightsReturnAfterNestedUse(t *testing.T) {
	_, secret := setup(t)
	read := func() error { _, err := os.ReadFile(secret); return err }
	As(func() {
		As(func() {})
		if read() == nil {
			t.Error("the inner call gave root back to the outer one")
		}
	})
	func() {
		defer func() { _ = recover() }()
		As(func() { panic("tool failed") })
	}()
	for range 50 {
		done := make(chan error)
		go func() { done <- read() }()
		if err := <-done; err != nil {
			t.Fatalf("a thread kept the rights of the agent: %v", err)
		}
	}
}

// Folders of an earlier version belong to root. They change hands with their contents,
// but not what a link in them points to.
func TestDirHandsOverOldFolders(t *testing.T) {
	work, secret := setup(t)
	owner := func(path string) int {
		t.Helper()
		st, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		return int(st.Sys().(*syscall.Stat_t).Uid)
	}
	old := filepath.Join(filepath.Dir(work), "old")
	os.MkdirAll(filepath.Join(old, "i2"), 0o755)
	os.WriteFile(filepath.Join(old, "i2", "poc.py"), nil, 0o644)
	os.Symlink(secret, filepath.Join(old, "i2", "link"))
	if err := Dir(old); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{old, old + "/i2", old + "/i2/poc.py", old + "/i2/link"} {
		if owner(path) != current.uid {
			t.Errorf("%s still belongs to %d", path, owner(path))
		}
	}
	if owner(secret) != 0 {
		t.Error("the file behind a link changed hands")
	}

	// A folder the agent swapped for a link out of the data folder stays with root.
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "file"), nil, 0o644)
	os.Symlink(outside, filepath.Join(work, "i7"))
	_ = Dir(filepath.Join(work, "i7", "deeper"))
	if entries, _ := os.ReadDir(outside); len(entries) != 1 || owner(outside) != 0 || owner(filepath.Join(outside, "file")) != 0 {
		t.Errorf("a link led out of the data folder: %v", entries)
	}
	if err := Dir(outside); err == nil {
		t.Error("a folder outside the data folder was handed over")
	}
}

func TestCommandSwitchesTheUser(t *testing.T) {
	setup(t)
	name, args := Command("sh", "-c", "id -u; echo \"$1\"", "sh", "a b")
	out, err := exec.Command(name, args...).Output()
	if err != nil || string(out) != "10001\na b\n" {
		t.Errorf("%q (%v)", out, err)
	}
}
