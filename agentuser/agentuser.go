// Package agentuser runs what an agent does as a user of its own.
//
// An agent acts on text from the target it tests, so a page of the target can talk it
// into any command. As the user of the app, such a command reads the database password
// and the login key and can replace the app itself. The Docker images therefore carry
// the user "agent" and the helpers in agentuser/image. Shell commands, MCP servers and
// custom tools run as that user, and the file tools touch files with its rights.
//
// Without the helpers, or when the app is not root, everything runs as the app's own
// user, as before.
package agentuser

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

const (
	userName = "agent"
	helpers  = "/usr/local/lib/artex"
	asAgent  = helpers + "/as-agent"
)

type identity struct {
	uid, gid int
	data     string // the data folder; nothing outside it is ever handed over
}

// current is set once by Setup, before any agent runs.
var current *identity

// Setup turns the separation on when the image supports it and gives the agent user
// access to dataDir, where agents work. It reports whether the separation is on.
func Setup(dataDir string) bool {
	id, err := find()
	if err != nil {
		log.Printf("[agent-user] 에이전트 명령을 앱과 같은 사용자로 실행합니다: %v", err)
		return false
	}
	if id.data, err = filepath.Abs(dataDir); err == nil {
		// Made before any agent runs, so that no agent can own it.
		if err = os.RemoveAll(outputBase()); err == nil {
			err = os.Mkdir(outputBase(), 0o755)
		}
	}
	if err != nil {
		log.Printf("[agent-user] 에이전트 명령을 앱과 같은 사용자로 실행합니다: %v", err)
		return false
	}
	current = id
	sweep() // after a crash the app starts again next to what its agents left running
	allowTraverse(id.data)
	// The SDK starts "bash" and "rg" by name. These come first and switch the user.
	_ = os.Setenv("PATH", helpers+"/bin:"+os.Getenv("PATH"))
	log.Printf("[agent-user] 에이전트 명령을 사용자 %s(uid %d)로 실행합니다", userName, id.uid)
	return true
}

func find() (*identity, error) {
	if err := supported(); err != nil {
		return nil, err
	}
	if _, err := os.Stat(asAgent); err != nil {
		return nil, err
	}
	u, err := user.Lookup(userName)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return nil, err
	}
	if err := exec.Command(asAgent, "true").Run(); err != nil {
		return nil, err
	}
	return &identity{uid: uid, gid: gid}, nil
}

// Active reports whether agents run as their own user.
func Active() bool { return current != nil }

// IDs returns the user and the group agents run as, once Active.
func IDs() (uid, gid int) { return current.uid, current.gid }

// Command returns the program and arguments that run name as the agent user.
func Command(name string, args ...string) (string, []string) {
	if !Active() {
		return name, args
	}
	return asAgent, append([]string{name}, args...)
}

// Dir makes sure that path exists and that the agent user can work in it. What the app
// or an earlier version left in it is handed over too.
func Dir(path string) error {
	if !Active() {
		return os.MkdirAll(path, 0o755)
	}
	// Inside a folder of the agent this is all it takes, and nothing the agent put there
	// can lead root astray.
	As(func() { _ = os.MkdirAll(path, 0o755) })
	if writable(path) {
		return nil
	}
	if err := hand(path); err != nil {
		log.Printf("[agent-user] %s 폴더를 에이전트에게 넘기지 못했습니다: %v", path, err)
		return err
	}
	return nil
}

// LetRead lets the agent user read dir and all it holds. Files that came with the rights
// of one user only, as in a clone made with umask 077, would otherwise be missing from
// every agent.
func LetRead(dir string) {
	if !Active() {
		return
	}
	if err := letRead(dir); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("[agent-user] %s 에 에이전트가 읽지 못하는 파일이 있습니다: %v", dir, err)
	}
}

// letRead works through the opened folder, which no link leads out of. It goes on after an
// error and returns the first one.
func letRead(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var failed error
	_ = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err == nil && (d.IsDir() || d.Type().IsRegular()) {
			var info fs.FileInfo
			if info, err = d.Info(); err == nil {
				mode := info.Mode() | 0o444
				if d.IsDir() || mode&0o111 != 0 {
					mode |= 0o111
				}
				if mode != info.Mode() {
					err = root.Chmod(path, mode)
				}
			}
		}
		if failed == nil {
			failed = err
		}
		return nil
	})
	return failed
}

// Tools makes the given tools work with the rights of the agent user.
func Tools(ts []tool.CoreTool) []tool.CoreTool {
	if !Active() {
		return ts
	}
	out := make([]tool.CoreTool, len(ts))
	for i, t := range ts {
		out[i] = agentTool{t}
	}
	return out
}

// Capture shortens a long result like the SDK does, saving the full text with the
// rights of the agent user.
func Capture(tc *tool.ToolContext, text string) (out string) {
	As(func() { out = tool.CaptureOnce(tc, text) })
	return out
}

type agentTool struct{ tool.CoreTool }

func (t agentTool) Call(ctx context.Context, in json.RawMessage, tc *tool.ToolContext) (res tool.Result, err error) {
	shareOutput()
	if t.Name() != "Bash" {
		As(func() { res, err = t.CoreTool.Call(ctx, in, tc) })
		return res, err
	}
	// The helper switches the user of the command. The call itself stays with the app,
	// which keeps the output of commands in a folder of its own: TaskOutput, a tool the
	// SDK adds later, reads it as the app. Only the long result goes to the agent.
	var full tool.ToolContext
	if tc != nil {
		full = *tc
	}
	full.OutputDir, full.MaxOutputChars = "", math.MaxInt
	res, err = t.CoreTool.Call(ctx, in, &full)
	for i := range res.Content {
		res.Content[i].Text = Capture(tc, res.Content[i].Text)
	}
	// The command only saw a host that does not answer or a name that is not known.
	if note := refused(ctx); note != "" {
		res.Content = append(res.Content, llm.TextBlock("\n"+note))
	}
	return res, err
}

func outputBase() string { return filepath.Join(os.TempDir(), "norma") }

// shareOutput lets the agent user read the output of background commands. The agent is
// told the path, but it must not own the files: it could swap one for a link that the
// app then follows.
func shareOutput() {
	files, _ := filepath.Glob(filepath.Join(outputBase(), "*", "tasks", "*.output"))
	for _, f := range files {
		_ = os.Chmod(f, 0o644)
	}
}
