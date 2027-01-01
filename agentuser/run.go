package agentuser

import (
	"context"
	"crypto/rand"
	"strconv"
	"sync"
)

// runVar is the environment variable that marks a program as part of a run. Its value
// starts with instance, so that nothing of another app is taken for one of ours.
const runVar = "ARTEX_RUN"

// groupVar tells as-agent the group a program runs with, see Network.
const groupVar = "ARTEX_NET"

// The groups a Network gives out. as-agent takes no others.
const (
	FirstGroup = 20000
	Groups     = 40000
)

var (
	instance = rand.Text()

	runsMu sync.Mutex
	runs   = map[string]liveRun{} // the runs that go on
	runSeq uint64
)

type liveRun struct {
	began uint64 // ticks
	group int    // see Network, 0 without one
}

type runKey struct{}

// Network tells the runs apart where their connections leave (package netguard).
type Network interface {
	// Enter returns the group the programs of a run get, 0 for that of the agent user.
	Enter(ctx context.Context, taskID int64) (group int, leave func())
	// Refused tells the agent which connections of the group were refused since it was
	// last asked, "" when none was.
	Refused(ctx context.Context, group int) string
}

// network is set once by SetNetwork, before any agent runs.
var network Network

// SetNetwork gives every run from now on a group of its own.
func SetNetwork(n Network) { network = n }

type run struct {
	id    string
	group int
}

func refused(ctx context.Context) string {
	if r, _ := ctx.Value(runKey{}).(*run); r != nil && r.group != 0 {
		return network.Refused(ctx, r.group)
	}
	return ""
}

// Begin starts a run of an agent, for a task or with taskID 0. The programs that get
// RunEnv belong to it, with all that they start in turn. The returned function ends the
// run and what is left of them; call it once the session of the agent is closed.
//
// The SDK forgets a command as soon as its shell is gone, and closing an MCP server does
// not reach its children. What a shell left behind ("scan &", nohup, setsid) went on
// sending requests to the target after its task was stopped. This needs Linux, where the
// app is installed; elsewhere such programs stay.
func Begin(ctx context.Context, taskID int64) (context.Context, func()) {
	r, leave := &run{}, func() {}
	if network != nil && Active() {
		r.group, leave = network.Enter(ctx, taskID)
	}
	runsMu.Lock()
	defer runsMu.Unlock()
	runSeq++
	r.id = instance + "-" + strconv.FormatUint(runSeq, 10)
	runs[r.id] = liveRun{began: ticks(), group: r.group}
	return context.WithValue(ctx, runKey{}, r), func() {
		runsMu.Lock()
		delete(runs, r.id)
		runsMu.Unlock()
		sweep()
		leave() // once nothing sends any more
	}
}

// RunEnv is the environment that makes a program part of the run of ctx.
func RunEnv(ctx context.Context) []string {
	r, _ := ctx.Value(runKey{}).(*run)
	if r == nil {
		return nil
	}
	env := []string{runVar + "=" + r.id}
	if r.group != 0 {
		env = append(env, groupVar+"="+strconv.Itoa(r.group))
	}
	return env
}
