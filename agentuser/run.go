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

var (
	instance = rand.Text()

	runsMu sync.Mutex
	runs   = map[string]uint64{} // the runs that go on, and when each began (ticks)
	runSeq uint64
)

type runKey struct{}

// Begin starts a run of an agent. The programs that get RunEnv belong to it, with all
// that they start in turn. The returned function ends the run and what is left of them;
// call it once the session of the agent is closed.
//
// The SDK forgets a command as soon as its shell is gone, and closing an MCP server does
// not reach its children. What a shell left behind ("scan &", nohup, setsid) went on
// sending requests to the target after its task was stopped. This needs Linux, where the
// app is installed; elsewhere such programs stay.
func Begin(ctx context.Context) (context.Context, func()) {
	runsMu.Lock()
	defer runsMu.Unlock()
	runSeq++
	id := instance + "-" + strconv.FormatUint(runSeq, 10)
	runs[id] = ticks()
	return context.WithValue(ctx, runKey{}, id), func() {
		runsMu.Lock()
		delete(runs, id)
		runsMu.Unlock()
		sweep()
	}
}

// RunEnv is the environment that makes a program part of the run of ctx.
func RunEnv(ctx context.Context) []string {
	if id, ok := ctx.Value(runKey{}).(string); ok {
		return []string{runVar + "=" + id}
	}
	return nil
}
