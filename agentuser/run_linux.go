package agentuser

import (
	"bytes"
	"fmt"
	"log"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// process is a running program, as /proc tells it.
type process struct {
	pid, ppid, uid, gid int
	name                string
	start               uint64 // ticks
	run                 string // the run it is marked with
}

// sweep ends the programs that belong to no run that goes on. One that is just starting
// another can slip through a single look, so two in a row have to find nothing.
func sweep() {
	ended := map[int]string{}
	names := func() string {
		return strings.Join(slices.Compact(slices.Sorted(maps.Values(ended))), ", ")
	}
	deadline := time.Now().Add(5 * time.Second)
	for calm := 0; ; time.Sleep(20 * time.Millisecond) {
		left := leftBehind()
		for _, p := range left {
			p.kill()
			ended[p.pid] = p.name
		}
		if calm++; len(left) > 0 {
			calm = 0
		}
		if calm == 2 {
			break
		}
		if time.Now().After(deadline) {
			log.Printf("[agent-user] 실행이 끝났는데 멈추지 않는 프로그램이 있습니다: %s", names())
			return
		}
	}
	if len(ended) > 0 {
		log.Printf("[agent-user] 실행이 끝난 뒤에도 돌던 프로그램 %d개를 끝냈습니다: %s", len(ended), names())
	}
}

func leftBehind() (left []process) {
	uid := os.Getuid()
	if Active() {
		uid = current.uid
	}
	all := processes(uid)
	// Looked up after the programs: the run of each of them has begun by now.
	runsMu.Lock()
	defer runsMu.Unlock()
	for _, p := range all {
		if p.uid == uid && abandoned(p, all) {
			left = append(left, p)
		}
	}
	return left
}

// abandoned reports whether p belongs to no run that goes on.
func abandoned(p process, all map[int]process) bool {
	// A program cannot leave its group, whatever else it drops. The kernel does not show
	// the environment of one with a group of its own even to the agent user.
	if Active() && p.gid >= FirstGroup && p.gid < FirstGroup+Groups {
		for _, r := range runs {
			if r.group == p.gid {
				return false
			}
		}
		return true
	}
	top := p
	for range all {
		if top.run != "" {
			_, goesOn := runs[top.run]
			return !goesOn
		}
		parent, ok := all[top.ppid]
		if !ok {
			break
		}
		top = parent
	}
	// A program can drop its environment, and the SDK starts a Monitor without ours. Where
	// the agent has a user of its own, such a program is of one of the runs that were there
	// when it started. Only what somebody starts from outside (docker exec) has another top.
	if !Active() || top.pid != 1 {
		return false
	}
	for _, r := range runs {
		if r.began <= p.start {
			return false
		}
	}
	return true
}

func processes(uid int) map[int]process {
	all := map[int]process{}
	entries, _ := os.ReadDir("/proc")
	for _, entry := range entries {
		if pid, err := strconv.Atoi(entry.Name()); err == nil {
			if p, ok := readProcess(pid); ok {
				all[pid] = p
			}
		}
	}
	// Root in a container may not read the environment of another user's program.
	As(func() {
		for pid, p := range all {
			if p.uid != uid {
				continue
			}
			env, _ := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
			for entry := range bytes.SplitSeq(env, []byte{0}) {
				if run, ok := strings.CutPrefix(string(entry), runVar+"="); ok && strings.HasPrefix(run, instance) {
					p.run = run
					all[pid] = p
				}
			}
		}
	})
	return all
}

var idLines = regexp.MustCompile(`(?m)^Uid:\t(\d+).*\nGid:\t(\d+)`)

func readProcess(pid int) (process, bool) {
	stat, _ := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	ids := idLines.FindSubmatch(status)
	// "7 (name) S 1 …": the name can hold anything, spaces and brackets too.
	open, end := bytes.IndexByte(stat, '('), bytes.LastIndexByte(stat, ')')
	if ids == nil || open < 0 || end < open {
		return process{}, false
	}
	fields := strings.Fields(string(stat[end+1:]))
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return process{}, false // it has ended
	}
	p := process{pid: pid, name: string(stat[open+1 : end])}
	p.uid, _ = strconv.Atoi(string(ids[1]))
	p.gid, _ = strconv.Atoi(string(ids[2]))
	p.ppid, _ = strconv.Atoi(fields[1])
	p.start, _ = strconv.ParseUint(fields[19], 10, 64)
	return p, true
}

func (p process) kill() {
	handle, err := os.FindProcess(p.pid)
	if err != nil {
		return
	}
	// The handle stays with this program, even if its number is given to another.
	if now, ok := readProcess(p.pid); ok && now.start == p.start {
		_ = handle.Kill()
	}
	_ = handle.Release()
}

// ticks is the time since boot in hundredths of a second, like the start of a process.
func ticks() uint64 {
	uptime, _ := os.ReadFile("/proc/uptime")
	seconds, _, _ := strings.Cut(string(uptime), " ")
	n, _ := strconv.ParseUint(strings.Replace(seconds, ".", "", 1), 10, 64)
	return n
}
