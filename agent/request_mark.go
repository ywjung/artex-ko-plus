package agent

import (
	"context"
	"encoding/json"
	"log"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// verificationHeader names the run that sent a request, for the SIEM of the target.
const verificationHeader = "X-ARTEX-Verification-ID"

// RequestMark is the verification id of a run and tells which hosts are its targets. An
// agent is told to send the id (verificationDirective) and forgets it now and then; such
// a request looks like an attack from outside.
type RequestMark struct {
	ID      string
	Targets func(hosts []string) ([]string, error)
}

// taskRequestMark is the mark of a task's own agents.
func taskRequestMark(id string, as *db.AssetStore, taskID int64) RequestMark {
	return RequestMark{ID: id, Targets: func(hosts []string) ([]string, error) { return as.TargetHosts(taskID, nil, hosts) }}
}

type requestMarkKey struct{}

// WithRequestMark hands the mark to a chat agent's run (ChatAgent.Chat).
func WithRequestMark(ctx context.Context, mark RequestMark) context.Context {
	return context.WithValue(ctx, requestMarkKey{}, mark)
}

func requestMarkFrom(ctx context.Context) RequestMark {
	mark, _ := ctx.Value(requestMarkKey{}).(RequestMark)
	return mark
}

// markRequests makes curl, which sends most requests of an agent, add the header to a
// request to a target that lacks it. Other programs are left to the agent.
func markRequests(tools []actool.CoreTool, mark RequestMark) []actool.CoreTool {
	if !verificationIDForm.MatchString(mark.ID) || mark.Targets == nil || runtime.GOOS == "windows" {
		return tools
	}
	out := slices.Clone(tools)
	for i, t := range out {
		if t.Name() == "Bash" {
			out[i] = markingBash{t, mark}
		}
	}
	return out
}

type markingBash struct {
	actool.CoreTool
	mark RequestMark
}

func (t markingBash) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var fields map[string]json.RawMessage
	var command string
	if tc == nil || json.Unmarshal(in, &fields) != nil || json.Unmarshal(fields["command"], &command) != nil || !strings.Contains(command, "curl") {
		return t.CoreTool.Call(ctx, in, tc)
	}
	hosts, err := t.mark.Targets(hostWords(command))
	if err != nil {
		log.Printf("[verification] 명령의 대상을 확인하지 못해 검증 ID를 붙이지 않습니다: %v", err)
	}
	if len(hosts) == 0 {
		return t.CoreTool.Call(ctx, in, tc)
	}
	// Through the environment, so that lists of running commands still show the command.
	marked := *tc
	marked.Env = append(slices.Clip(tc.Env), "ARTEX_CURL="+markingCurl(t.mark.ID, hosts))
	fields["command"], _ = json.Marshal(`eval "$ARTEX_CURL"` + "\n" + command)
	if in, err = json.Marshal(fields); err != nil {
		return actool.Result{}, err
	}
	return t.CoreTool.Call(ctx, in, &marked)
}

var (
	verificationIDForm = regexp.MustCompile(`^[0-9a-f-]{36}$`)
	hostWord           = regexp.MustCompile(`[a-z0-9_-]+(?:\.[a-z0-9_-]+)*`)
)

// hostWords are the words of a command that could be a host.
func hostWords(command string) []string {
	words := hostWord.FindAllString(strings.ToLower(command), -1)
	slices.Sort(words)
	return slices.Compact(words)
}

// markingCurl is a shell function in place of curl. It looks at the arguments when curl is
// called, with variables filled in: a request that has the header or goes elsewhere stays
// as it is.
func markingCurl(id string, hosts []string) string {
	var targets []string
	for _, host := range hosts {
		if host == "" || hostWord.FindString(host) != host {
			continue // it would be read as shell
		}
		for _, scheme := range []string{"", "http://", "https://"} {
			targets = append(targets, "'"+scheme+host+"'", "'"+scheme+host+"'[:/?#]*")
		}
	}
	if targets == nil {
		return ""
	}
	return `curl() {
  local arg to=
  for arg in "$@"; do
    case $arg in
      *[Aa][Rr][Tt][Ee][Xx]-[Vv][Ee][Rr][Ii][Ff]*) to=; break ;;
      ` + strings.Join(targets, "|") + `) to=1 ;;
    esac
  done
  if [ -n "$to" ]; then command curl "$@" -H '` + verificationHeader + `: ` + id + `'; else command curl "$@"; fi
}
export -f curl`
}
