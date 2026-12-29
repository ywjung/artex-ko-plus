package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

// recordAfter is how many commands a worker runs without writing anything down before it
// is reminded. The workers of four measured tasks ran 9 to 76 commands before their first
// record, against their instructions, and lost all of it when the task's time was up.
const recordAfter = 8

const recordReminderFmt = "\n\n【기록 확인】 명령을 %d번 실행하는 동안 아무것도 기록하지 않았습니다. 시간이 다 되면 기록하지 않은 내용은 사라집니다.\n" +
	"- 대상에서 직접 재현한 취약점이 있으면 다음 명령을 실행하기 전에 report_finding 으로 기록하세요. 더 강한 증거를 찾을 때까지 미루지 말고, 확인하지 못한 점은 evidence 에 적으세요.\n" +
	"- 재현하지 못한 의심은 취약점으로 기록하지 마세요. 같은 시험을 되풀이하고 있다면 그 항목을 마치고 다음으로 넘어가세요."

// remindToRecord adds the reminder to the output of a command when it is due. A record
// starts the count anew, and so does the reminder.
func remindToRecord(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, len(tools))
	commands := new(atomic.Int64)
	for i, t := range tools {
		switch t.Name() {
		case "Bash":
			out[i] = remindingBash{t, commands}
		case "record_fact", "report_finding":
			out[i] = recordingTool{t, commands}
		default:
			out[i] = t
		}
	}
	return out
}

type remindingBash struct {
	actool.CoreTool
	commands *atomic.Int64
}

func (t remindingBash) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := t.CoreTool.Call(ctx, in, tc)
	if err == nil && t.commands.Add(1) == recordAfter {
		t.commands.Store(0)
		res.Content = append(res.Content, llm.TextBlock(fmt.Sprintf(recordReminderFmt, recordAfter)))
	}
	return res, err
}

type recordingTool struct {
	actool.CoreTool
	commands *atomic.Int64
}

func (t recordingTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	res, err := t.CoreTool.Call(ctx, in, tc)
	if err == nil && !res.IsError {
		t.commands.Store(0)
	}
	return res, err
}
