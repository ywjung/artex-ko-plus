package agent

import (
	"context"
	"fmt"
	"log"
	"strings"
)

// repeatedFinding stops a finding once when the task already has one that looks like the
// same vulnerability, and returns what to tell the agent. Workers explore side by side
// and rarely look at what others reported. The rule can be wrong, so the same call goes
// through when the agent, now aware of the others, repeats it.
func (t *ToolSet) repeatedFinding(ctx context.Context, vulnclass, name, summary string) string {
	similar, err := t.ts.SimilarFindings(ctx, vulnclass, name, summary)
	if err != nil {
		log.Printf("[findings] 비슷한 취약점을 찾지 못해 그대로 등록합니다: %v", err)
		return ""
	}
	t.repeatMu.Lock()
	defer t.repeatMu.Unlock()
	var b strings.Builder
	for _, f := range similar {
		if t.repeatTold[f.ID] {
			continue
		}
		if t.repeatTold == nil {
			t.repeatTold = map[int64]bool{}
		}
		t.repeatTold[f.ID] = true
		fmt.Fprintf(&b, "\n- finding_id %d (finding_node_id %d, %s, %s) %s", f.ID, f.NodeID, f.Severity, f.Status, f.Name)
	}
	if b.Len() == 0 {
		return ""
	}
	return "등록하지 않았습니다(NOT RECORDED). 이 작업에 같은 취약점으로 보이는 기록이 이미 있습니다." + b.String() + `
- 같은 취약점이면 다시 등록하지 마세요. 새로 알아낸 내용은 record_fact 로 남기면 됩니다.
- 헷갈리면 node_detail 에 finding_node_id 를 넣어 내용을 비교하세요.
- 원인이나 위치가 다른 별개의 취약점이면, 무엇이 다른지 name 과 summary 에 적어 report_finding 을 한 번 더 호출하세요. 그때는 등록됩니다.`
}
