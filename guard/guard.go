// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
	"github.com/Autumn-27/norma/tool"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// msgApprovalClosed goes to the agent and to the approval history alike.
const msgApprovalClosed = "작업 시간이 끝나 승인을 기다리지 않고 막았습니다"

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	diagnostic  *diagnosticScope       // nil for ordinary ARTEX tasks
	taskID      int64                  // whose own asset block rules apply; 0 = global rules only
}

// SetTaskID binds the task whose asset block rules apply besides the global ones.
// Call it before the guard is used.
func (g *Guard) SetTaskID(id int64) { g.taskID = id }

// Transport is for the requests that the app itself makes for the task, straight to a target.
// The asset block rules apply to the address that the name of one leads to.
func (g *Guard) Transport() *http.Transport { return g.interceptor.Targets().Transport(g.taskID) }

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

// RuleHooks returns the hooks for the planner and the main agent of a task. They hold
// the same shell and web tools as a worker, so the same asset block rules and
// intercept rules apply. The tool list of a diagnostic task does not: it is made for
// workers, and the main agent needs its own tools to steer such a task.
func (g *Guard) RuleHooks() *hook.Registry {
	return hook.NewRegistry().On(hook.PreToolUse, g.applyRules)
}

// calledTool is the tool that a call runs in the end, and its input. One whose schema is
// withheld from the model is called through another, which no rule of the user names.
func calledTool(made hook.Event) hook.Event {
	ev := made
	for ev.ToolName == tool.ExecuteExtraToolName {
		var in struct {
			ToolName string          `json:"tool_name"`
			Params   json.RawMessage `json:"params"`
		}
		if json.Unmarshal(ev.Input, &in) != nil || in.ToolName == "" {
			break // it runs nothing
		}
		if len(in.Params) == 0 {
			in.Params = json.RawMessage("{}")
		}
		ev.ToolName, ev.Input = in.ToolName, in.Params
	}
	return ev
}

// applyTargets denies a call that would reach an asset on the block list. The rules
// are the user's own boundary, so no intercept rule or model verdict can allow it.
func (g *Guard) applyTargets(ctx context.Context, made, ev hook.Event) (hook.Result, bool) {
	if g.interceptor == nil {
		return hook.Result{}, false
	}
	dec, hit := g.interceptor.CheckTargets(ctx, g.taskID, ev.ToolName, ev.Input)
	if !hit {
		return hook.Result{}, false
	}
	ctx = intercept.WithCall(ctx, made.ToolName, made.Input)
	g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
	return g.block(ev.ToolName, systemBlockMessage(dec.Message), shellText(ev)), true
}

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Diagnostic follow-up has a code-owned, task-scoped execution boundary.
	// It must run before DB rules or an LLM judge, whose fallback may allow.
	if g.DiagnosticEnabled() && !DiagnosticToolAllowed(ev.ToolName) {
		return g.block(ev.ToolName, systemBlockMessage("진단 후속 작업에서 허용하지 않는 도구입니다"), "")
	}
	if cmd := shellText(ev); cmd != "" && reMaskedSubstitution.MatchString(cmd) {
		return g.block(ev.ToolName, maskedSubstitutionMsg, cmd)
	}
	return g.applyRules(ctx, ev)
}

// applyRules applies what the user configured: the asset block list first, then the
// intercept rules.
func (g *Guard) applyRules(ctx context.Context, made hook.Event) hook.Result {
	ev := calledTool(made)
	if res, blocked := g.applyTargets(ctx, made, ev); blocked {
		return res
	}
	if ev.ToolName != "scoped_http_get" && ev.ToolName != "diagnostic_read_artifact" {
		g.record(ev.ToolName, "allow", "", shellText(ev))
	}
	return g.applyIntercept(ctx, made, ev)
}

// shellText extracts the shell-command surface for the audit log: Bash + the
// interactive-shell tools (shell_open's command, shell_send's text). Destructive/exfil
// gating is no longer hard-coded here — it now lives in the DB intercept rules,
// evaluated by applyIntercept. Other tools record an empty command.
func shellText(ev hook.Event) string {
	switch ev.ToolName {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		return in.Text
	}
	return ""
}

// Only graph/evidence tools and the bounded read-only HTTP tool are available
// in a diagnostic task. Unknown MCP, shell, browser and file tools fail closed.
func DiagnosticToolAllowed(name string) bool {
	switch name {
	case "scoped_http_get", "diagnostic_read_artifact", "TodoWrite", "graph_overview", "list_findings", "list_facts", "node_detail",
		"expand_digest", "get_worker_output", "get_worker_trace", "search_all_worker_traces",
		"list_goals", "add_intent", "prove_goal", "goal_met", "kill_work", "steer_work",
		"report_finding", "record_fact", "list_companies", "list_assets", "list_untested_assets",
		"add_hint":
		return true
	default:
		return false
	}
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, made, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	enabled, err := g.interceptor.IsToolEnabled(ev.ToolName)
	if err == nil && !enabled {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, made.ToolName, made.Input)
	var dec intercept.Decision
	var decided bool
	if err == nil {
		dec, decided, err = g.interceptor.Match(ev.ToolName, ev.Input)
	}
	if err == nil && !decided {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		dec, decided, err = g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
	}
	if err != nil {
		dec = intercept.Decision{Action: "deny", Message: rulesUnreadMsg}
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, rulesUnreadMsg, "")
	}
	if !decided {
		return hook.Result{}
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// F14 두뇌 보존 판단: 아래 두 차단 사유와 systemBlockMessage 프레이밍은 번역하지
		// 않고 중국어 원문을 유지한다. 이 문자열은 g.block → hook.Result.Message 로 에이전트
		// 에게 돌아가는 tool_result(펜테스트 에이전트가 차단을 표적 방어로 오인해 우회를
		// 시도하지 않도록 유도하는 의도적 조종 문구, BRIEF 段[A] 성능 보존 대상)이다. 더구나
		// ask 차단 경로는 deny 경로와 달리 Interceptor.Log 를 타지 않아, g.block → g.record 가
		// 같은 프레이밍 전문을 감사 로그(GET /api/audit → entries[].reason)에도 그대로 싣는다.
		// 즉 하나의 문자열이 에이전트 입력과 표시를 겸한다(F16 동형). 표시만 한국어로 떼어내려면
		// g.block 이 두 문자열을 나르도록 구조를 바꿔야 하는데 고위험·저가치라 보류한다.
		//
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if intercept.ApprovalClosed(ctx) {
			dec.Message = msgApprovalClosed
			g.interceptor.Log(ctx, convID, dec, ev.ToolName, ev.Input, "denied")
			return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
		}
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

// BlockMessage gives a denial made outside a hook the same framing.
func BlockMessage(reason string) string { return systemBlockMessage(reason) }

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// reMaskedSubstitution catches a shell command that assigns a variable to a bare
// "***" and then keeps going — the shape a model emits when it "masks" a command
// substitution it mistook for a secret (TOKEN=*** -s -X POST … in place of
// TOKEN=$(curl …)). The result never runs: the leftover ")" or the following flag
// parsed as the value makes bash report only a cryptic syntax error. Catch it
// before execution and tell the model to write the real command instead of masking.
var reMaskedSubstitution = regexp.MustCompile(`(^|[\s;&|{(])[A-Za-z_][A-Za-z0-9_]*=\*\*\*(\s|$)`)

// maskedSubstitutionMsg steers the model to re-emit the real command. It is NOT
// framed as a platform block (systemBlockMessage): the command is simply broken, so
// we want a retry with the unmasked command, not a pivot to another approach.
const maskedSubstitutionMsg = "명령에 `변수=***` 가 들어 있어 실행하지 않았습니다. 비밀값이라 가린 것 같지만, 그 자리에는 원래의 명령 치환(예: `$(curl …)`)이 있어야 합니다. 이대로는 셸 문법이 깨집니다. 가리지 말고 실제 명령을 그대로 적어 다시 실행하세요. 이 실습 환경의 명령 출력과 값은 기록으로만 남고 밖으로 나가지 않습니다."

// rulesUnreadMsg is not framed as a platform block either: the call is not forbidden, so
// we want the same one again and not another approach.
const rulesUnreadMsg = "가로채기 규칙이나 모델 판정 설정을 읽지 못해 실행하지 않았습니다. 데이터베이스가 잠시 답하지 않은 것이며, 대상이 막은 것도 금지된 작업도 아닙니다. 잠시 뒤 같은 호출을 그대로 다시 실행하세요."

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.recordLocked(tool, action, reason, cmd)
}

func (g *Guard) recordLocked(tool, action, reason, cmd string) {
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
