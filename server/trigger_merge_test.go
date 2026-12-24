package server

import (
	"strings"
	"testing"
	"time"
)

// A long task goal repeated per event was the dominant bloat. These tests pin the
// fix: the task-context header (description + goal) is rendered ONCE per task, no
// matter how many same-task fires are merged.

const longGoal = "拿到题目 f2-05 的受保护 flag 并通过 submit_flag 提交；本题密文已高度收敛，flag 只能由二进制内嵌数据派生……" // 代表那段几千字的继承事实

func sameTaskFires(n int) []triggeredRun {
	items := make([]triggeredRun, n)
	for i := range items {
		items[i] = triggeredRun{
			agentKey: "tec_benchmark", taskID: 72, taskDesc: "f2-05 逆向", taskGoal: longGoal,
			message: "【이번 실행: 도구 호출로 트리거됨】\n도구: submit_flag\n입력 인자: {...}\n반환: {correct:false}", mergeable: true,
		}
	}
	return items
}

func TestMergeAllRunsWritesTaskGoalOnce(t *testing.T) {
	out := mergeAllRuns(sameTaskFires(39))
	if got := strings.Count(out.message, longGoal); got != 1 {
		t.Fatalf("same-task goal should appear exactly once in a merged-all run, got %d", got)
	}
	if strings.Count(out.message, "── 트리거 ") < 1 || !strings.Contains(out.message, "트리거 39") {
		t.Fatalf("all 39 event bodies should be present: %q", out.message)
	}
	// A merged run embeds its header inline, so finalTriggerMessage must not re-add it.
	if out.taskDesc != "" || out.taskGoal != "" {
		t.Fatalf("merged run must clear taskDesc/taskGoal to avoid a duplicate header")
	}
	if finalTriggerMessage(out) != out.message {
		t.Fatalf("finalTriggerMessage must not prepend another header for a merged run")
	}
}

func TestMergeAllRunsGroupsInterleavedTasks(t *testing.T) {
	// Fires from two tasks arriving interleaved (A,B,A,B) must still carry each
	// task's context exactly once — grouping, not per-event repetition.
	mk := func(id int64, goal string) triggeredRun {
		return triggeredRun{agentKey: "a", taskID: id, taskDesc: "d", taskGoal: goal, message: "body", mergeable: true}
	}
	out := mergeAllRuns([]triggeredRun{mk(1, "GOAL_A"), mk(2, "GOAL_B"), mk(1, "GOAL_A"), mk(2, "GOAL_B")})
	if got := strings.Count(out.message, "GOAL_A"); got != 1 {
		t.Fatalf("task #1 goal should appear once despite interleaving, got %d", got)
	}
	if got := strings.Count(out.message, "GOAL_B"); got != 1 {
		t.Fatalf("task #2 goal should appear once despite interleaving, got %d", got)
	}
	if !strings.Contains(out.message, "작업 2 개") {
		t.Fatalf("header should report 2 tasks: %q", out.message)
	}
	if got := strings.Count(out.message, "── 트리거 "); got != 4 {
		t.Fatalf("all 4 event bodies should be present, got %d", got)
	}
	// The tokens of a run count toward its task, so a run for two tasks names neither.
	if out.taskID != 0 {
		t.Fatalf("a run for two tasks was filed under task #%d", out.taskID)
	}
	if one := mergeAllRuns([]triggeredRun{mk(2, "g"), mk(2, "g")}); one.taskID != 2 {
		t.Fatalf("a run for one task was filed under #%d", one.taskID)
	}
}

func TestMergeTriggeredRunsWritesTaskGoalOnce(t *testing.T) {
	out := mergeTriggeredRuns(sameTaskFires(5))
	if got := strings.Count(out.message, longGoal); got != 1 {
		t.Fatalf("same-task goal should appear exactly once in a by-task merge, got %d", got)
	}
}

func TestFinalTriggerMessageSingleFirePrependsHeaderOnce(t *testing.T) {
	item := sameTaskFires(1)[0]
	msg := finalTriggerMessage(item)
	if got := strings.Count(msg, longGoal); got != 1 {
		t.Fatalf("single fire should carry the task goal exactly once, got %d", got)
	}
	if !strings.HasPrefix(msg, "【작업 #72") {
		t.Fatalf("single fire should be prefixed with the task-context header: %q", msg)
	}
}

func TestTaskContextHeaderEmptyForIntervalFire(t *testing.T) {
	if h := taskContextHeader(0, "", ""); h != "" {
		t.Fatalf("interval/none trigger (no task) must produce no header, got %q", h)
	}
	// An interval fire's message must pass through untouched.
	item := triggeredRun{message: "정기 트리거 본문"}
	if finalTriggerMessage(item) != "정기 트리거 본문" {
		t.Fatalf("interval fire message must pass through unchanged")
	}
}

func TestTaskContextHeaderTruncatesLongGoal(t *testing.T) {
	huge := strings.Repeat("很", 5000)
	h := taskContextHeader(72, "d", huge)
	if len([]rune(h)) > 800 { // 200 desc + 500 goal + 截断标记/装饰，远小于 5000
		t.Fatalf("header should be bounded even for a huge goal, got %d runes", len([]rune(h)))
	}
}

// TestTriggerSynthesisKorean pins the trigger framing to Korean: it is both the
// agent's input and the user-visible 「대화」 transcript (2026-12-19 decision). Inputs
// are ASCII so any Han character can only come from the framing itself.
func TestTriggerSynthesisKorean(t *testing.T) {
	now := time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	mk := func(id int64, goal string) triggeredRun {
		return triggeredRun{agentKey: "a", taskID: id, taskDesc: "desc", taskGoal: goal, message: "body", mergeable: true}
	}
	for name, text := range map[string]string{
		"task header":      taskContextHeader(7, "desc", "goal"),
		"task header bare": taskContextHeader(7, "desc", ""),
		"merge by task":    mergeTriggeredRuns([]triggeredRun{mk(1, "g"), mk(1, "g")}).message,
		"merge all":        mergeAllRuns([]triggeredRun{mk(1, "g"), mk(2, "h")}).message,
		"interval":         intervalTriggerContext(now),
		"finding":          findingTriggerContext("sqli", "high", "summary"),
		"goal":             goalTriggerContext("summary"),
		"timeout":          taskTimeoutTriggerContext,
		"task create":      taskCreateTriggerContext,
		"tool call":        toolCallTriggerContext("report_finding", strings.Repeat("i", 2000), "out", true),
		"truncation":       trunc(strings.Repeat("x", 20), 5),
		"reporter":         reporterToolCallMessage,
	} {
		assertKoreanError(t, name, text)
	}
	if got := toolCallTriggerContext("t", "in", "out", true); !strings.Contains(got, "반환: [오류] out") {
		t.Fatalf("tool error must stay marked: %q", got)
	}
}
