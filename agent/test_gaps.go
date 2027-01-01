package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/wstg"
)

// A task that is to look at every test (tasks.cover_tests) shows its planner which tests
// of the guide nobody has tried, and does not end while some are left and there is time.
// Areas alone did not do: a task that marked ten of the twelve as tested had still missed
// two thirds of what was there, for one XSS test marks the whole of input validation.

const (
	// A test is given out this often. A worker that ran out of its budget before it came
	// to the test leaves it open; one that never says what it tested must not have it
	// handed out for ever.
	testTries = 2
	// testsPerIntent is what a worker gets through within its twenty minutes.
	testsPerIntent = 5
	// gapIntents are made at once when the planner leaves the queue empty.
	gapIntents = 3
	// gapMinLeft is the time that must be left for a new test to be worth starting.
	gapMinLeft = 5 * time.Minute
)

// SetCoverTests says that the task looks at every test of the guide.
func (t *ToolSet) SetCoverTests(on bool) { t.coverTests = on }

// testGaps is how far a task got through the tests.
type testGaps struct {
	Untested []wstg.Test // not tried, or given to a worker that did not come to it
	Active   []string    // in the hands of a worker, or waiting for one
	Paused   []string    // in an intent that the user paused
	Removed  []string    // in an intent that the user deleted
	Done     int
}

func (g testGaps) left() bool { return len(g.Untested)+len(g.Active) > 0 }

func loadTestGaps(ts *db.ExplorationStore) (testGaps, error) {
	progress, err := ts.TestProgress()
	if err != nil {
		return testGaps{}, err
	}
	var g testGaps
	for _, test := range wstg.Tests {
		switch {
		case progress.Done[test.Code]:
			g.Done++
		case progress.Active[test.Code]:
			g.Active = append(g.Active, test.Code)
		case progress.Paused[test.Code]:
			g.Paused = append(g.Paused, test.Code)
		case progress.Removed[test.Code]:
			g.Removed = append(g.Removed, test.Code+" "+test.Name)
		case progress.Tries[test.Code] < testTries:
			g.Untested = append(g.Untested, test)
		}
	}
	return g, nil
}

// overview is what the planner sees of it, by area.
func (g testGaps) overview() map[string]any {
	untested := map[string][]string{}
	for _, area := range wstg.Areas {
		for _, test := range g.Untested {
			if wstg.Code(test.Code) == area.Code {
				untested[area.Name] = append(untested[area.Name], test.Code+" "+test.Name)
			}
		}
	}
	return map[string]any{"untested": untested, "in_progress": g.Active, "paused_by_user": g.Paused, "deleted_by_user": g.Removed,
		"tested": g.Done, "total": len(wstg.Tests)}
}

// readTests reads the numbers of tests as models write them: a list, or a text with commas.
func readTests(raw json.RawMessage) []string {
	var codes []string
	for _, item := range testItems(raw) {
		if test, ok := wstg.FindTest(item); ok && !slices.Contains(codes, test.Code) {
			codes = append(codes, test.Code)
		}
	}
	return codes
}

func testItems(raw json.RawMessage) []string {
	var items []string
	if json.Unmarshal(raw, &items) != nil {
		var one string
		_ = json.Unmarshal(raw, &one)
		items = strings.Split(one, ",")
	}
	return items
}

const coverTestsGuide = "\n\n【시험 항목 고루 보기(이 작업의 설정. 위의 일반 원칙보다 우선)】\n" +
	"이 작업은 한두 가지를 깊게 파는 것보다 시험 항목을 고루 보는 것이 먼저입니다. graph_overview 의 tests.untested 가 아직 아무도 시험하지 않은 항목입니다.\n" +
	"- 매 라운드 먼저 tests.untested 를 보고, 같은 화면이나 API 에서 함께 확인할 수 있는 항목을 3~5개씩 묶어 의도로 내세요. add_intent 의 tests 에 그 번호를 그대로 적으세요. 대상에서 이미 알아낸 경로와 기능을 summary 에 구체적으로 적으세요.\n" +
	"- tests.untested 가 남아 있는 동안에는 이미 확인한 취약점을 다른 방법으로 다시 확인하는 의도, 실패한 시험을 되풀이하는 의도를 만들지 마세요. 확인한 취약점을 발판으로 해야만 갈 수 있는 새 시험은 괜찮습니다.\n" +
	"- tests.deleted_by_user 는 사용자가 의도를 지운 항목입니다. 다시 맡기지 마세요. 삭제 사유가 중복처럼 그 시험을 하지 말라는 뜻이 아닐 때만 다시 낼 수 있습니다. tests.paused_by_user 는 사용자가 멈춰 둔 항목이므로 다른 의도로 만들지 마세요.\n" +
	"- 작업의 범위와 제약은 그대로 지키세요. 허용되지 않은 항목은 시험하지 않습니다.\n" +
	"- 목표를 증명했으면 prove_goal 을 호출하세요. 안 본 항목과 시간이 남아 있으면 마지막 목표는 열린 채로 두고 근거만 기록됩니다(goals 의 proven_by). 그런 목표를 다시 증명하려 하지 말고 남은 항목의 의도를 만드세요."

// gapsWorthTime says whether the task goes on for the tests: some are left that there is
// still time for, or a worker still runs. It may be writing down what it found, and the
// end of the task would stop it.
func (t *ToolSet) gapsWorthTime(ctx context.Context) (testGaps, bool) {
	if !t.coverTests {
		return testGaps{}, false
	}
	clock := taskClockFrom(ctx)
	if clock.Final {
		return testGaps{}, false
	}
	if clock.DeadlineUnix > 0 && time.Until(time.Unix(clock.DeadlineUnix, 0)) < clock.WrapUp+gapMinLeft {
		running, err := t.ts.CountRunningIntents()
		return testGaps{}, err != nil || running > 0
	}
	gaps, err := loadTestGaps(t.ts)
	if err != nil || gaps.left() || len(gaps.Paused) > 0 {
		return gaps, true
	}
	active, err := t.ts.HasActiveIntent()
	return gaps, err != nil || active
}

// waitsFor is what a task without a test to hand out waits for.
func (g testGaps) waitsFor() string {
	if len(g.Active) == 0 && len(g.Paused) > 0 {
		return "남은 시험 항목은 사용자가 일시정지한 의도에 있습니다. 재개하거나 삭제할 때까지 기다립니다."
	}
	return "맡긴 의도를 워커가 마칠 때까지 기다립니다."
}

// keepLooking tells the planner why the task does not end yet.
func (g testGaps) keepLooking() string {
	names := make([]string, 0, len(g.Untested))
	for _, test := range g.Untested {
		names = append(names, test.Code+" "+test.Name)
	}
	text := "아직 끝내지 않습니다. 이 작업은 시간이 남아 있는 동안 시험 항목을 고루 봅니다."
	if len(names) > 0 {
		return text + " 아직 시험하지 않은 항목: " + strings.Join(names, ", ") + ". add_intent 의 tests 에 번호를 적어 의도를 만드세요."
	}
	return text + " " + g.waitsFor() + " 이번 라운드는 그대로 끝내고 결과를 기다리세요."
}

// holdLastGoal keeps the last goal open while tests are left, for a task without an open
// goal ends. The proof is recorded, so the goal is met once they are done or time is up.
func (t *ToolSet) holdLastGoal(ctx context.Context, goal int64) (string, error) {
	gaps, worth := t.gapsWorthTime(ctx)
	if !worth {
		return "", nil
	}
	goals, err := t.ts.ListByKind(db.KindGoal, 1000)
	if err != nil {
		return "", err
	}
	for _, other := range goals {
		if other.ID != goal && other.State == "open" {
			return "", nil
		}
	}
	return fmt.Sprintf("goal %d 의 근거를 기록했습니다. ", goal) + gaps.keepLooking(), nil
}

// A heldGoal was proven and kept open for the tests left.
type heldGoal struct {
	*db.Node
	proof int64
}

// heldGoals are the goals that are held. all says that no other goal is open.
func (t *ToolSet) heldGoals() (held []heldGoal, all bool, err error) {
	goals, err := t.ts.ListByKind(db.KindGoal, 1000)
	if err != nil {
		return nil, false, err
	}
	proven, err := t.ts.ProvenGoals()
	if err != nil {
		return nil, false, err
	}
	all = true
	for _, goal := range goals {
		switch {
		case goal.State == "met":
		case len(proven[goal.ID]) > 0:
			held = append(held, heldGoal{goal, proven[goal.ID][0]})
		default:
			all = false
		}
	}
	return held, all, nil
}

// closeProvenGoals ends the goals that were kept open. It says whether every goal of the
// task is met by it.
func (t *ToolSet) closeProvenGoals() (bool, error) {
	held, all, err := t.heldGoals()
	if err != nil || len(held) == 0 {
		return false, err
	}
	for _, goal := range held {
		met, err := t.ts.ProveGoal(goal.ID, goalText(goal.Node), goal.proof, true)
		if err != nil {
			return false, err
		}
		all = all && met // or the user has just edited it
	}
	if all {
		t.GoalMet = true
		t.Reason = "목표가 모두 증명되었고, 남은 시간에 시험할 항목이 없습니다"
	}
	return all, nil
}

// addGapIntents gives the workers the tests left when the planner made nothing for them
// to do, so that none of them waits while tests are left. The planner's own intents have
// a higher priority and go first. news says that an intent has just ended: when that was
// because no model answered, another one would only fail as well. The next heartbeat tries
// again with those that failed, and with a new one: a model that always refuses the others
// may take it.
func (t *ToolSet) addGapIntents(ctx context.Context, news bool) (int, error) {
	gaps, worth := t.gapsWorthTime(ctx)
	if !worth {
		return 0, nil
	}
	if open, err := t.ts.CountOpenIntents(); err != nil || open > 0 {
		return 0, err
	}
	if none, err := t.ts.LastIntentHadNoModel(); err != nil || none && news {
		return 0, err
	}
	again, err := t.ts.ReopenIntentsByBlockedReason(db.IntentBlockedLLMDown, db.IntentBlockedLLMQuota)
	if err != nil {
		return 0, err
	} else if again > 0 {
		log.Printf("[planner] task %d 모델이 답하지 않아 막혔던 의도 %d개를 다시 맡깁니다", t.taskID, again)
	}
	made := 0
	for _, bundle := range bundleTests(gaps.Untested) {
		if made == max(gapIntents-int(again), 1) {
			break
		}
		names, codes := make([]string, len(bundle)), make([]json.RawMessage, len(bundle))
		for i, test := range bundle {
			names[i] = test.Name
			codes[i], _ = json.Marshal(test.Code)
		}
		raw, _ := json.Marshal(codes)
		if _, err := t.addOneIntent(intentItem{
			Summary:  "작업 대상에서 아직 시험하지 않은 항목을 확인한다: " + strings.Join(names, ", "),
			Tests:    raw,
			Priority: 4,
		}); err != nil {
			return made, err
		}
		made++
	}
	return made, nil
}

func (t *ToolSet) fillQueue(ctx context.Context, news bool) {
	if n, err := t.addGapIntents(ctx, news); err != nil {
		log.Printf("[planner] task %d 안 본 시험 항목의 의도를 만들지 못했습니다: %v", t.taskID, err)
	} else if n > 0 {
		log.Printf("[planner] task %d 안 본 시험 항목으로 의도 %d개를 만들었습니다", t.taskID, n)
	}
}

// bundleTests packs the tests by area. The areas with the most left come first, and small
// rests of neighbouring areas share a bundle.
func bundleTests(tests []wstg.Test) [][]wstg.Test {
	byArea := map[string][]wstg.Test{}
	for _, test := range tests {
		area := wstg.Code(test.Code)
		byArea[area] = append(byArea[area], test)
	}
	areas := make([]string, 0, len(byArea))
	for _, area := range wstg.Areas {
		if len(byArea[area.Code]) > 0 {
			areas = append(areas, area.Code)
		}
	}
	slices.SortStableFunc(areas, func(a, b string) int { return len(byArea[b]) - len(byArea[a]) })
	var full, rest [][]wstg.Test
	var small []wstg.Test
	for _, area := range areas {
		for bundle := range slices.Chunk(byArea[area], testsPerIntent) {
			if len(bundle) >= testsPerIntent-2 {
				full = append(full, bundle)
			} else {
				small = append(small, bundle...)
			}
		}
	}
	for bundle := range slices.Chunk(small, testsPerIntent) {
		rest = append(rest, bundle)
	}
	return append(full, rest...)
}

// renderIntentTests is the list a worker goes through, with what to try for each.
func renderIntentTests(intent *db.Node) string {
	var p struct {
		Tests json.RawMessage `json:"wstg_tests"`
	}
	if json.Unmarshal(intent.Payload, &p) != nil {
		return ""
	}
	codes := readTests(p.Tests)
	if len(codes) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【이 의도가 확인할 시험 항목】\n" +
		"항목마다 요청 몇 번으로 확인하고 다음 항목으로 넘어가세요. 한 항목에 오래 매달리면 나머지를 보지 못합니다. 약점이 보이면 재현한 뒤 바로 report_finding 으로 기록하고, 대상에 그 기능이 없으면 없다고 적으세요.\n" +
		"마칠 때 record_fact 의 wstg 에 【실제로 시험한】 항목의 번호를 모두 적으세요. 시간이 모자라 못 본 항목은 적지 마세요. 다른 의도가 이어서 봅니다.\n")
	for _, code := range codes {
		if test, ok := wstg.FindTest(code); ok {
			fmt.Fprintf(&b, "- %s %s: %s\n", test.Code, test.Name, test.How)
		}
	}
	return b.String()
}
