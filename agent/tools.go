package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/targetgate"
	"github.com/Autumn-27/artex/wstg"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	repeatMu        sync.Mutex
	repeatTold      map[int64]bool   // findings this run was already told about (finding_repeat.go)
	as              *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs              *db.CompanyStore // company store (optional)
	ts              *db.ExplorationStore
	worker          string
	taskID          int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	coverTests       bool             // tasks.cover_tests: go through every test of the guide (test_gaps.go)
	goalTexts        map[int64]string // what the planner's round judges (rememberGoals); nil elsewhere
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. It is given the ids of the
	// goals or intents that were added. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func(added []int64)
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// koGuard, if set, re-renders a user-facing field in Korean when it leaked
	// Chinese Han from the (Chinese) system prompt — a local-model safety net.
	// Wired with the run's provider by worker/planner/main-agent; nil elsewhere
	// (tests, goals decomposer) → guardKo is a no-op. See han_guard.go.
	koGuard func(ctx context.Context, s string) string
}

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func(added []int64)) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// SetKoGuard wires the Korean output guard (see ToolSet.koGuard). Set by the
// worker/planner/main-agent with the run's provider so a user-facing field that
// leaked Chinese is re-rendered in Korean before it is stored.
func (t *ToolSet) SetKoGuard(fn func(context.Context, string) string) { t.koGuard = fn }

// guardKo runs a user-facing string through the Korean output guard when one is
// wired; otherwise it returns s unchanged. The guard itself only calls the model
// when s actually contains Chinese Han, so a clean string costs just a scan.
func (t *ToolSet) guardKo(ctx context.Context, s string) string {
	if t.koGuard == nil {
		return s
	}
	return t.koGuard(ctx, s)
}

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "사실1 자산25 취약점0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("사실%d 자산%d 취약점%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) { t.taskID = id }

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

// boundGraphOverview limits the text repeated in every planner/worker wake-up.
// The overview is an index, not an evidence store: node ids, states, counts,
// lineage, coverage and exact scope values stay intact. The full text remains
// available through node_detail, list_facts, list_goals and expand_digest.
// Section budgets prevent a large frontier from hiding every recent fact.
func boundGraphOverview(out map[string]any) {
	truncated := false
	if task, ok := out["task"].(map[string]any); ok {
		budget := overviewTextBudget{remaining: 900}
		task["goal"] = budget.take(task["goal"], 650)
		task["description"] = budget.take(task["description"], 250)
		truncated = truncated || budget.truncated
	}
	for _, section := range []struct {
		name, field     string
		budget, perItem int
	}{
		{"goals", "text", 1000, 250},
		{"open_intents", "summary", 1300, 200},
		{"running_intents", "summary", 500, 160},
		{"finding_list", "summary", 400, 140},
		{"recent_facts", "summary", 900, 150},
		{"recent_done_intents", "summary", 500, 120},
		{"hints", "text", 200, 100},
		{"cold_digests", "body", 300, 150},
	} {
		if boundOverviewEntries(out[section.name], section.field, section.budget, section.perItem) {
			truncated = true
		}
	}
	if boundRelatedOverview(out["related_tasks"]) {
		truncated = true
	}
	if truncated {
		out["summary_truncated"] = true
		out["overview_note"] = "概览摘要受上下文预算限制；按 id 用 node_detail/list_facts/list_goals/expand_digest 读取完整内容。"
	}
}

func boundOverviewEntries(value any, field string, allowance, perItem int) bool {
	entries, ok := value.([]map[string]any)
	if !ok || len(entries) == 0 {
		return false
	}
	if fair := allowance / len(entries); fair < perItem {
		perItem = fair
	}
	budget := overviewTextBudget{remaining: allowance}
	for _, entry := range entries {
		if text, ok := entry[field]; ok {
			entry[field] = budget.take(text, perItem)
		}
	}
	return budget.truncated
}

// A related task may carry several independently paged lists. Give each source
// an equal share, then each list a share of that source, so no single long task
// description or digest can consume the whole inherited-context allowance.
func boundRelatedOverview(value any) bool {
	sources, ok := value.([]map[string]any)
	if !ok || len(sources) == 0 {
		return false
	}
	const totalTextRunes = 3000
	perSource := totalTextRunes / len(sources)
	truncated := false
	for _, source := range sources {
		changed := false
		if task, ok := source["task"].(map[string]any); ok {
			budget := overviewTextBudget{remaining: perSource * 25 / 100}
			task["goal"] = budget.take(task["goal"], perSource*15/100)
			task["description"] = budget.take(task["description"], perSource*10/100)
			changed = budget.truncated
		}
		for _, section := range []struct {
			name, field string
			percent     int
		}{
			{"goals", "text", 10},
			{"hints", "text", 5},
			{"recent_facts", "summary", 20},
			{"recent_findings", "summary", 10},
			{"recent_intent_results", "summary", 7},
			{"recent_intent_results", "result_summary", 8},
			{"cold_digests", "body", 10},
			{"asset_scope", "source", 5},
		} {
			allowance := perSource * section.percent / 100
			if boundOverviewEntries(source[section.name], section.field, allowance, allowance) {
				changed = true
			}
		}
		if changed {
			source["summary_truncated"] = true
			truncated = true
		}
	}
	return truncated
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " 은(는) 작업 컨텍스트(탐색 그래프)가 필요합니다. 현재 agent가 작업 안에서 실행되고 있지 않아 작업의 탐색 그래프를 가져올 수 없으므로 이 도구를 사용할 수 없습니다. 작업 안에서 사용하거나 task_id를 받는 작업 간 읽기 도구(get_task_node_detail / list_task_findings / get_task_graph 등)를 대신 사용하세요."), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(탐색 경로 그래프) 탐색 상황을 압축한 요약입니다: 자산 수, 인터페이스가 없는 사이트, frontier, 발견, hints(사람/main agent 의 전략 힌트로, 의도를 생성할 때 반드시 반영해야 함). 계획할 때 먼저 이 도구를 호출하세요.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	proven, _ := t.ts.ProvenGoals()
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		goal := map[string]any{"id": g.ID, "state": g.State, "text": p["text"]}
		if by := proven[g.ID]; len(by) > 0 && g.State == "open" {
			goal["proven_by"] = by // proven, and kept open for the tests left
		}
		gsum = append(gsum, goal)
	}
	out["goals"] = gsum
	if t.coverTests {
		if gaps, err := loadTestGaps(t.ts); err == nil {
			out["tests"] = gaps.overview()
		}
	}
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// done_intents_total：已结束意图（done/blocked/exhausted）总数，与 recent_done_intents
	// 平行命名——后者只是它的最新窗口截断视图。两键并排即自描述："看到的是 N/总数"，
	// 让 planner 去重时别把"没显示"当成"没派过"，无需在提示词里另行解释。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	out["findings_total"] = len(vulnNodes)             // 确认漏洞总数（目标判定看它）；明细见 finding_list（最新一窗）
	out["facts"] = len(factNodes)                      // 探索事实/结论数（含否定结论）
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, from_intent?}：from_intent 是产生本漏洞的意图。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		// confidence 带进概览：让规划者一眼看出哪条结论只是 inferred（尤其否定结论
		// 别当铁案）；evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产【通常不调用list_untested_assets，按照任务推进即可】；"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "범위 미지정"
					} else {
						m["pct"] = cov.Pct
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
				// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	boundGraphOverview(out)
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 4
	relatedOverviewMaxHintsPerSource   = 2
	relatedOverviewMaxFactsPerSource   = 5
	relatedOverviewMaxFindingsPerTask  = 3
	relatedOverviewMaxIntentsPerTask   = 4
	relatedOverviewMaxScopePerSource   = 4
	relatedOverviewMaxDigestsPerSource = 3
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "이 작업과 직접 연관된 작업의 【확인된 취약점】을 나열합니다(간략형: id+task_id+intent_id+vulnclass+severity+요약+상태). 연관 작업 항목에는 source_task_id/inherited=true 가 붙으며 읽기 전용입니다. 여기에는 취약점만 포함됩니다. 일반 탐색 사실은 list_facts, 상세 내용은 node_detail(id) 를 사용하세요.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "이 작업과 직접 연관된 작업의 【탐색 사실/결론】을 최신순으로 페이지 단위로 나열합니다(간략형: id+요약+상태. 요약이 너무 길면 잘리며, 전문은 node_detail(id) 로 보세요). 파라미터는 모두 선택입니다: limit(기본 20, 최대 100), before(커서. 이전 페이지가 돌려준 next_before 를 넘기면 더 오래된 페이지를 가져옵니다. 생략/0=최신 페이지), q(요약 키워드로 필터). {facts, total, has_more, next_before} 를 반환합니다: total 은 필터 적용 후 전체 개수이며, has_more=true 이면 next_before 로 계속 페이지를 넘기세요. 연관 작업 항목에는 source_task_id/inherited=true 가 붙으며 읽기 전용입니다. 취약점은 list_findings 로 보세요.",
		obj(map[string]any{
			"limit":  intp("반환 개수. 기본 20, 최대 100"),
			"before": intp("페이지 커서: id 가 이 값보다 작은 더 오래된 사실만 반환합니다. 생략 또는 0 = 최신 페이지"),
			"q":      str("사실 요약 키워드로 필터(대소문자 구분 없음). 생략 = 필터 없음"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "id 로 이 작업 또는 직접 연관된 작업의 【탐색 그래프 노드】 전체 내용을 가져옵니다. 상속된 노드에는 source_task_id/inherited=true 가 붙으며 읽기 전용입니다. list_facts/list_findings/graph_overview 가 반환한 탐색 노드 id 만 사용할 수 있습니다. 자산은 list_assets/asset_neighbors 를 사용하세요.",
		obj(map[string]any{"id": idp("탐색 그래프 노드 id(자산 id 아님)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id는 필수입니다"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("탐색 노드 %d을(를) 찾을 수 없습니다. 자산을 조회하려는 경우 list_assets / asset_neighbors를 사용하세요(자산과 탐색 노드는 서로 다른 id 공간이므로 자산 id는 node_detail에 전달할 수 없습니다).", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
type intentItem struct {
	Summary   string            `json:"summary"`
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
	Tests     json.RawMessage   `json:"tests"` // the tests of the guide it is to try
}

// addOneIntent 创建一条意图节点并连上游血缘，返回 id。
// 约束：意图只能锚在已确认知识上——每个 parent_id 必须是已存在的 fact/finding
// 节点（不能挂在别的意图/目标/提示上）。顶层全新方向留空 parent_ids，兜底连 origin fact。
// 这样"每个意图都连到 fact 节点、且是发现驱动而非凭空规划"从创建路径上被强制。
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary는 비어 있을 수 없습니다")
	}
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 이(가) 이 작업 또는 직접 연결된 작업에 존재하지 않습니다. parent_ids는 이미 존재하는 【사실(fact)/발견(finding)】 노드 id여야 하며, 완전히 새로운 최상위 방향이면 parent_ids를 비워 두세요", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 은(는) %q 노드이므로 의도 앵커로 사용할 수 없습니다. 의도는 확인된 【사실(fact)/발견(finding)】에만 연결할 수 있고 의도/목표/힌트에는 연결할 수 없습니다. 완전히 새로운 최상위 방향이면 parent_ids를 비워 두세요", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	anchors := pidList(it.AssetIDs)
	// 资产拦截：意图绑定的资产若命中系统资产拦截规则，则禁止下发该意图。
	if t.as != nil && len(anchors) > 0 {
		// Validate asset ids before writing the intent. Exploration node ids and
		// asset ids are separate namespaces; a model can confuse them and the
		// foreign-key error from AddIntent does not explain how to recover.
		assets, err := t.as.GetByIDs(anchors)
		if err != nil {
			return 0, fmt.Errorf("자산 ID 검증 실패: %w", err)
		}
		found := make(map[int64]bool, len(assets))
		for _, asset := range assets {
			found[asset.ID] = true
		}
		for _, id := range anchors {
			if !found[id] {
				return 0, fmt.Errorf("asset_id %d 이(가) 존재하지 않습니다. asset_ids에는 list_assets가 반환한 자산 id를 사용해야 하며, graph_overview/node_detail의 탐색 노드 id는 사용할 수 없습니다", id)
			}
		}
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors, targetgate.Spellings)
		if err != nil {
			return 0, fmt.Errorf("자산 차단 검증 실패: %w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "의도 「%s」에 연결된 자산이 테스트 범위 검증을 통과하지 못했습니다. 해당 자산에 대한 테스트를 중단하세요:", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	payload := map[string]any{"summary": it.Summary}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if tests := readTests(it.Tests); len(tests) > 0 {
		payload["wstg_tests"] = tests
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "【탐색 방향】을 생성해 frontier 에 기록하고 탐색 경로에 연결합니다. 의도는 열린 탐색 방향이지 고정된 유형이 아닙니다. summary 한 문장으로 무엇을 탐색/검증/악용할지 자유롭게 서술하세요.\n"+
		"★일괄 처리 우선: 한 라운드에서 골라낸 여러 새 방향은 intents 배열에 담아 한 번에 제출하세요(하나씩 호출하는 것보다 왕복이 줄어듭니다). ids 배열을 반환하며 intents 와 길이·순서가 같습니다(실패 항목은 id=0, 상세는 errors 참조). 한 건만 추가할 때는 intents 를 생략하고 최상위 summary 를 바로 주세요.",
		obj(map[string]any{
			"intents":    map[string]any{"type": "array", "description": "【이것을 우선 사용】추가할 탐색 방향 배열이며 순서대로 처리됩니다. 각 원소의 필드는 아래 최상위 필드(summary/asset_ids/parent_ids/tests/priority)와 같습니다. 반환되는 ids 는 이 배열과 길이·순서가 같습니다.", "items": map[string]any{"type": "object"}},
			"summary":    str("[단건] 이 탐색 방향을 한 문장으로 서술합니다: 무엇을 + 왜. 방향만 명확히 쓰면 되며 자산 id 에 의존하지 않습니다."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "이 방향에서 테스트/공격할 【목표 자산 id】(**가능하면 전달**, 0/1/여러 개. list_assets 가 반환한 자산 id 이며 탐색 노드 id 가 아닙니다): 이 탐색 방향이 어떤 자산(사이트/인터페이스/파라미터/호스트 등)을 겨냥하는지 나타냅니다. 방향이 특정 자산을 중심으로 한다면 반드시 전달하세요. 이는 「이 탐색이 어떤 대상을 치는가」를 나타내는 구조화된 표시로, 커버리지 중복 제거와 의도를 자산 경로에 연결하는 데 쓰입니다. 순수한 전역 정찰이라 구체적인 목표 자산이 정말 없을 때만 비워 두세요."},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "상위 앵커 id(선택, 0/1/여러 개): 이 방향이 어떤 【확인된 사실(fact)/취약점(finding)】을 종합해 도출되었는지 나타냅니다. **이미 존재하는 fact/finding 노드 id 만 넣을 수 있으며 의도/목표/힌트는 넣을 수 없습니다**. 의도는 반드시 확인된 지식에 고정되어야 하며, 허공에서 계획하지 말고 발견에 이끌려야 합니다. 여러 사실이 함께 하나의 새 의도를 낳았다면 여러 개를 전달하세요. 최상위의 완전히 새로운 정찰 방향이면 비워 두세요(작업 시작점인 origin fact 에 자동으로 연결됩니다)."},
			"tests":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "이 방향에서 확인할 시험 항목의 번호(선택). 상황도의 tests.untested 에 있는 번호를 그대로 적습니다(예: [\"BUSL-01\",\"BUSL-03\"]). 함께 확인할 수 있는 항목 3~5개를 묶으세요."},
			"priority":   intp("우선순위 0-10, 기본 5"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var created []int64
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				created = append(created, id)
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if len(created) > 0 && t.resumeTask != nil {
				t.resumeTask(created)
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			if len(created) == 0 {
				b, _ := json.Marshal(out)
				return actool.Errorf(string(b)), nil
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "이 작업의 목표 노드와 그 상태(open/met)를 나열합니다. 달성 여부를 판단하는 데 사용합니다.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func goalText(goal *db.Node) string {
	var p struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(goal.Payload, &p)
	return p.Text
}

// rememberGoals keeps the goals as a round begins with them: the user may edit one while
// the model judges what it read (see proveGoal).
func (t *ToolSet) rememberGoals() error {
	goals, err := t.ts.ListByKind(db.KindGoal, 1000)
	if err != nil {
		return err
	}
	t.goalTexts = make(map[int64]string, len(goals))
	for _, goal := range goals {
		t.goalTexts[goal.ID] = goalText(goal)
	}
	return nil
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "어떤 발견/사실이 어떤 목표의 달성을 증명한다고 판단할 때 호출합니다: 증거 노드를 목표 노드에 연결하고 목표를 met 로 표시합니다.",
		obj(map[string]any{
			"goal_id":     idp("목표 노드 id"),
			"evidence_id": idp("목표 달성을 증명하는 발견/사실 노드 id"),
			"reason":      str("이 증거가 해당 목표를 충족하는 이유"),
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id와 evidence_id는 필수입니다"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id는 이 작업의 목표 노드여야 합니다(연결된 작업의 목표는 읽기 전용)"), nil
			}
			text, known := t.goalTexts[goal]
			if !known {
				text = goalText(goalNode)
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id는 이 작업 또는 직접 연결된 작업의 사실/취약점 노드여야 합니다"), nil
			}
			held, err := t.holdLastGoal(ctx, goal)
			if err != nil {
				return actool.Errorf("목표 상태를 확인하지 못했습니다: " + err.Error()), nil
			}
			proven, err := t.ts.ProveGoal(goal, text, ev, held == "")
			if err != nil {
				return actool.Errorf("목표 상태를 저장하지 못했습니다: " + err.Error()), nil
			}
			if !proven {
				if goalNode, err = t.ts.GetNode(goal); err != nil || goalNode == nil {
					return actool.Errorf(fmt.Sprintf("goal %d 는 더 이상 없습니다", goal)), nil
				}
				if known {
					t.goalTexts[goal] = goalText(goalNode)
				}
				return actool.Errorf(fmt.Sprintf("goal %d 는 이번 라운드 도중 사용자가 고쳤습니다. 지금의 목표: %q. 근거가 이 목표를 증명하는지 다시 판단하고, 그럴 때만 prove_goal 을 다시 호출하세요", goal, goalText(goalNode))), nil
			}
			if held != "" {
				return actool.Text(held), nil
			}
			// 每标记一个目标 met，就检查本任务是否【所有目标】都已 met；若是，自动判定
			// 任务完成（置 GoalMet），无需再依赖模型显式调 goal_met。
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("목표 %d개가 모두 met 상태입니다(마지막 트리거: goal %d)", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met; 이 작업의 모든 목표가 달성되어 작업이 자동으로 완료 처리되었습니다", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "【작업 전체를 즉시 종료】합니다. 작업의 【모든 목표가 실제로 달성되어 전체가 마무리】되었다고 확인했을 때만 호출하세요(작업 【전체】 완료를 뜻합니다. 그중 목표 하나/flag 하나/취약점 하나만 달성한 것은 【해당하지 않으며】, 그런 경우에는 prove_goal 로 해당 목표를 표시하면 됩니다). ⚠️이 도구는 “이번 라운드의 계획을 끝내는” 용도가 아닙니다: 이번 라운드에 보낼 새 의도가 없거나 worker 의 결과를 기다리는 중이라면 【이번 라운드를 그냥 끝내면 되며, 이 도구를 호출하지 마세요】(의도 0개는 완전히 정상입니다). 정상적인 판정은 prove_goal 로 목표를 하나씩 증명하는 방식을 우선하세요. goal_met 은 하나씩 증명하는 과정을 건너뛰고 전역에서 바로 마무리하는 수단일 뿐입니다.",
		obj(map[string]any{"reason": str("달성 이유(반드시 목표가 실제로 달성되었다는 증거여야 하며, “이번 라운드에 새 방향 없음” 같은 라운드 종료 사유여서는 안 됩니다)")}, "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			if gaps, worth := t.gapsWorthTime(ctx); worth {
				return actool.Errorf(gaps.keepLooking()), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// --- worker write tools ---

// findingSeverityCriteria 는 심각도를 고르는 기준이다. 기준 없이 네 등급만 적어 두었을 때는 같은
// JWT 서명 우회가 한 작업에서는 critical, 다음 작업에서는 high 로 기록됐다.
const findingSeverityCriteria = "critical|high|medium|low. 취약점 이름이 아니라 공격자가 실제로 얻는 것으로 정하세요. " +
	"critical = 로그인 없이 시스템·관리자 권한이나 전체 데이터를 얻음(원격 코드 실행, 관리자 인증 우회, DB 전체 추출) | " +
	"high = 다른 사용자의 계정이나 데이터를 읽거나 바꿈(저장형 XSS, 타인 자원 접근, 일반 사용자 사칭) | " +
	"medium = 피해자의 행동 같은 조건이 필요하거나 일부 정보·기능만 노출됨(반사형·DOM XSS, CSRF, 내부 파일 노출) | " +
	"low = 그 자체로는 피해가 없음(보안 헤더 누락, 버전·오류 정보 노출). " +
	"토큰 위조처럼 결과가 갈리면 얻은 권한을 따르세요: 관리자까지 되면 critical, 일반 사용자까지면 high."

// findingCWEGuide 는 자주 나오는 번호를 함께 준다. vulnclass 는 자유 입력이라 30건이 30가지
// 이름으로 기록됐고, 유형으로 묶거나 걸러 볼 수 없었다.
const findingCWEGuide = "필수. 원인에 가장 가까운 CWE 번호 하나를 CWE-89 형식으로 적으세요. 아래에 없으면 아는 번호를 쓰고, 정말 모르면 빈 값으로 두세요(지어내지 마세요). " +
	"CWE-89 SQL 주입, CWE-78 명령 주입, CWE-94 코드 주입, CWE-79 XSS, CWE-22 경로 조작, CWE-611 XXE, CWE-918 SSRF, CWE-502 역직렬화, CWE-434 파일 업로드, " +
	"CWE-352 CSRF, CWE-601 오픈 리다이렉트, CWE-306 인증 누락, CWE-307 로그인 시도 제한 없음, CWE-347 서명 검증 누락(JWT alg=none), " +
	"CWE-639 타인 자원 접근(IDOR·BOLA), CWE-862 권한 확인 누락, CWE-798 하드코딩된 자격증명, CWE-916 약한 비밀번호 해시, CWE-804 우회 가능한 CAPTCHA, " +
	"CWE-552 외부에 노출된 파일, CWE-548 디렉터리 목록 노출, CWE-209 오류 메시지 정보 노출, CWE-942 과도한 CORS 허용, CWE-1395 취약한 구성요소. " +
	"더 구체적인 번호가 없을 때만: CWE-200 정보 노출, CWE-287 인증 우회, CWE-693 보안 헤더 등 보호 장치 누락"

// findingCVSSGuide leaves the score out: it is computed from the vector.
const findingCVSSGuide = "필수. CVSS 3.1 기본 벡터를 적으세요(예: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N). 점수는 프로그램이 계산하므로 적지 마세요. " +
	"가능한 최대 피해가 아니라 확인한 것만 반영하세요: PR 은 재현에 실제로 쓴 권한, UI 는 피해자의 행동이 필요했는지, C/I/A 는 실제로 읽거나 바꾸거나 멈춘 범위입니다. 판단할 근거가 없으면 빈 값으로 두세요(지어내지 마세요)."

func (t *ToolSet) addFinding() actool.CoreTool {
	return writeTool("report_finding", "확인된 취약점을 기록합니다. evidence 로 명령 출력, 로그 등 검증 가능한 증거를 제공하세요. 모든 보고에 confidence(observed=직접 재현 | inferred=추론)를 반드시 포함하세요. 작업 컨텍스트에서는 현재 intent_id 를 전달하세요. 반환되는 finding_id 는 독립된 취약점 기록 ID 이고, finding_node_id 는 탐색 노드 ID 입니다(첫 줄에 해당 노드 번호가 유지됩니다).", obj(map[string]any{
		"vulnclass": str("취약점 분류"), "name": str("취약점 이름"), "severity": str(findingSeverityCriteria), "summary": str("발견 요약"),
		"cwe":       str(findingCWEGuide),
		"cvss":      str(findingCVSSGuide),
		"intent_id": idp("현재 작업의 의도 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "영향받는 자산 id"},
		"evidence":         str("증거/PoC 텍스트"),
		"confidence":       str("필수. 모든 취약점에 반드시 지정하세요. observed = 명령 출력·화면에서 직접 재현해 확인함 | inferred = 코드나 동작으로 추론함(직접 재현하지 않음). 재현했으면 observed, 아니면 inferred 로 분류하며 빈 값으로 두지 마세요. DOM XSS처럼 브라우저로만 확인되는 취약점을 재현 없이 보고할 때는 inferred 로 표시하세요."),
		"evidence_hint_id": idp("선택: 이 작업에서 이 취약점에 대응하는 힌트 노드 ID 이며, 그 힌트의 구조화된 traffic_refs 를 자동으로 가져옵니다. 상속된 힌트나 다른 취약점의 힌트는 참조할 수 없습니다"),
		"traffic_refs": map[string]any{"type": "array", "description": "선택. HTTP/HTTPS 취약점은 먼저 검색해 요청/응답이 실제로 취약점 결론을 뒷받침하는지 하나씩 확인한 뒤, 재현 순서대로 실제 ID 를 넣으세요. TCP 등 비 HTTP 취약점이거나 수집되지 않았거나 정확한 기록을 찾지 못한 경우에는 생략하거나 [] 를 전달하면 되며, 보고가 막히지 않습니다. 그 경우 evidence 에 이유를 설명하고 다른 검증 가능한 증거를 제공하세요. ID 를 추측하거나, 도메인/시간으로 연관을 추정하거나, 패킷을 채우려고 탐지를 반복하지 마세요. 용도: baseline 정상 대조 / proof 취약점 증명 / verification 추가 검증 / supporting 보조 증거.",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 가 반환한 실제 트래픽 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("이 트래픽이 취약점 결론을 어떻게 뒷받침하는지")}, "traffic_id")},
	}, "vulnclass", "cwe", "cvss", "severity", "summary", "confidence"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence, Confidence string
			CVSS                                                     json.RawMessage   `json:"cvss"`
			CWE                                                      json.RawMessage   `json:"cwe"`
			IntentID                                                 json.RawMessage   `json:"intent_id"`
			AssetIDs                                                 []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                              []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                                           json.RawMessage   `json:"evidence_hint_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return actool.Errorf("report_finding은 작업 컨텍스트가 필요합니다. 플랫폼 대화에서는 add_task_hint로 해당 작업에 취약점을 인계하고 힌트에 기존 traffic_refs를 포함해 작업 Agent가 등록하도록 하세요. 이미 등록된 취약점은 bind_finding_traffic으로 추가 바인딩할 수 있습니다."), nil
		}
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound" with the "已关闭，可在页面人工关联" note, which is what the caller needs.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id는 유효한 힌트 노드 ID여야 합니다. 인계 힌트가 없으면 생략하세요"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// A planner can read earlier work but does not itself verify a newly
		// proposed intent. Requiring a persisted fact from that intent (or a
		// separately verified traffic handoff) prevents it from turning an
		// imagined HTTP exchange into a finding before the Worker has run.
		if t.worker == "planner" && len(refs) == 0 {
			var facts []*db.Node
			if intentID := pid(a.IntentID); intentID > 0 {
				ids, queryErr := t.ts.FactsYielded(intentID)
				if queryErr != nil {
					return actool.Errorf("Planner 의도 사실 조회 실패: " + queryErr.Error()), nil
				}
				for _, id := range ids {
					fact, queryErr := t.ts.GetNode(id)
					if queryErr != nil {
						return actool.Errorf("Planner 사실 조회 실패: " + queryErr.Error()), nil
					}
					if fact != nil {
						facts = append(facts, fact)
					}
				}
			} else {
				facts, err = t.ts.ListByKind(db.KindFact, 1000)
				if err != nil {
					return actool.Errorf("Planner 사실 조회 실패: " + err.Error()), nil
				}
			}
			confirmed := false
			for _, fact := range facts {
				if fact.Kind == db.KindFact && fact.State == "confirmed" {
					confirmed = true
					break
				}
			}
			if !confirmed {
				return actool.Errorf("Planner는 추측한 요청이나 응답만으로 취약점을 보고할 수 없습니다. 현재 의도에는 아직 확인된 사실이나 검증된 트래픽 증거가 없습니다. Worker가 검증한 뒤 Worker가 보고하도록 기다리거나, 이 작업에서 검증된 evidence_hint_id/traffic_refs를 제공하세요."), nil
			}
		}
		if notice := t.repeatedFinding(ctx, a.VulnClass, a.Name, a.Summary); notice != "" {
			return actool.Errorf(notice), nil
		}
		// Korean output guard: name/summary are user-facing prose; re-render them
		// in Korean if the model leaked Chinese. Evidence stays verbatim (it is the
		// reproducible command + raw output). notifyFinding below carries the guarded
		// summary too, so the planner wake-up line is Korean as well. One shared
		// budget bounds the two guard calls together.
		gctx, gcancel := context.WithTimeout(ctx, koGuardBatchBudget)
		a.Name = t.guardKo(gctx, a.Name)
		a.Summary = t.guardKo(gctx, a.Summary)
		gcancel()
		cwe, unreadCWE := cweArg(a.CWE)
		cvss, unreadCVSS := cvssArg(a.CVSS)
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, Confidence: normalizeConfidence(a.Confidence), CWE: cwe, CVSS: cvss, Worker: t.worker, AssetIDs: pidList(a.AssetIDs)}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("트래픽 증거 저장소를 사용할 수 없어 취약점을 등록하지 않았습니다"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus string `json:"evidence_status"`
			EvidenceNote   string `json:"evidence_note,omitempty"`
			CWENote        string `json:"cwe_note,omitempty"`
			CVSSNote       string `json:"cvss_note,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound"}
		if unreadCWE != "" {
			// The finding is worth more than its number, so it is stored without one.
			log.Printf("[finding] 취약점 %d: CWE 번호를 알아볼 수 없어 비워 둠: %q", recorded.FindingID, unreadCWE)
			result.CWENote = fmt.Sprintf("취약점을 저장했지만 cwe 값 %q 에서 번호를 찾지 못해 CWE 를 비워 두었습니다. 취약점을 다시 등록하지 마세요(번호는 사용자가 취약점 화면에서 넣을 수 있습니다). 다음 보고부터는 CWE-89 형식으로 적으세요.", unreadCWE)
		}
		if unreadCVSS != "" {
			log.Printf("[finding] 취약점 %d: CVSS 벡터를 알아볼 수 없어 비워 둠: %q", recorded.FindingID, unreadCVSS)
			result.CVSSNote = fmt.Sprintf("취약점을 저장했지만 cvss 값 %q 은 CVSS 3.1 기본 벡터가 아니어서 비워 두었습니다. 취약점을 다시 등록하지 마세요. 다음 보고부터는 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N 형식으로 적으세요.", unreadCVSS)
		}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "취약점을 저장했고, 연결된 트래픽은 없습니다. TCP 이거나 기록된 패킷이 없으면 그대로 진행하세요. 이미 확인한 HTTP 트래픽이 있으면 bind_finding_traffic 이나 취약점 화면으로 연결한 뒤 증거 인계를 마치세요. 취약점을 다시 등록하지 마세요."
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "취약점이 저장되었습니다. Agent 자동 트래픽 바인딩이 꺼져 있으므로 페이지에서 트래픽을 수동으로 연결할 수 있습니다."
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`   // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	Confidence string            `json:"confidence"` // observed（直接看到）| inferred（据现象推断）
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
	WSTG       json.RawMessage   `json:"wstg"` // the test areas it checked
}

// recordOneFact 写一条 fact 节点并连到意图（intent→yields→fact）。defaultIntent 为
// 批量时的默认意图（本条未给 intent_id 时用）。
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary는 비어 있을 수 없습니다")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	if areas := testAreas(it.WSTG); len(areas) > 0 {
		payload["wstg"] = areas
	}
	if tests := readTests(it.WSTG); len(tests) > 0 {
		payload["wstg_tests"] = tests
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id는 이 작업의 의도여야 합니다(연결된 작업의 의도는 읽기 전용)")
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, nil
}

func testCodes() []string {
	codes := make([]string, len(wstg.Tests))
	for i, test := range wstg.Tests {
		codes[i] = test.Code
	}
	return codes
}

func testAreaGuide() string {
	names := make([]string, len(wstg.Tests))
	for i, test := range wstg.Tests {
		names[i] = test.Code + "=" + test.Name
	}
	return "이 사실이 실제로 시험한 OWASP WSTG 시험 항목의 번호. 웹·API 시험이면 취약점이 없었다는 결론에도 반드시 적으세요(보고서와 다음 계획이 이 값으로 시험한 것과 하지 않은 것을 나눕니다). 시험하지 않은 항목을 적지 마세요. 웹이 아니면 []. " + strings.Join(names, ", ")
}

// testAreas reads the areas of a fact as models write them: a list, or a text with commas.
func testAreas(raw json.RawMessage) []string {
	var areas []string
	for _, item := range testItems(raw) {
		if area := wstg.Code(item); area != "" && !slices.Contains(areas, area) {
			areas = append(areas, area)
		}
	}
	return areas
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "탐색 【사실/결론】을 탐색 그래프에 기록하고 그것을 만든 의도(intent_id)에 연결합니다. 탐색 결과를 기록하는 데 사용합니다. 핑거프린트/열거 같은 【긍정적 결론】과 '포트 닫힘'/'파라미터 주입 불가'/'로그인 입구 미발견' 같은 【부정적 결론】을 모두 포함합니다.\n"+
		"⚠️한 번의 탐색에서 얻은 여러 관찰은 【하나의 사실로 요약】하세요. 여러 개로 쪼개지 말고, 하나의 사실로 합칠 수 있으면 가능한 한 하나의 사실로 표현하세요: summary=이번 결론을 요약한 한 문장, detail=관련 세부 사항(여러 구체 항목 포함 가능). 예: 핑거프린트 의도→사실 하나 {summary:'X 사이트의 기술 스택과 응답 특징을 식별함', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}. 상태 코드, 핑거프린트, 제목을 각각 따로 기록하지 마세요. 의도 하나는 보통 사실 하나만 만들며, 너무 잘게 쪼개면 그래프가 끝없이 부풀어 오릅니다.\n"+
		"★facts 배열은 【서로 다른】 여러 결론을 한 번에 기록할 때 사용합니다(각 항목은 intent_id 를 생략할 수 있으며, 기본값은 최상위 intent_id). ids 배열을 반환하며 facts 와 길이·순서가 같습니다.\n"+
		"⚠️도구 출력에서 【실제로 본】 결론만 기록하고, 상상으로 채우지 마세요. evidence 와 confidence 는 부정확한 결론이 그래프를 오염시키는 것을 막기 위한 것입니다:\n"+
		"  · evidence=이 결론을 뒷받침하는 【한 줄】 핵심 증거(명령 + 가장 잘 증명하는 출력 한두 줄). **반드시 간결하게** 쓰세요. 세부 사항은 이미 detail 에 있으니 여기에 큰 출력 덩어리를 다시 붙이지 마세요.\n"+
		"  · confidence=observed(출력에서 직접 확인) | inferred(현상으로부터 추론).\n"+
		"  · **부정적 결론**(주입 불가/포트 닫힘/입구 미발견 등)은 \"관찰 + 잠정적 해석\"만 쓰세요. 실제로 본 것을 서술하고, 방향을 포기할지는 플래너가 전체를 종합해 결정합니다. 반드시 evidence 를 주고, 수단을 다 써 보지 않았거나 증거가 약하면(한 번만 시도함, 그렇게 보임 등 포함) inferred 로, 확실히 다 써 보았고 직접 확인했을 때만 observed 로 표시하세요.",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "【서로 다른 결론이 여러 개일 때 사용】사실 배열이며, 원소 필드는 아래 최상위 필드(summary/detail/evidence/confidence/wstg/intent_id/asset_ids)와 같습니다. intent_id 를 생략하면 최상위 intent_id 를 사용합니다. 반환되는 ids 는 이 배열과 길이·순서가 같습니다.", "items": map[string]any{"type": "object"}},
			"summary":    str("이번 탐색 결론을 【요약한 한 문장】(detail 의 개요)"),
			"intent_id":  idp("이 사실을 만든 의도 id(당신이 받은 의도. 일괄 처리 시 각 항목의 기본값)"),
			"detail":     str("이 사실의 관련 세부 사항: 이번 탐색에서 관찰한 여러 사실을 모두 여기에 적으세요"),
			"evidence":   str("【한 줄】 핵심 증거: 명령 + 결론을 가장 잘 증명하는 출력 한두 줄. 반드시 간결하게 쓰고 큰 출력 덩어리를 붙이지 마세요(세부 사항은 detail 에)."),
			"confidence": str("observed(출력에서 직접 확인) | inferred(현상으로부터 추론). 부정적 결론은 반드시 사실대로 표시하세요."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "관련 자산 id(선택, 0/1/여러 개): 이 사실이 어떤 자산과 관련되는지"},
			"wstg":       map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": testCodes()}, "description": testAreaGuide()},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认

			// Korean output guard: summary/detail are user-facing prose. Re-render
			// them in Korean if the model leaked Chinese; evidence stays verbatim.
			// One shared budget bounds the whole batch's guard latency (N fields add
			// at most koGuardBatchBudget, not N × the per-call timeout); spent-budget
			// fields fail open, and cached repeats resolve for free regardless.
			gctx, gcancel := context.WithTimeout(ctx, koGuardBatchBudget)
			for i := range items {
				items[i].Summary = t.guardKo(gctx, items[i].Summary)
				items[i].Detail = t.guardKo(gctx, items[i].Detail)
			}
			gcancel()

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id。
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent 자동 트래픽 바인딩이 꺼져 있어 traffic_refs가 포함된 힌트를 저장하지 않았습니다. 시스템 설정에서 켜거나 텍스트만 인계하세요")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text는 비어 있을 수 없습니다")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text는 비어 있을 수 없습니다")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"【이 작업】에 탐색 목표(goal)를 추가합니다. 목표=최종적으로 전달/검증 가능한 결과이며, 공격 단계나 정찰 동작이 아닙니다.\n"+
			"★일괄 처리 우선: 여러 목표는 goals 배열에 담아 한 번에 제출하세요. ids 를 반환하며 goals 와 길이·순서가 같습니다(실패 항목은 id=0, 상세는 errors 참조). 한 건만 추가할 때는 goals 를 생략하고 최상위 text 를 바로 주세요.\n"+
			"vulnclass 는 선택입니다: 대응하는 취약점 분류(예: SQLi/IDOR)이며, 비즈니스 로직 목표는 비워 두세요. 목표 달성 여부는 시스템이 판정해 met 로 표시하며, 이 도구는 추가만 담당합니다.",
		obj(map[string]any{
			"goals":     map[string]any{"type": "array", "description": "【이것을 우선 사용】추가할 목표 배열이며 순서대로 처리됩니다. 각 원소: text(필수, 독립적으로 검증 가능한 최종 목표 하나) + vulnclass(선택). 반환되는 ids 는 이 배열과 길이·순서가 같습니다.", "items": map[string]any{"type": "object"}},
			"text":      str("[단건] 독립적으로 검증 가능한 최종 목표 하나"),
			"vulnclass": str("[단건] 대응하는 취약점 분류(명확한 경우). 예: SQLi/IDOR. 비즈니스 로직 목표는 비워 둘 수 있습니다"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals를 사용할 수 없습니다: ExplorationStore가 초기화되지 않았습니다"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			var added []int64
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				added, addedTexts = append(added, id), append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask(added)
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text는 비어 있을 수 없습니다")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type은 allow 또는 deny여야 합니다")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"【이 작업】에 작업 제약을 추가해 탐색 경계를 정합니다: type=allow(허용되는 작업) 또는 deny(금지되는 작업).\n"+
			"제약=『어떤 작업을 해도 되는지/하면 안 되는지』에 대한 규정(예: 『현재 포트만 테스트하고 다른 포트는 스캔하지 않음』『운영 DB 에 쓰기 작업 금지』『수동 정찰만 허용』)이며, 목표도 공격 단계도 아닙니다.\n"+
			"★일괄 처리 우선: 여러 개는 constraints 배열에 담아 한 번에 제출하세요. ids 를 반환하며 constraints 와 길이·순서가 같습니다(실패 항목은 id=0, 상세는 errors 참조). 한 건만 추가할 때는 constraints 를 생략하고 최상위 text/type 을 바로 주세요.\n"+
			"작업 목표/설명에 【명시적으로 적힌】 제약만 등록하고 지어내지 마세요. 유형이 애매하면 deny(더 보수적)를 사용하세요.",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【이것을 우선 사용】추가할 제약 배열이며 순서대로 처리됩니다. 각 원소: text(필수, 제약 하나) + type(allow|deny). 반환되는 ids 는 이 배열과 길이·순서가 같습니다.", "items": map[string]any{"type": "object"}},
			"text":        str("[단건] 작업 제약 하나의 내용"),
			"type":        str("[단건] allow(허용) 또는 deny(금지). 생략하면 deny 로 처리됩니다"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints를 사용할 수 없습니다: ExplorationStore가 초기화되지 않았습니다"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "사람/main agent 의 전략 힌트를 탐색 그래프에 붙입니다. 플래너가 다음에 의도를 생성할 때 이를 읽습니다.\n"+
		"★일괄 처리 우선: 여러 힌트는 hints 배열에 담아 한 번에 제출하세요(하나씩 호출하는 것보다 왕복이 줄어듭니다). ids 배열을 반환하며 hints 와 길이·순서가 같습니다(실패 항목은 id=0, 상세는 errors 참조). 한 건만 추가할 때는 hints 를 생략하고 최상위 text 를 바로 주세요.",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "【이것을 우선 사용】추가할 힌트 배열이며 순서대로 처리됩니다. 각 원소의 필드는 아래 최상위 필드(text/asset_ids/traffic_refs)와 같습니다. 반환되는 ids 는 이 배열과 길이·순서가 같습니다.", "items": obj(map[string]any{"text": str("힌트 내용"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[단건] 힌트 내용. 예: '인증 후 인터페이스를 집중적으로 파고들 것'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "고정할 자산 id(선택, 0/1/여러 개)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "실행 중인 의도(work) 하나를 종료합니다. 빗나갔거나 의미 없는 탐색을 멈추는 데 사용합니다. 종료된 의도는 stopped 로 표시되며 더 이상 자동으로 다시 할당되지 않습니다. 먼저 get_worker_output 으로 무엇을 하고 있는지 확인한 뒤 결정하세요.",
		obj(map[string]any{"intent_id": idp("종료할 의도 id(= work 핸들)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work를 현재 사용할 수 없습니다"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id는 이 작업의 의도여야 합니다(연결된 작업의 의도는 읽기 전용)"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("의도 %d의 work에 종료 신호를 보냈습니다", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("停做 X、聚焦 Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "실행 중인 의도(work)에 방향 교정 지시를 실시간으로 주입합니다. 중단하지 않으며 이미 얻은 진행 상황도 잃지 않습니다: worker 는 다음 동작 전에 지시를 받고 그에 맞춰 조정합니다. 'X 는 그만하고 Y 에 집중' 같은 【의도 내부】 교정에 사용합니다. 방향 자체가 완전히 틀렸다면 kill_work 를 쓰고 새 의도를 내리세요. 먼저 get_worker_output 으로 무엇을 하고 있는지 확인하는 것을 권장합니다.",
		obj(map[string]any{
			"intent_id": idp("방향을 교정할 의도 id(= work 핸들)"),
			"message":   str("worker 에게 줄 방향 교정 지시. 무엇을 멈추고 무엇으로 전환할지 명확히 쓰세요"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work를 현재 사용할 수 없습니다"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id는 이 작업의 의도여야 합니다(연결된 작업의 의도는 읽기 전용)"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message는 필수입니다"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("의도 %d의 work에 방향 교정 지시를 주입했습니다(다음 단계부터 적용)", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至中止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "이 작업 또는 직접 연관된 작업의 특정 의도(work)의 최종 출력 결론을 가져옵니다. 연관 작업의 결과에는 source_task_id/inherited=true 가 붙으며 읽기 전용입니다. 정상 종료된 work 는 요약을 반환하고, 종료(stopped)/비정상 종료된 work 는 중단 시점까지의 마지막 출력을 반환합니다.",
		obj(map[string]any{"intent_id": idp("의도 id(= work 핸들)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id가 이 작업 또는 직접 연결된 작업에 속하지 않습니다"), nil
			}
			// Newest result, else newest text, asked for directly: a list page from
			// the start of a long run does not reach the rows written last.
			pick, err := t.ts.LatestActivityOfKindWithSources(id, "result")
			if err == nil && pick == nil {
				pick, err = t.ts.LatestActivityOfKindWithSources(id, "text")
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "(이 work에는 아직 출력이 없습니다)",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("(이 work에는 아직 출력이 없습니다)"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"특정 의도(work)의 【실행 과정】을 봅니다(최종 결론만 주는 get_worker_output 과 다릅니다). 세 가지 사용법이 있습니다:\n"+
			"① intent_id 만 전달 → 해당 work 의 단계별 요약 흐름을 반환합니다(summary≤100자, step_id 포함. 동작의 윤곽일 뿐 전체 출력은 포함하지 않음);\n"+
			"② intent_id + q → 키워드에 걸린 단계의 요약만 반환합니다(요약과 전체 출력 모두에서 검색. 여전히 summary 만 주므로 내용을 보려면 ③ 사용);\n"+
			"③ intent_id + step_ids → 해당 단계들의 전체 내용(detail)을 반환합니다. 한 번에 최대 5개까지 가져오며, 초과하면 앞의 5개만 반환하고 가져오지 않은 것은 notice/omitted_step_ids 로 알려 줍니다.\n"+
			"일반적인 흐름: 먼저 ①/② 로 의심스러운 단계의 step_id 를 찾고, ③ 으로 그 전체 출력을 가져옵니다. 사고(thinking) 단계는 포함하지 않습니다. 직접 연관된 작업의 과거 trace 도 지원하며, 그 결과에는 source_task_id/inherited=true 가 붙고 읽기 전용입니다.",
		obj(map[string]any{
			"intent_id": idp("의도 id(= work 핸들)"),
			"q":         str("키워드: 요약/전체 출력이 이 키워드에 걸린 단계만 반환합니다(선택. step_ids 와 함께 쓸 수 없음)"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "전체 내용을 가져올 step_id(①/② 의 반환값에서 얻음. 한 번에 최대 5개까지 가져오며, 더 많이 전달하면 앞의 5개만 반환하고 나머지는 omitted_step_ids 에 나열)"},
			"limit":     intp("요약 흐름/검색의 반환 상한(선택)"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id가 이 작업 또는 직접 연결된 작업에 속하지 않습니다"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【시스템이 이미 대부분의 정보를 제공하므로 보통은 사용을 권장하지 않습니다】【이 작업의 다른 work 실행 과정】에서 키워드(q)로 검색합니다. 어떤 worker 가 보았지만 fact 로 기록하지 않은 것(특정 경로/token/오류 등)을 되찾는 데 사용합니다. "+
			"당신 자신의 의도에 속한 단계는 자동으로 제외됩니다(그 단계들은 이미 당신의 컨텍스트에 있습니다). "+
			"걸린 단계의 요약(summary≤100자)만 반환하며 각 항목에 intent_id 가 붙습니다. 이를 바탕으로 get_worker_trace(intent_id, step_ids=[...]) 로 전체 내용을 가져오세요.",
		obj(map[string]any{
			"q":     str("키워드(모든 work 단계의 요약+전체 출력에서 검색)"),
			"limit": intp("반환 상한. 기본 100(선택)"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q는 필수입니다"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"【시스템이 이미 대부분의 정보를 제공하므로 보통은 사용을 권장하지 않습니다】이 작업에서 【이미 실행된 work(의도)】의 색인을 나열합니다: intent_id + 한 문장 방향(summary) + 상태. "+
			"당신(worker)은 탐색 그래프를 볼 수 없으므로, 이 도구로 살펴볼 만한 work 를 찾은 뒤 get_worker_trace(intent_id) 로 단계를 보고 get_worker_trace(intent_id, step_ids=[...]) 로 상세를 가져오세요. "+
			"이미 실행된 것(running/done/exhausted/blocked/stopped)만 나열하며, 아직 실행되지 않은 open 은 포함하지 않습니다. 주의: 당신의 작업 경계는 여전히 당신이 받은 그 의도이며, 다른 work 를 보는 것은 관찰을 재사용하고 중복 작업을 피하기 위한 것일 뿐입니다.",
		obj(map[string]any{
			"q":     str("summary 키워드로 필터(선택)"),
			"limit": intp("반환 상한. 기본 50(선택)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// report_finding：规划态势研判时若自身已确证漏洞，可直接登记（与 worker 同工具）。
		t.addFinding(),
		// list_companies：查看企业列表 + scope + 资产数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把域名/IP/CIDR/ICP/关键词纳入某公司的资产范围（自动认领命中资产）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本任务测试范围(覆盖度分母)。
		t.addTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
	}
}
