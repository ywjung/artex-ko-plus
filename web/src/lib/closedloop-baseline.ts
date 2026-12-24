import type { LoopRule } from "./closedloop-api";
import type { FindingDefense } from "./purple-api";

// The baseline rule a closed loop starts from, taken from what the defense tab of the
// finding already has: a plan written as an event filter, or the conditions behind the
// Sigma draft the plan was copied from. A rule the user wrote in another form cannot be
// translated, so there is none then.
export function baselineRule({ plan, scenario }: Pick<FindingDefense, "plan" | "scenario">): LoopRule | null {
  if (plan?.rule_format === "event_filter") {
    try {
      const rule = JSON.parse(plan.rule_text) as LoopRule;
      return rule.any ? rule : null;
    } catch {
      return null;
    }
  }
  if (scenario?.state !== "current") return null;
  const drafts = scenario.stages.map((stage) => stage.rule_draft).filter((draft) => draft.filter);
  const text = plan?.rule_text.trim();
  const draft = text ? drafts.find(({ query }) => query.trim() === text) : drafts[0];
  return draft?.filter ?? null;
}
