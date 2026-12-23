// What an agent is told when a rule blocks its call (systemBlockMessage in guard/guard.go).
// The notice is stored as it was sent: the rules in detections/ know this app by its
// marker, and the agents were tested with this wording. Only the screens translate it.
const NOTICE = /(?:Blocked by hook: )?【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：([\s\S]*?)。此操作被禁止。/g;

export type BlockReason = "cancelled" | "notApproved" | "model" | "rule";

const FIXED: Record<string, BlockReason> = {
  "工作已取消，平台安全管控阻止执行": "cancelled",
  "人工审批未通过（用户拒绝或审批超时）": "notApproved",
};

/** Replaces each notice in text by what format makes of its reason. */
export function translateBlockNotices(text: string, format: (kind: BlockReason, reason: string) => string): string {
  return text.replace(NOTICE, (_, reason: string) => {
    if (FIXED[reason]) return format(FIXED[reason], "");
    return reason.startsWith("[模型]") ? format("model", reason.slice("[模型]".length).trim()) : format("rule", reason);
  });
}
