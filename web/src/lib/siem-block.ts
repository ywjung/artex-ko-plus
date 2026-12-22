import type { SiemPracticeBlock } from "./siem-api.ts";

// What is known of a block at the practice proxy:
//   pending  approved, the proxy has not taken it up yet
//   unknown  the proxy cannot be asked
//   dropped  the proxy took it up once but does not enforce it now
//   applied  the proxy enforces it; the logs were not read
//   quiet    enforced, and the address has sent nothing since
//   held     enforced, and every request since was blocked
//   passed   enforced, yet some requests since were not blocked
export type PracticeBlockStatus = "pending" | "unknown" | "dropped" | "applied" | "quiet" | "held" | "passed";

export function practiceBlockStatus(block: SiemPracticeBlock, proxyReachable: boolean): PracticeBlockStatus {
  if (!block.applied) {
    if (!proxyReachable) return "unknown";
    return block.applied_at ? "dropped" : "pending";
  }
  const effect = block.effect;
  if (!effect) return "applied";
  if (effect.passed > 0) return "passed";
  return effect.blocked > 0 ? "held" : "quiet";
}

// The block in force on an address, if any.
export function practiceBlockFor(blocks: readonly SiemPracticeBlock[], ip: string): SiemPracticeBlock | undefined {
  return blocks.find((b) => b.ip === ip);
}
