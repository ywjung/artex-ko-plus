// The SIEM overview's triage queue: which groups a filter shows, and a
// group's state once a review is saved for it.

// Types only, so the node tests can load this file on its own.
import type {
  SiemDetectionGroup,
  SiemTriageRequest,
  SiemTriageSaved,
  SiemTriageState,
  SiemTriageStatus,
  SiemVerdict,
} from "@/lib/siem-api";

export const TRIAGE_FILTERS = ["todo", "done", "all"] as const;
export type TriageFilter = (typeof TRIAGE_FILTERS)[number];

// To do: what nobody closed, or what the rule matched again after a close.
const TODO: readonly SiemTriageState[] = ["new", "reopened", "in_progress"];

export function triageShown(group: SiemDetectionGroup, filter: TriageFilter) {
  if (filter === "all") return true;
  return TODO.includes(group.state) === (filter === "todo");
}

export function triageCounts(groups: readonly SiemDetectionGroup[]): Record<TriageFilter, number> {
  const todo = groups.filter((g) => triageShown(g, "todo")).length;
  return { todo, done: groups.length - todo, all: groups.length };
}

export function triageKey(group: { rule: string; source_ip: string }) {
  return `${group.rule}\u0000${group.source_ip}`;
}

// A save covers every match the screen shows for each group.
export function triageRequest(
  groups: readonly SiemDetectionGroup[],
  status: SiemTriageStatus,
  verdict: SiemVerdict | "",
  note: string,
): SiemTriageRequest {
  return {
    groups: groups.map((g) => ({ rule: g.rule, source_ip: g.source_ip, reviewed_through: g.last })),
    status,
    verdict: status === "closed" ? verdict : "",
    note: note.trim(),
  };
}

const STATE: Record<SiemTriageStatus, SiemTriageState> = { open: "new", in_progress: "in_progress", closed: "closed" };

// The groups with the saved reviews applied: each covered its group's last
// match, so nothing in it is new.
export function applySaved(groups: readonly SiemDetectionGroup[], saved: readonly SiemTriageSaved[]) {
  const byKey = new Map(saved.map((s) => [triageKey(s), s]));
  return groups.map((g) => {
    const s = byKey.get(triageKey(g));
    if (!s) return g;
    const { source_id: _id, rule: _rule, source_ip: _ip, ...triage } = s;
    return { ...g, triage, state: STATE[s.status], new: 0 };
  });
}

// "real attack 2 · false positive 1", in the verdicts' order.
export function verdictSummary(
  verdicts: Partial<Record<SiemVerdict, number>> | undefined,
  label: (v: SiemVerdict) => string,
  order: readonly SiemVerdict[],
) {
  return order
    .filter((v) => (verdicts?.[v] ?? 0) > 0)
    .map((v) => `${label(v)} ${verdicts?.[v]}`)
    .join(" · ");
}
