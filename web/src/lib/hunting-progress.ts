import type { HuntingRun } from "@/lib/hunting-api";

// Names and descriptions live in the messages (hunting.progress.phase.<id>).
export const HUNTING_PHASES = [
  { id: "research" },
  { id: "design" },
  { id: "investigation" },
  { id: "verification" },
] as const;

export type HuntingPhaseId = (typeof HUNTING_PHASES)[number]["id"];
export type HuntingPhaseStatus =
  | "idle"
  | "pending"
  | "running"
  | "completed"
  | "partial"
  | "insufficient_data"
  | "failed"
  | "cancelled"
  | "interrupted";

/** What to call a phase's state (messages: hunting.progress.state.<key>). Usually
 *  the state itself; a stopped phase can name its cause instead. */
export type HuntingPhaseStatusKey = HuntingPhaseStatus | "partial_verification" | "budget_exhausted" | "model_error";

export interface HuntingPhaseProgress {
  id: HuntingPhaseId;
  status: HuntingPhaseStatus;
  statusKey: HuntingPhaseStatusKey;
}

const PHASE_INDEX: Record<string, number> = {
  research: 0,
  researching: 0,
  design: 1,
  designing: 1,
  scenario: 1,
  investigation: 2,
  investigate: 2,
  investigating: 2,
  hunting: 2,
  verification: 3,
  verify: 3,
  verifying: 3,
};
const ACTIVE = new Set(["running", "researching", "designing", "investigating", "verifying"]);
const STOPPED: Record<string, HuntingPhaseStatus> = {
  failed: "failed",
  model_error: "failed",
  cancelled: "cancelled",
  interrupted: "interrupted",
  budget_exhausted: "interrupted",
};

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function phaseIndex(value: unknown): number {
  return typeof value === "string" && Object.hasOwn(PHASE_INDEX, value) ? PHASE_INDEX[value] : -1;
}

/** Progress is execution progress, never a claim that an intrusion succeeded. */
export function getHuntingProgress(run: HuntingRun | null): HuntingPhaseProgress[] {
  const states: HuntingPhaseStatus[] = HUNTING_PHASES.map(() => (run ? "pending" : "idle"));
  const labels: Partial<Record<number, HuntingPhaseStatusKey>> = {};
  if (run && run.status !== "queued") {
    // Live API events wrap the engine event in payload. Evidence collections are
    // stored directly, while exported results contain flat engine events.
    const events = [
      ...(run.result?.events ?? []).map((event) => ({ kind: event.kind, stage: event.stage })),
      ...(run.events ?? []).map((event) => ({ kind: event.kind, stage: record(event.payload)?.stage })),
    ];
    const completed = new Set<number>();
    let reached = -1;
    let partialVerification = false;
    let verificationStarted = false;
    for (const event of events) {
      if (event.kind === "partial_verification") {
        partialVerification = true;
        continue;
      }
      const phase = event.kind === "evidence_collection" ? 2 : phaseIndex(event.stage);
      if (phase >= 0) reached = Math.max(reached, phase);
      if (phase === 3 && event.kind === "started") verificationStarted = true;
      if (event.kind === "research_completed") {
        completed.add(0);
        reached = Math.max(reached, 0);
      }
      if (event.kind === "design_completed") {
        completed.add(1);
        reached = Math.max(reached, 1);
      }
    }

    const resultPhase = phaseIndex(run.result?.stage);
    const statusPhase = phaseIndex(run.status);
    let current = Math.max(reached, resultPhase, statusPhase);
    const stopStatus = Object.hasOwn(STOPPED, run.status) ? STOPPED[run.status] : undefined;
    if (stopStatus && partialVerification && !verificationStarted) {
      // A best-effort check of saved evidence after a failed investigation is
      // not the normal final phase and cannot make the hunt appear complete.
      current = Math.min(current, 2);
      labels[3] = "partial_verification";
    }
    if (current < 0 && ACTIVE.has(run.status)) current = 0;

    // Reaching a later normal phase proves that preceding phases passed their
    // validation. A nonempty result alone does not: failed validation preserves
    // partial research/design objects too.
    for (let index = 0; index < current; index++) states[index] = "completed";
    for (const index of completed) states[index] = "completed";

    if (current >= 0) {
      if (stopStatus && !completed.has(current)) {
        states[current] = stopStatus;
        if (run.status === "budget_exhausted") labels[current] = "budget_exhausted";
        if (run.status === "model_error") labels[current] = "model_error";
      } else if ((run.status === "insufficient_data" || run.status === "partial") && current === 3) {
        states[3] = run.status;
      } else if (run.status === "completed" && current === 3) {
        states[3] = "completed";
      } else if (ACTIVE.has(run.status) && !completed.has(current)) {
        states[current] = "running";
      }
    }
  }
  return HUNTING_PHASES.map((phase, index) => ({
    ...phase,
    status: states[index],
    statusKey: labels[index] ?? states[index],
  }));
}
