import type { DefenseExecution } from "./security-api";

// The server reads the logs of a finished run by itself this long after it ended
// (defenseCollectDelay in server/purple_execution_auto.go), and looks every 20 s.
const DELAY_MS = 3 * 60_000;
const GRACE_MS = 90_000;

/**
 * When the logs of a finished run are read by themselves: the time it is due, and whether
 * that passed without a verdict. Null for a run that has one, or that nobody reads.
 */
export function autoCollect(
  execution: Pick<DefenseExecution, "source_kind" | "assessments"> & {
    retest: Pick<DefenseExecution["retest"], "status" | "finished_at">;
  },
  now: number,
): { due: number; overdue: boolean } | null {
  const { status, finished_at } = execution.retest;
  if (execution.source_kind === "file" || execution.assessments.length || status !== "completed" || !finished_at) {
    return null;
  }
  const due = new Date(finished_at).getTime() + DELAY_MS;
  return { due, overdue: now > due + GRACE_MS };
}
