import type { Severity } from "./types";

// Deadlines of findings, the end of an accepted risk, and how a CVSS score is rated.
// The dates and scores come from the server (db/finding_triage.go, db/finding_cvss.go).

const DAY = 86_400_000;

/** The last moment of a day the user picked in a date field ("2026-12-31"), as the server takes it. */
export function endOfDay(day: string): string | undefined {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!m) return undefined;
  const at = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
  return at.getDate() === Number(m[3]) ? at.toISOString() : undefined;
}

/** A day as a date field shows it, in the user's zone. */
export function dayOf(at: string | Date): string {
  const date = new Date(at);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
}

export function dayAfter(days: number, from = new Date()): string {
  return dayOf(new Date(from.getFullYear(), from.getMonth(), from.getDate() + days));
}

/** Whole days until a moment by the calendar: 0 today, negative once the day is over. */
export function daysLeft(at: string, now = new Date()): number {
  const midnight = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  return Math.round((midnight(new Date(at)) - midnight(now)) / DAY);
}

export interface DueState {
  state: "overdue" | "soon" | "later"; // soon: within a week, as FindingDueSoon counts it
  days: number; // left, or since
}

export function dueState(at: string, now = new Date()): DueState {
  const left = new Date(at).getTime() - now.getTime();
  if (left < 0) return { state: "overdue", days: Math.max(0, -daysLeft(at, now)) };
  return { state: left <= 7 * DAY ? "soon" : "later", days: daysLeft(at, now) };
}

/** The rating of a CVSS 3.1 score in the levels findings have; undefined for 0. */
export function cvssRating(score: number): Severity | undefined {
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return score > 0 ? "low" : undefined;
}
