// Pure helpers for the SIEM period report (server/siem_report.go).

// Types only, so the node tests can load this file on its own.
import type { SiemRange } from "@/lib/siem-api";

export const SIEM_REPORT_RANGES = ["24h", "7d", "30d"] as const satisfies readonly SiemRange[];
export type SiemReportRange = (typeof SIEM_REPORT_RANGES)[number];

const DAYS: Record<SiemReportRange, number> = { "24h": 1, "7d": 7, "30d": 30 };

const pad = (n: number) => String(n).padStart(2, "0");

// The viewer's calendar day, as a date input writes it.
export function dayOf(at: Date) {
  return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}`;
}

// A report opens on the range the screen shows; an hour is too short for one.
export function reportRange(range: SiemRange): SiemReportRange {
  return (SIEM_REPORT_RANGES as readonly string[]).includes(range) ? (range as SiemReportRange) : "7d";
}

// The period of a report whose last day is day: whole days for one that is
// over, and up to now (until left out) for today, or for no valid day.
export function reportPeriod(
  range: SiemReportRange,
  day: string,
  now: Date,
): { until?: string; first?: string; last?: string } {
  const parts = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!parts || day >= dayOf(now)) return {};
  const [year, month, date] = parts.slice(1).map(Number);
  return {
    until: new Date(year, month - 1, date + 1).toISOString(),
    first: dayOf(new Date(year, month - 1, date + 1 - DAYS[range])),
    last: day,
  };
}
