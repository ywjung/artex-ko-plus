// Pure helpers for the SIEM period report (server/siem_report.go).

// Types only, so the node tests can load this file on its own.
import type { SiemKeptReport, SiemRange, SiemReportSchedule, SiemWindow } from "@/lib/siem-api";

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

// Whether a report holds all there is by now of a period chosen directly.
export function reportHolds(range: SiemReportRange, day: string, window: SiemWindow, now: Date): boolean {
  const { until } = reportPeriod(range, day, now);
  const end = until ? new Date(until) : now;
  const from = new Date(end);
  from.setDate(from.getDate() - DAYS[range]);
  return from.getTime() <= Date.parse(window.start) && end.getTime() >= Math.min(Date.parse(window.end), now.getTime());
}

// The shortest report that holds a period chosen directly, up to its last day. When none
// does, it is the longest.
export function reportCovering(window: SiemWindow, now: Date): { range: SiemReportRange; day: string } {
  const end = Math.min(Date.parse(window.end), now.getTime());
  const day = dayOf(new Date(end - 1)); // one that ends at midnight ends with the day before
  return { range: SIEM_REPORT_RANGES.find((range) => reportHolds(range, day, window, now)) ?? "30d", day };
}

// A kept report's first and last day, in the time zone it was made for.
export function keptPeriod(report: Pick<SiemKeptReport, "start" | "end" | "tz">) {
  const day = (at: number) => new Date(at + report.tz * 60_000).toISOString().slice(0, 10);
  return { first: day(Date.parse(report.start)), last: day(Date.parse(report.end) - 1000) };
}

// The next report's time, or "now" while one is being made; undefined when
// none is made on its own.
export function nextReport(schedule: SiemReportSchedule, now: number): Date | "now" | undefined {
  const times = [schedule.next_weekly, schedule.next_monthly].flatMap((at) => (at ? [Date.parse(at)] : []));
  if (times.length === 0) return undefined;
  const next = Math.min(...times);
  return next <= now ? "now" : new Date(next);
}
