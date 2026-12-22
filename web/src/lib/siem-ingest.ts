// Pure helpers for the SIEM screen's ingestion card (no React, so node --test
// can load them).

import type { SiemIngest } from "./siem-api";

export type ElapsedUnit = "minutes" | "hours" | "days";

// How long ago, in the largest unit that keeps it readable: minutes under an
// hour, hours under two days, then days. A time ahead of now is 0 minutes.
export function elapsed(fromMs: number, nowMs: number): { unit: ElapsedUnit; n: number } {
  const minutes = Math.max(0, Math.floor((nowMs - fromMs) / 60_000));
  if (minutes < 60) return { unit: "minutes", n: minutes };
  const hours = Math.floor(minutes / 60);
  if (hours < 48) return { unit: "hours", n: hours };
  return { unit: "days", n: Math.floor(hours / 24) };
}

// The streams that need someone: stopped ones, and those that could not be read.
export function ingestProblems(streams: SiemIngest[]) {
  return {
    stopped: streams.filter((s) => s.status === "stopped").length,
    failed: streams.filter((s) => s.status === "error").length,
  };
}

export function ingestName(s: SiemIngest) {
  return s.label ? s.label : s.stream;
}
