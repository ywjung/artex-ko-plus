// How often a screen loads itself again, in seconds; 0 is never.
export const REFRESH_SECONDS = [0, 30, 60, 300] as const;
export type RefreshSeconds = (typeof REFRESH_SECONDS)[number];

export const REFRESH_DEFAULT: RefreshSeconds = 60;

// parseRefresh reads a saved choice.
export function parseRefresh(saved: string | null): RefreshSeconds {
  return REFRESH_SECONDS.find((seconds) => String(seconds) === saved) ?? REFRESH_DEFAULT;
}

const SLOWEST = 300;

// refreshDelay is the wait before the next load, in milliseconds. It doubles
// with each load that failed in a row, up to five minutes, so a server that is
// down or refuses the account is not asked at full pace.
export function refreshDelay(every: RefreshSeconds, failures: number): number {
  return Math.max(every, Math.min(every * 2 ** failures, SLOWEST)) * 1000;
}
