import type { LogLine } from "./types";

// How many lines the log screen keeps: the live tail and older lines loaded by hand share it.
export const LOG_LINES_MAX = 5000;

const sameText = (a: LogLine, b: LogLine) =>
  a.ts === b.ts && a.tag === b.tag && a.level === b.level && a.text === b.text;

// isSameLine tells whether a line from the stream is one already on screen. The stream sends
// lines again each time it reconnects. A line's number (seq) is counted from the server's start,
// so after a restart the same number means another line; its database id never changes, but a
// line gets one only once it is stored, after it was first sent.
function isSameLine(shown: LogLine, next: LogLine): boolean {
  if (shown.db_id && next.db_id) return shown.db_id === next.db_id;
  if (shown.db_id || next.db_id) return sameText(shown, next); // stored since it was sent
  return shown.seq === next.seq && sameText(shown, next);
}

// mergeLogLine adds a line from the live stream to those on screen, unless it is there already.
export function mergeLogLine(shown: LogLine[], next: LogLine): LogLine[] {
  if (shown.some((line) => isSameLine(line, next))) return shown;
  return [...shown, next].slice(-LOG_LINES_MAX);
}
