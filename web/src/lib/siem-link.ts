// The SIEM overview's state in its address, so a view can be reloaded or
// shared: the connection, range, index and the open trace's conditions.

// Types only, so the node tests can load this file on its own.
import type { SiemRange, SiemTraceOrigin, SiemTraceRequest, SiemTraceStatus } from "@/lib/siem-api";

export interface SiemLink {
  source?: string;
  range?: SiemRange;
  index?: string;
  trace?: SiemTraceRequest; // present when a trace is open, even with no condition
}

const VALUE_KEYS = ["source_ip", "user_agent", "path"] as const;
const VALUE_MAX = 1024; // the server's limit on one exact value
// Records keyed by the API's types: the compiler checks they name every value.
const RANGE_MS: Record<SiemRange, number> = {
  "1h": 3_600_000,
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
  "30d": 30 * 86_400_000,
};
// The server takes a window that starts up to one bar before its range (the
// first bar is aligned to the viewer's clock); half a bar leaves room for
// the two clocks to differ.
const RANGE_SLACK_MS: Record<SiemRange, number> = {
  "1h": 30_000,
  "24h": 15 * 60_000,
  "7d": 90 * 60_000,
  "30d": 6 * 3_600_000,
};
const RANGES = (Object.keys(RANGE_MS) as SiemRange[]).sort((a, b) => RANGE_MS[a] - RANGE_MS[b]);
const STATUSES: Record<SiemTraceStatus, true> = { "4xx": true, "5xx": true, auth: true };
const ORIGINS: Record<SiemTraceOrigin, true> = { artex: true, unverified: true, other: true };

function known<T extends string>(set: Record<T, true> | Record<T, number>, value: string | null): value is T {
  return value !== null && Object.hasOwn(set, value);
}

function instant(value: string | null): string | undefined {
  if (!value) return undefined;
  const at = Date.parse(value);
  return Number.isNaN(at) ? undefined : new Date(at).toISOString();
}

// parseSiemLink reads what it can from a query string; anything malformed is
// left out rather than sent on.
export function parseSiemLink(search: string): SiemLink {
  const params = new URLSearchParams(search);
  const link: SiemLink = {};
  const source = params.get("source");
  if (source && /^\d{1,19}$/.test(source)) link.source = source;
  const range = params.get("range");
  if (known(RANGE_MS, range)) link.range = range;
  const index = params.get("index");
  if (index && index.length <= 255) link.index = index;
  if (params.get("trace") !== "1") return link;
  const trace: SiemTraceRequest = {};
  for (const key of VALUE_KEYS) {
    const value = params.get(key);
    if (value && value.length <= VALUE_MAX) trace[key] = value;
  }
  const status = params.get("status");
  if (known(STATUSES, status)) trace.status = status;
  const origin = params.get("origin");
  if (known(ORIGINS, origin)) trace.origin = origin;
  const from = instant(params.get("from"));
  const to = instant(params.get("to"));
  if (from) trace.from = from;
  if (to && (!from || Date.parse(to) > Date.parse(from))) trace.to = to;
  link.trace = trace;
  return link;
}

// siemLinkSearch is the query string for a state, without the leading "?".
export function siemLinkSearch(link: SiemLink): string {
  const params = new URLSearchParams();
  if (link.source) params.set("source", link.source);
  if (link.range) params.set("range", link.range);
  if (link.index) params.set("index", link.index);
  if (link.trace) {
    params.set("trace", "1");
    for (const key of [...VALUE_KEYS, "status", "origin", "from", "to"] as const) {
      const value = link.trace[key];
      if (value) params.set(key, value);
    }
  }
  return params.toString();
}

// rangeCovering keeps range when it still reaches back to from, else the
// shortest range that does; a link's window may have aged out of its range.
export function rangeCovering(range: SiemRange, from: string | undefined, now: number): SiemRange {
  if (!from) return range;
  const at = Date.parse(from);
  const fits = (r: SiemRange) => now - RANGE_MS[r] - RANGE_SLACK_MS[r] <= at;
  if (fits(range)) return range;
  return RANGES.find(fits) ?? "30d";
}

// pinnedTrace fixes a trace to the window it shows, so whoever opens a shared
// link reads the same requests rather than the last hour or day at that time.
export function pinnedTrace(query: SiemTraceRequest, start: string, end: string): SiemTraceRequest {
  return { ...query, from: query.from ?? start, to: query.to ?? end };
}
