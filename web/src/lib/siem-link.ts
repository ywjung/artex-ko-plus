// The SIEM overview's state in its address, so a view can be reloaded or
// shared: the connection, range, index and the open trace's conditions.

// Types only, so the node tests can load this file on its own.
import type {
  SiemRange,
  SiemSpan,
  SiemTraceOrigin,
  SiemTraceRequest,
  SiemTraceStatus,
  SiemWindow,
} from "@/lib/siem-api";

export interface SiemLink {
  source?: string;
  range?: SiemRange;
  custom?: SiemWindow; // a directly-chosen window (range=custom); excludes range
  badPeriod?: true; // the address named a period that cannot be used
  index?: string;
  trace?: SiemTraceRequest; // present when a trace is open, even with no condition
  report?: string; // a kept report to show, from its notice; not part of the view
}

// The longest window the overview reads, matching the server (overviewMaxSpan).
const CUSTOM_MAX_MS = 31 * 86_400_000;

const VALUE_KEYS = ["source_ip", "user_agent", "user", "path", "rule"] as const;
const VALUE_MAX = 1024; // the server's limit on one exact value
// Records keyed by the API's types: the compiler checks they name every value.
const RANGE_MS: Record<SiemRange, number> = {
  "1h": 3_600_000,
  "24h": 86_400_000,
  "7d": 7 * 86_400_000,
  "30d": 30 * 86_400_000,
};
// The server reads a window as given when it starts up to one bar before its
// range, so a link opened a little after it was copied keeps its range; half
// a bar leaves room for the two clocks to differ.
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
// left out rather than sent on. A period left out changes every number on the
// screen, so that one is told (badPeriod).
export function parseSiemLink(search: string): SiemLink {
  const params = new URLSearchParams(search);
  const link: SiemLink = {};
  const source = params.get("source");
  if (source && /^\d{1,19}$/.test(source)) link.source = source;
  const range = params.get("range");
  if (range === "custom") {
    const start = instant(params.get("start"));
    const end = instant(params.get("end"));
    if (start && end && Date.parse(end) > Date.parse(start) && Date.parse(end) - Date.parse(start) <= CUSTOM_MAX_MS) {
      link.custom = { start, end };
    } else link.badPeriod = true;
  } else if (known(RANGE_MS, range)) {
    link.range = range;
  } else if (range !== null) link.badPeriod = true;
  const index = params.get("index");
  if (index && index.length <= 255) link.index = index;
  const report = params.get("report");
  if (report && /^\d{1,15}$/.test(report)) link.report = report;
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
  if (link.custom) {
    params.set("range", "custom");
    params.set("start", link.custom.start);
    params.set("end", link.custom.end);
  } else if (link.range) {
    params.set("range", link.range);
  }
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

// traceSpan is the period to ask a trace in, one that holds its window. A
// preset one the window has aged out of becomes a longer one. What an incident
// points to may lie after the end of a directly-chosen one: a sign-in is looked
// for up to an hour past the last detection. The trace then asks for its own
// window, and for an hour of the requests after a sign-in, which has no end.
export function traceSpan(span: SiemSpan, query: SiemTraceRequest, now: number): SiemSpan {
  if (typeof span === "string") return rangeCovering(span, query.from, now);
  if (!query.from) return span;
  const to = Math.min(query.to ? Date.parse(query.to) : Date.parse(query.from) + RANGE_MS["1h"], now);
  return to > Date.parse(span.end) ? { start: query.from, end: new Date(to).toISOString() } : span;
}

// pinnedTrace fixes a trace to the window the server read (start and end of
// the trace it returned), so whoever opens a shared link or an export reads
// the same requests rather than the last hour or day at that time.
export function pinnedTrace(query: SiemTraceRequest, start: string, end: string): SiemTraceRequest {
  return { ...query, from: start, to: end };
}

// barWindow is the window behind a chart bar, cut to the period the chart
// counted (start to end): the first bar begins on the viewer's clock
// boundary before the period, and the last is still filling. The trace then
// finds exactly the requests the bar counted.
export function barWindow(time: string, stepMs: number, start: string, end: string): { from: string; to: string } {
  const at = Date.parse(time);
  const from = Math.max(at, Date.parse(start));
  const to = Math.min(at + stepMs, Date.parse(end));
  return { from: new Date(from).toISOString(), to: new Date(to).toISOString() };
}

export const HUNT_TERM_MAX = 200; // a hunt's question, in characters (see the hunting page)

// huntLink opens the hunting form filled from the SIEM: its connection, the
// question, the asset, a path and a window, since a hunt is scoped by those
// only. Nothing starts until the scope is confirmed on the hunting page.
export function huntLink(hunt: {
  source: string;
  term: string;
  researchTerm?: string; // the attack's published name (hunt-topics.ts)
  start: number;
  end: number;
  target?: string;
  path?: string;
}): string {
  const chars = Array.from(hunt.term);
  const params = new URLSearchParams({
    from: "siem",
    source: hunt.source,
    term: chars.length > HUNT_TERM_MAX ? `${chars.slice(0, HUNT_TERM_MAX - 1).join("")}…` : hunt.term,
    start: new Date(hunt.start).toISOString(),
    end: new Date(hunt.end).toISOString(),
  });
  if (hunt.researchTerm) params.set("research_term", hunt.researchTerm);
  if (hunt.target) params.set("target", hunt.target);
  if (hunt.path) params.set("path", hunt.path);
  return `/defensive/hunting?${params}`;
}
