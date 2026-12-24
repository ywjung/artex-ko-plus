import type { FindingStatus, Severity } from "./types";

// The findings list opened from elsewhere, such as a count on the overview: the address
// says which findings to show, and the filters the user saved stay as they were.

export interface FindingFilters {
  severity: "all" | Severity;
  status: "all" | "open" | FindingStatus; // open: still to be handled
  vulnclass: string;
  confidence: "all" | "observed" | "inferred" | "unproven"; // unproven: anything but observed
  retestFlag: "all" | "recurred" | "conflict";
  due: "all" | "overdue" | "soon"; // open ones past their deadline, or a week from it
  cwe: string;
  task: string;
}

export const NO_FILTERS: FindingFilters = {
  severity: "all",
  status: "all",
  vulnclass: "all",
  confidence: "all",
  retestFlag: "all",
  due: "all",
  cwe: "all",
  task: "all",
};

const ALLOWED: { [K in keyof FindingFilters]?: readonly string[] } = {
  severity: ["critical", "high", "medium", "low"],
  status: [
    "open",
    "pending",
    "in_progress",
    "confirmed",
    "resolved",
    "fixed",
    "false_positive",
    "ignored",
    "duplicate",
    "risk_accepted",
  ],
  confidence: ["observed", "inferred", "unproven"],
  retestFlag: ["recurred", "conflict"],
  due: ["overdue", "soon"],
};

// How the user left the list, kept in the browser. The view is flat (one table), grouped
// (by task) or asset (next to the asset tree).
export const FINDING_VIEWS = ["flat", "grouped", "asset"] as const;
export type FindingView = (typeof FINDING_VIEWS)[number];
// priority: what to handle first (findingOrder in db/finding_triage.go).
export const FINDING_SORTS = ["priority", "severity", "due", "time"] as const;
export type FindingSort = (typeof FINDING_SORTS)[number];

export interface FindingPreferences {
  filters: FindingFilters;
  view: FindingView;
  sort: FindingSort;
}

/** What was saved, with the defaults for whatever is missing or no longer known. */
export function readPreferences(raw: string | null): FindingPreferences {
  let saved: Record<string, unknown> = {};
  try {
    saved = Object(JSON.parse(raw ?? "{}"));
  } catch {
    // Not ours: the defaults.
  }
  const texts = Object.entries(saved).filter((entry): entry is [string, string] => typeof entry[1] === "string");
  return {
    filters: linkedFilters(new URLSearchParams(texts).toString()) ?? NO_FILTERS,
    view: FINDING_VIEWS.find((view) => view === saved.view) ?? "flat",
    sort: FINDING_SORTS.find((sort) => sort === saved.sort) ?? "severity",
  };
}

export function writePreferences({ filters, view, sort }: FindingPreferences): string {
  return JSON.stringify({ ...filters, view, sort });
}

export function findingsHref(filters: Partial<FindingFilters>): string {
  return `/function/findings/?${new URLSearchParams(filters as Record<string, string>)}`;
}

/** The filters an address names, over none at all; null when it names none. */
export function linkedFilters(search: string): FindingFilters | null {
  const params = new URLSearchParams(search);
  const out: Record<string, string> = {};
  for (const key of Object.keys(NO_FILTERS) as (keyof FindingFilters)[]) {
    const value = params.get(key);
    const allowed = ALLOWED[key];
    if (value && (!allowed || allowed.includes(value))) out[key] = value;
  }
  return Object.keys(out).length ? ({ ...NO_FILTERS, ...out } as FindingFilters) : null;
}
