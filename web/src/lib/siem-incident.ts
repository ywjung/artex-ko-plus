// Pure helpers for the SIEM overview's incidents
// (securitysource/opensearch_incident.go).

// Types only, so the node tests can load this file on its own.
import type {
  SiemIncident,
  SiemIncidentRequest,
  SiemIncidentSaved,
  SiemTriageStatus,
  SiemVerdict,
} from "@/lib/siem-api";
import type { TriageFilter } from "@/lib/siem-triage";

export function incidentShown(incident: SiemIncident, filter: TriageFilter) {
  if (filter === "all") return true;
  return (incident.state === "closed") === (filter === "done");
}

export function incidentCounts(incidents: readonly SiemIncident[]): Record<TriageFilter, number> {
  const done = incidents.filter((i) => i.state === "closed").length;
  return { todo: incidents.length - done, done, all: incidents.length };
}

export function incidentKey(incident: { source_ip: string; start: string }) {
  return `${incident.source_ip}\u0000${incident.start}`;
}

// A save covers every detection the screen shows for the incident.
export function incidentRequest(
  incident: SiemIncident,
  status: SiemTriageStatus,
  verdict: SiemVerdict | "",
  note: string,
): SiemIncidentRequest {
  return {
    source_ip: incident.source_ip,
    start: incident.start,
    end: incident.end,
    rules: incident.rules.map((r) => ({ rule: r.rule, last: r.last })),
    status,
    verdict: status === "closed" ? verdict : "",
    note: note.trim(),
  };
}

const STATE = { open: "new", in_progress: "in_progress", closed: "closed" } as const;

// The incidents with one's saved review applied, until the view is reloaded.
export function applyIncident(incidents: readonly SiemIncident[], key: string, saved: SiemIncidentSaved) {
  const { source_id: _id, source_ip: _ip, history, handling, ...review } = saved;
  return incidents.map((i) =>
    incidentKey(i) === key
      ? { ...i, review, state: STATE[saved.status], new: 0, by_groups: false, history, handling }
      : i,
  );
}

// How an incident that ended within an hour of the period's end may go on:
// "ongoing" when that was in the last hour, "after" the period when it is past.
export function incidentTail(incident: SiemIncident, now: number): "ongoing" | "after" | "" {
  if (!incident.ongoing) return "";
  return now - Date.parse(incident.end) < 3_600_000 ? "ongoing" : "after";
}

// Its requests' window for a trace or a hunt: the end is left out of a
// window, so it reaches a second past the last detection.
export function incidentWindow(incident: SiemIncident) {
  return { from: incident.start, to: new Date(Date.parse(incident.end) + 1000).toISOString() };
}

// Where a span falls in the incident, in percent: at least a sliver wide, and
// inside it.
export function incidentBar(incident: SiemIncident, from: string, to: string, sliver = 1.5) {
  const start = Date.parse(incident.start);
  const span = Date.parse(incident.end) - start;
  if (span <= 0) return { left: 0, width: 100 };
  const width = Math.max(((Date.parse(to) - Date.parse(from)) / span) * 100, sliver);
  return { left: Math.min(((Date.parse(from) - start) / span) * 100, 100 - width), width };
}

// How long a span took, for the reader: minutes, hours from 90 minutes, or
// days from 48 hours.
export function spanParts(from: string, to: string): { unit: "under" | "minutes" | "hours" | "days"; n: number } {
  const minutes = (Date.parse(to) - Date.parse(from)) / 60_000;
  if (minutes < 1) return { unit: "under", n: 1 };
  if (minutes < 90) return { unit: "minutes", n: Math.round(minutes) };
  if (minutes < 48 * 60) return { unit: "hours", n: Math.round(minutes / 6) / 10 };
  return { unit: "days", n: Math.round(minutes / 144) / 10 };
}
