import { http } from "@/lib/api";

// In-app SIEM overview of one OpenSearch log connection (read-only
// aggregations; see securitysource/opensearch_overview.go).

export const SIEM_RANGES = ["1h", "24h", "7d", "30d"] as const;
export type SiemRange = (typeof SIEM_RANGES)[number];

export interface SiemTerm {
  key: string;
  count: number;
}

export interface SiemBucket {
  time: string;
  total: number;
  client_errors?: number;
  server_errors?: number;
  levels?: Record<string, number>;
}

export interface SiemRun {
  id: string;
  events: number;
  first: string;
  last: string;
  actions: SiemTerm[];
}

export interface SiemEvent {
  time: string;
  index: string;
  method?: string;
  path?: string;
  status?: string;
  source_ip?: string;
  user_agent?: string;
  action?: string;
  run?: string;
}

// Field names each panel read; an empty name means the indexes have no
// aggregatable field of that kind and the panel stays empty.
export interface SiemFields {
  timestamp: string;
  dataset: string;
  path: string;
  method: string;
  status: string;
  source_ip: string;
  user_agent: string;
  action: string;
  run: string;
}

// A null count means its field is missing, which is not zero.
export interface SiemLogs {
  streams: string[];
  total: number;
  sources: number | null;
  client_errors: number | null;
  server_errors: number | null;
  auth_failures: number | null;
  runs: number | null;
  timeline: SiemBucket[];
  status: SiemTerm[];
  methods: SiemTerm[];
  paths: SiemTerm[];
  top_sources: SiemTerm[];
  user_agents: SiemTerm[];
  actions: SiemTerm[];
  auth_sources: SiemTerm[];
  run_list: SiemRun[];
  recent: SiemEvent[];
  // Signals found, and the checks the fields allowed: a check missing here
  // was skipped, which is not the same as finding nothing.
  anomalies: SiemAnomaly[];
  anomaly_checks: SiemAnomalyKind[];
}

export const SIEM_ANOMALY_KINDS = [
  "request_spike",
  "error_spike",
  "auth_failures",
  "path_scan",
  "attack_tool",
] as const;
export type SiemAnomalyKind = (typeof SIEM_ANOMALY_KINDS)[number];

export interface SiemAnomaly {
  kind: SiemAnomalyKind;
  severity: "high" | "medium";
  time?: string; // spikes: start of the bucket
  subject?: string; // a source IP or user agent
  count: number;
  baseline?: number; // spikes: median of buckets with traffic
  paths?: number;
  ratio?: number;
  sources?: SiemTerm[];
}

export interface SiemAlerts {
  streams: string[];
  total: number;
  timeline: SiemBucket[];
}

export interface SiemRule {
  name: string;
  level: string;
  count: number;
}

export interface SiemFinding {
  time: string;
  rule: string;
  level: string;
  index: string;
  source_ip?: string;
  path?: string;
  run?: string;
}

export interface SiemDetections {
  streams: string[];
  total: number;
  truncated: boolean;
  missing: number;
  timeline: SiemBucket[];
  rules: SiemRule[];
  levels: SiemTerm[];
  tactics: SiemTerm[];
  techniques: SiemTerm[];
  sources: SiemTerm[];
  recent: SiemFinding[];
}

export interface SiemOverview {
  range: SiemRange;
  start: string;
  end: string;
  interval: string;
  indexes: string[];
  index?: string;
  fields: SiemFields;
  logs: SiemLogs | null;
  alerts: SiemAlerts | null;
  detections: SiemDetections | null;
  approximate: boolean;
  warnings: string[];
}

export const siemApi = {
  overview: (sourceId: string, range: SiemRange, index: string) => {
    const query = new URLSearchParams({ range, tz: String(-new Date().getTimezoneOffset()) });
    if (index) query.set("index", index);
    return http<SiemOverview>(`/purple/sources/${encodeURIComponent(sourceId)}/overview?${query}`);
  },
};
