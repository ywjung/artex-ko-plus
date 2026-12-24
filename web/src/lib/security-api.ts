import { http } from "@/lib/api";
import type { DefensePlan, DefenseRegression } from "@/lib/purple-api";
import type { FindingRetest } from "@/lib/types";

export interface SecurityLogStream {
  index: string;
  sourcetype: string;
  kind: "audit" | "alert";
  label?: string;
  asset?: string;
  // OpenSearch alert streams only: a Security Analytics log type whose
  // detector findings are read as alerts about documents in `index`.
  findings?: string;
}

export type SecuritySourceType = "splunk" | "opensearch";

export interface SecuritySourceConfig {
  // Missing on connections saved before OpenSearch support: those are Splunk.
  type?: SecuritySourceType;
  base_url: string;
  streams?: SecurityLogStream[];
  // Kept for connections saved before multi-stream support.
  index?: string;
  audit_sourcetype?: string;
  alert_sourcetype?: string;
  correlation_field: string;
  action_field: string;
  tls_fingerprint: string;
  // OpenSearch only.
  timestamp_field?: string;
  sourcetype_field?: string;
  // The OpenSearch Dashboards address a browser opens, for the SIEM trace's
  // link to Discover; optional.
  dashboards_url?: string;
}

export function securitySourceType(config?: SecuritySourceConfig): SecuritySourceType {
  return config?.type === "opensearch" ? "opensearch" : "splunk";
}

// Judging a run needs its audit events and a place an alert would appear.
// Splunk connections always have both; an OpenSearch connection may have been
// saved for investigation with a single stream (mirrors the server).
export function supportsExecutionVerification(source: SecuritySource): boolean {
  if (securitySourceType(source.config) === "splunk") return true;
  const streams = source.config.streams ?? [];
  return streams.some((stream) => stream.kind === "audit") && streams.some((stream) => stream.kind === "alert");
}

/** Whether a run can be verified against this connection now. */
export function readyForVerification(source: SecuritySource): boolean {
  return source.enabled && source.credential_set && supportsExecutionVerification(source);
}

export interface SecuritySource {
  id: string;
  name: string;
  revision: number;
  config: SecuritySourceConfig;
  enabled: boolean;
  credential_set: boolean;
  updated_at: string;
}

export function securitySourceSourcetypes(source?: SecuritySource): string[] {
  const config = source?.config;
  const values = config?.streams?.length
    ? config.streams.map((stream) => stream.sourcetype)
    : [config?.audit_sourcetype, config?.alert_sourcetype];
  return [...new Set(values.filter((value): value is string => Boolean(value)))];
}

// The investigation scope names streams by sourcetype, so a prefilled list drops
// every stream saved without one (an OpenSearch stream that reads detector
// findings, for instance). An empty scope queries all saved streams.
export function securitySourceDefaultScope(source?: SecuritySource): string[] {
  return source?.config?.streams?.some((stream) => !stream.sourcetype) ? [] : securitySourceSourcetypes(source);
}

export interface SecuritySourceInput {
  name: string;
  config: SecuritySourceConfig;
  enabled: boolean;
  expected_revision: number;
  username?: string;
  password?: string;
  token?: string;
}

export interface SecurityStreamTest {
  ok: boolean;
  detail: string;
  index: string;
  sourcetype: string;
  kind: "audit" | "alert";
  searchable: boolean;
  has_recent_events: boolean;
}

export interface DefenseFileConfig {
  label: string;
  timestamp_field: string;
  correlation_field: string;
  action_field: string;
  event_id_field: string;
}

export interface DefenseDiagnostic {
  code: string;
  certainty: "observed" | "hypothesis";
  message: string;
  recommendation: string;
  event_ids?: string[];
  file_name?: string;
  line?: number;
}

export interface DefenseFileUpload {
  audit_file: { name: string; content: string };
  alert_file?: { name: string; content: string };
  no_alerts: boolean;
  coverage_start: string;
  coverage_end: string;
  coverage_complete: boolean;
}

export interface DefenseUploadEvidence {
  config: DefenseFileConfig;
  files: { kind: "audit" | "alert"; name: string; sha256: string; bytes: number; rows: number; content?: string }[];
  coverage_complete: boolean;
  no_alerts: boolean;
  stats: {
    total_rows: number;
    matched: number;
    unrelated: number;
    outside_window: number;
    invalid_events: number;
    duplicate_events: number;
    truncated: number;
  };
}

export interface FileSourceSnapshot {
  kind: "file";
  name: string;
  config: DefenseFileConfig;
  revision: number;
}

export interface DefenseAssessment {
  id: string;
  execution_id: string;
  detection: "detected" | "missed" | "inconclusive";
  prevention: "blocked" | "not_blocked" | "inconclusive";
  reasons: string[];
  recommendations: string[];
  created_at: string;
  event_count: number;
  audit_count: number;
  alert_count: number;
  evidence_truncated: boolean;
  diagnostics?: DefenseDiagnostic[];
  evidence: {
    events: {
      id: string;
      kind: "audit" | "alert";
      correlation_id: string;
      occurred_at: string;
      action: "blocked" | "allowed" | "unknown";
      raw: Record<string, unknown> | null;
      file_name?: string;
      line?: number;
    }[];
    complete: boolean;
    collected_at: string;
    window_start: string;
    window_end: string;
    warnings: string[];
    upload?: DefenseUploadEvidence;
    diagnostics?: DefenseDiagnostic[];
  };
}

export interface DefenseExecution {
  id: string;
  finding_id: string;
  source_id: string;
  retest_id: number;
  correlation_id: string;
  source_revision: number;
  source_kind?: "file" | "splunk";
  source_snapshot: SecuritySource | FileSourceSnapshot;
  plan_snapshot: DefensePlan;
  evidence_version: number;
  source_fingerprint: string;
  baseline_id?: string;
  remediation_note: string;
  notes?: string;
  created_at: string;
  retest: FindingRetest;
  assessments: DefenseAssessment[];
  assessments_truncated: boolean;
  state: "current" | "stale";
  regression?: DefenseRegression;
  // When the server reads the logs by itself; absent once the verdict is final
  collection?: {
    state: "waiting" | "retrying" | "stopped" | "expired";
    next: string;
    tries: number;
    error: string;
    provisional: boolean;
  };
}

export interface DefenseExecutionInput {
  source_id: string;
  source_kind: "file" | "splunk";
  file_config?: DefenseFileConfig;
  plan_revision: number;
  expected_evidence_version: number;
  expected_source_fingerprint: string;
  baseline_id?: string;
  remediation_note: string;
  notes: string;
}

export interface DefenseComparison {
  baseline: DefenseExecution;
  current: DefenseExecution;
  comparable: boolean;
  reasons: string[];
}

const executionPath = (id: string) => `/exploration/findings/${encodeURIComponent(id)}/defense/executions`;

export const securityApi = {
  sources: () => http<{ sources: SecuritySource[] }>("/purple/sources"),
  indexes: (id: string) => http<{ indexes: string[] }>(`/purple/sources/${encodeURIComponent(id)}/indexes`),
  testStream: (id: string, streamIndex: number) =>
    http<SecurityStreamTest>(`/purple/sources/${encodeURIComponent(id)}/streams/${streamIndex}/test`, {
      method: "POST",
    }),
  saveSource: (id: string | null, input: SecuritySourceInput) =>
    http<SecuritySource>(id ? `/purple/sources/${encodeURIComponent(id)}` : "/purple/sources", {
      method: id ? "PUT" : "POST",
      body: JSON.stringify(input),
    }),
  testSource: (id: string) =>
    http<{ ok: boolean; detail: string }>(`/purple/sources/${encodeURIComponent(id)}/test`, { method: "POST" }),
  deleteSource: (id: string, expectedRevision: number) =>
    http<{ deleted: string }>(`/purple/sources/${encodeURIComponent(id)}`, {
      method: "DELETE",
      body: JSON.stringify({ expected_revision: expectedRevision }),
    }),
  executions: (id: string) => http<{ executions: DefenseExecution[] }>(executionPath(id)),
  startExecution: (id: string, input: DefenseExecutionInput) =>
    http<{ execution: DefenseExecution; retest: FindingRetest; created: boolean }>(executionPath(id), {
      method: "POST",
      body: JSON.stringify(input),
    }),
  collect: (id: string, executionId: string) =>
    http<DefenseAssessment>(`${executionPath(id)}/${encodeURIComponent(executionId)}/collect`, { method: "POST" }),
  upload: (id: string, executionId: string, input: DefenseFileUpload) =>
    http<DefenseAssessment>(`${executionPath(id)}/${encodeURIComponent(executionId)}/upload`, {
      method: "POST",
      body: JSON.stringify(input),
    }),
  exportExecution: (id: string, executionId: string) =>
    http<Blob>(`${executionPath(id)}/${encodeURIComponent(executionId)}/export`, undefined, "blob"),
  compare: (id: string, baselineId: string, currentId: string) =>
    http<DefenseComparison>(
      `${executionPath(id)}/compare?baseline_id=${encodeURIComponent(baselineId)}&current_id=${encodeURIComponent(currentId)}`,
    ),
};

export function downloadSecurityJSON(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
