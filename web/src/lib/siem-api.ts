import { http } from "@/lib/api";
import type { SiemReportRange } from "@/lib/siem-report";
import type { Severity } from "@/lib/types";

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
  retro?: number; // of the detections, found by checking the stored logs again
}

// Whose request it was, by its verification ID: "artex" when ARTEX issued the
// ID and sent the request inside that run, "unverified" for any other ID.
// Absent when the request carries none or the connection's requests are not
// told apart (see securitysource/opensearch_artex.go).
export type SiemOrigin = "artex" | "unverified";

export interface SiemRun {
  id: string;
  events: number;
  first: string;
  last: string;
  actions: SiemTerm[];
  origin?: SiemOrigin;
}

export interface SiemEvent {
  time: string;
  index: string;
  method?: string;
  path?: string;
  query?: string;
  status?: string;
  source_ip?: string;
  user_agent?: string;
  user?: string; // the account it signed in as, or tried to
  action?: string;
  run?: string;
  origin?: SiemOrigin;
}

// Field names each panel read; an empty name means the indexes have no
// aggregatable field of that kind and the panel stays empty.
export interface SiemFields {
  timestamp: string;
  dataset: string;
  path: string;
  query?: string;
  method: string;
  status: string;
  source_ip: string;
  user_agent: string;
  user?: string;
  action: string;
  run: string;
  target?: string; // the asset a request went to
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
  // ARTEX's own requests and those with an unverified ID; null when no index
  // records the ID or the requests are not told apart.
  artex: number | null;
  unverified: number | null;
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
  // The range compared with the time before it; absent when that search
  // failed (a warning says so).
  baseline?: SiemBaseline;
}

// The summary counts over another period; null when the field is missing.
export interface SiemPeriod {
  start: string;
  end: string;
  total: number;
  sources: number | null;
  client_errors: number | null;
  server_errors: number | null;
  auth_failures: number | null;
}

export interface SiemBaseline {
  previous: SiemPeriod; // the same length of time just before the range
  since: string; // start of the lookback window, which ends at the range start
  requests: number; // requests in the lookback window; with none nothing is new
  // Top list values and anomaly subjects the lookback window does not hold.
  new_sources: string[];
  new_paths: string[];
  new_user_agents: string[];
}

export const SIEM_ANOMALY_KINDS = [
  "request_spike",
  "error_spike",
  "auth_failures",
  "account_attack",
  "password_spray",
  "path_scan",
  "attack_tool",
] as const;
export type SiemAnomalyKind = (typeof SIEM_ANOMALY_KINDS)[number];

export interface SiemAnomaly {
  kind: SiemAnomalyKind;
  severity: "high" | "medium";
  time?: string; // spikes: start of the bucket
  subject?: string; // a source IP, user agent or account
  count: number;
  baseline?: number; // spikes: median of buckets with traffic
  paths?: number;
  ratio?: number;
  sources?: SiemTerm[];
  // Sign-in attacks: the addresses that failed on the account, or the accounts
  // the address failed on; how many of them were also answered with 2xx, and
  // the first few of those.
  source_count?: number;
  accounts?: number;
  succeeded?: number;
  succeeded_by?: SiemTerm[];
  // Of count: ARTEX's own requests, and those with an unverified ID.
  artex?: number;
  unverified?: number;
  new?: boolean; // the subject is not in the baseline's lookback window
}

// Anomalies with a subject can be muted for a while: not notified, and set
// apart on the screen (see server/siem_anomaly_mutes.go). Spikes cannot.
export const SIEM_MUTE_KINDS = [
  "auth_failures",
  "account_attack",
  "password_spray",
  "path_scan",
  "attack_tool",
] as const satisfies readonly SiemAnomalyKind[];
export const SIEM_MUTE_DAYS = [1, 7, 30, 90] as const;
// A detection rule is muted by its name under this kind: still counted, only
// not notified.
export const SIEM_MUTE_DETECTION = "detection";
// A source address's risk notices are muted by the address under this kind.
export const SIEM_MUTE_RISK = "risk";
export type SiemMuteKind = SiemAnomalyKind | typeof SIEM_MUTE_DETECTION | typeof SIEM_MUTE_RISK;

export interface SiemAnomalyMute {
  id: number;
  source_id: number;
  kind: SiemMuteKind;
  subject: string;
  reason: string;
  created_at: string;
  until: string;
}

export interface SiemAnomalyMuteRequest {
  kind: SiemMuteKind;
  subject: string;
  days: (typeof SIEM_MUTE_DAYS)[number];
  reason: string;
}

// The rule that silences an anomaly, if any.
export function anomalyMute(mutes: readonly SiemAnomalyMute[], a: SiemAnomaly): SiemAnomalyMute | undefined {
  if (!a.subject) return undefined;
  return mutes.find((m) => m.kind === a.kind && m.subject === a.subject);
}

// The rule that silences a detection rule's notices, if any.
export function ruleMute(mutes: readonly SiemAnomalyMute[], name: string): SiemAnomalyMute | undefined {
  return mutes.find((m) => m.kind === SIEM_MUTE_DETECTION && m.subject === name);
}

// The rule that silences a source address's risk notices, if any.
export function riskMute(mutes: readonly SiemAnomalyMute[], ip: string): SiemAnomalyMute | undefined {
  return mutes.find((m) => m.kind === SIEM_MUTE_RISK && m.subject === ip);
}

// Blocking a source address at the practice audit proxy, once an operator
// approves it (server/practice_block.go).
export const SIEM_BLOCK_HOURS = [1, 24, 168, 720] as const;

export interface SiemPracticeBlockEffect {
  total: number; // the address's requests logged since the proxy began blocking it
  blocked: number;
  passed: number; // not marked blocked
  last?: string;
}

export interface SiemPracticeBlock {
  id: number;
  ip: string;
  source_id?: number;
  reason: string;
  approved_from: string;
  created_at: string;
  until: string;
  applied_at?: string; // when the proxy first enforced it
  applied: boolean; // the proxy enforces it now
  effect?: SiemPracticeBlockEffect;
  effect_error?: string;
}

export interface SiemPracticeProxy {
  reachable: boolean;
  error?: string;
  gateway?: string; // requests sent to the proxy's published ports come from it
  list_error?: string;
}

export interface SiemPracticeBlocks {
  enabled: boolean;
  proxy?: SiemPracticeProxy;
  blocks: SiemPracticeBlock[];
  max?: number;
}

export interface SiemPracticeBlockRequest {
  ip: string;
  hours: (typeof SIEM_BLOCK_HOURS)[number];
  reason: string;
  source_id?: number;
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
  last: string; // when it last matched in the range
  artex?: number; // of count, ARTEX's own diagnosis requests
  unverified?: number; // of count, requests with a verification ID ARTEX did not issue
  retro?: number; // of count, found by checking the stored logs again
  sources?: SiemTerm[]; // the source IPs it matched most, at most three
  verdicts?: Partial<Record<SiemVerdict, number>>; // its closed triage groups, over all time
  outcomes?: SiemOutcomes; // how its matched requests were answered
}

// What a rule's author wrote for whoever handles its matches.
export interface SiemRuleAbout {
  description?: string;
  false_positives?: string[];
}

export interface SiemFinding {
  time: string;
  rule: string;
  level: string;
  index: string;
  source_ip?: string;
  path?: string;
  run?: string;
  retro?: boolean;
}

export interface SiemDetections {
  streams: string[];
  total: number;
  truncated: boolean;
  missing: number; // rule and document pairs whose document is gone: not counted
  timeline: SiemBucket[];
  rules: SiemRule[];
  levels: SiemTerm[];
  tactics: SiemTerm[];
  techniques: SiemTerm[];
  sources: SiemTerm[];
  recent: SiemFinding[];
  groups: SiemDetectionGroup[]; // the triage queue, in queue order
  groups_truncated?: boolean;
  attackers?: SiemAttacker[]; // source addresses by how far they got, the first of attacker_total
  attacker_total?: number;
  incidents?: SiemIncident[]; // what each address did in one sitting, those to look at first; the first of incident_total
  incident_total?: number;
  about?: Record<string, SiemRuleAbout>; // what the incidents' rules say of themselves, by rule name
  size_field?: string; // the response size field 2xx answers were compared by
  coverage?: SiemCoverage; // the detectors' rules by ATT&CK technique
  retro?: SiemRetro; // what checking the stored logs again added to all of the above
  watch?: SiemWatch; // absent when the detectors could not be listed
}

// How the enabled detectors do (securitysource/opensearch_rules.go): missed
// counts the matches found by checking again that came while they ran.
export interface SiemWatch {
  detectors: number;
  since?: string;
  missed?: number;
  missed_from?: string;
  missed_to?: string;
  missed_rules?: SiemTerm[]; // the first few
  missed_level?: string;
  stopped?: { id: string; name: string; at: string; rules: number }[]; // turned off in the range and off still, the latest first
  deleted?: { id: string; name: string; seen_at: string; at: string; rules: number }[]; // found gone in the range (at), listed last at seen_at
}

// Checking the stored logs again (securitysource/opensearch_retro.go): the
// matches of the current rules that no detector reported.
export interface SiemRetro {
  rules: number; // rules run; 0 when it could not be done, and note says why
  count: number;
  until: string; // the detector reports what came later
  truncated?: boolean; // only the latest matches were read
  note?: string;
}

// ATT&CK coverage (securitysource/opensearch_coverage.go): how far each
// technique the rules name is proven, strongest first. validated: ARTEX's own
// diagnosis set off one of its rules in the range; detected: one of its rules
// matched in the range; rule: it has rules, none matched.
export const SIEM_COVERAGE_STATUSES = ["validated", "detected", "rule"] as const;
export type SiemCoverageStatus = (typeof SIEM_COVERAGE_STATUSES)[number];

export interface SiemCoverageRule {
  id: string;
  name: string;
  level?: string;
  count?: number; // matches in the range
  artex?: number; // of them, ARTEX's own diagnosis requests
}

export interface SiemCoverageTechnique {
  id: string; // T1190, T1595.002
  tactics: string[]; // as its rules tag them, in ATT&CK order
  status: SiemCoverageStatus;
  rules: SiemCoverageRule[];
}

export interface SiemCoverage {
  detectors: number; // enabled detectors read
  rules: number;
  // Whether the rules' definitions were read; without them only the rules
  // that matched in the range are placed, and note says why.
  read: boolean;
  note?: string;
  techniques: SiemCoverageTechnique[]; // in ATT&CK order
  untagged: SiemCoverageRule[]; // rules that name no technique
}

// Detection triage (server/siem_triage.go): an analyst reviews one rule's
// matches from one source address. The review is kept by ARTEX; matches
// after the latest one seen reopen a closed group.
export const SIEM_TRIAGE_STATUSES = ["open", "in_progress", "closed"] as const;
export type SiemTriageStatus = (typeof SIEM_TRIAGE_STATUSES)[number];
export const SIEM_VERDICTS = ["true_positive", "false_positive", "benign", "test"] as const;
export type SiemVerdict = (typeof SIEM_VERDICTS)[number];
// new and in_progress are the analyst's; reopened when the rule matched after
// a close; artex when every match was ARTEX's own diagnosis, unreviewed.
export type SiemTriageState = "new" | "in_progress" | "closed" | "reopened" | "artex";

export interface SiemDetectionTriage {
  status: SiemTriageStatus;
  verdict?: SiemVerdict;
  note?: string;
  reviewed_through: string;
  updated_at: string;
}

// A logged request with the fields the practice rules read, as in
// lab/practice-opensearch/tests/rule-events.
export interface SiemRuleEvent {
  event_kind?: string;
  method?: string;
  path?: string;
  status?: number;
  user_agent?: string;
  query?: string;
  body_fields?: string;
}

// The requests of a rule's groups closed as a false positive: the most
// frequent of `distinct` different ones, `requests` in all.
export interface SiemRuleExamples {
  examples: { event: SiemRuleEvent; count: number; last: string }[];
  distinct: number;
  requests: number;
  sources: number;
  warnings: string[];
}

export interface SiemDetectionGroup {
  rule: string;
  level: string;
  source_ip: string; // empty for documents without one
  count: number;
  first: string;
  last: string;
  artex?: number;
  unverified?: number;
  retro?: number;
  paths?: SiemTerm[];
  state: SiemTriageState;
  new?: number; // matches after the review's reviewed_through
  triage?: SiemDetectionTriage;
  outcomes?: SiemOutcomes;
}

export interface SiemTriageRequest {
  groups: { rule: string; source_ip: string; reviewed_through: string }[];
  status: SiemTriageStatus;
  verdict: SiemVerdict | "";
  note: string;
}

export interface SiemTriageSaved extends SiemDetectionTriage {
  source_id: number;
  rule: string;
  source_ip: string;
}

// How matched requests were answered (securitysource/opensearch_outcome.go).
// success counts the 2xx answers to attack attempts of medium level or above;
// large, of them, those far larger than the path's usual answer.
export interface SiemOutcomes {
  ok?: number;
  blocked?: number;
  rejected?: number;
  error?: number;
  other?: number;
  success?: number;
  large?: number;
}

export const SIEM_ATTACK_STAGES = ["success", "attempt", "recon"] as const;
export type SiemAttackStage = (typeof SIEM_ATTACK_STAGES)[number];

// A source address's risk (securitysource/opensearch_risk.go): points from
// the rules it hit, the anomalies naming it and suspected successes, summed
// and capped at 100. High from 60, which is notified; medium from 30.
export const SIEM_RISK_LEVELS = ["high", "medium", "low"] as const;
export type SiemRiskLevel = (typeof SIEM_RISK_LEVELS)[number];
export interface SiemRisk {
  score: number;
  level: SiemRiskLevel;
  detections: number;
  anomalies: number;
  success: number;
}

// An account an address got into after guessing passwords
// (securitysource/opensearch_signin.go): how often it had failed on it or,
// with accounts, on that many of them.
export interface SiemSignIn {
  account: string;
  at: string;
  failures: number;
  accounts?: number;
}

// How far one source address got: when each stage was first seen (none for a
// stage only an anomaly shows).
export interface SiemAttacker {
  source_ip: string;
  stage: SiemAttackStage;
  level?: string;
  recon?: string;
  attempt?: string;
  success?: string;
  last?: string;
  detections: number;
  outcomes: SiemOutcomes;
  rules: SiemTerm[];
  anomalies?: string[];
  sign_ins?: SiemSignIn[];
  artex?: number;
  risk: SiemRisk;
}

// An incident (securitysource/opensearch_incident.go): one source address's
// detections with no pause of an hour between them, ARTEX's own left out.
export interface SiemIncidentRule {
  rule: string;
  level: string;
  stage: SiemAttackStage;
  count: number;
  first: string;
  last: string;
  success?: string; // when an attempt it matched was first answered 2xx
  outcomes: SiemOutcomes;
}

export interface SiemIncidentReview extends SiemDetectionTriage {
  started_at: string;
}

// A report made on its own (server/siem_report_auto.go) and kept: a week from
// Monday or a calendar month, by the days of the UTC offset tz in minutes east.
export interface SiemKeptReport {
  id: number;
  kind: "weekly" | "monthly";
  start: string;
  end: string;
  tz: number;
  created_at: string;
  opened_at?: string; // none while nobody has opened it
}

// Whether they are made. A next time that has passed says one is being made.
export interface SiemReportSchedule {
  weekly: boolean;
  monthly: boolean;
  next_weekly?: string;
  next_monthly?: string;
  error?: string; // why the last one could not be made
}

export interface SiemReports {
  schedule: SiemReportSchedule;
  reports: SiemKeptReport[]; // the latest first
}

// One save of an incident's review; every one is kept.
export interface SiemIncidentChange {
  status: SiemTriageStatus;
  verdict?: SiemVerdict;
  note?: string;
  at: string;
}

// When an incident was first detected, first taken up (put in progress or
// closed) and, when closed now, closed.
export interface SiemIncidentHandling {
  detected: string;
  started?: string;
  closed?: string;
}

export interface SiemIncident {
  source_ip: string;
  start: string;
  end: string;
  cut?: boolean; // it may have begun before the range
  ongoing?: boolean; // it ended under an hour before the range does
  count: number; // detections
  retro?: number; // of them, found by checking the stored logs again
  late?: boolean; // the first of them was: no detector reported it when it began
  stage: SiemAttackStage;
  level: string;
  recon?: string;
  attempt?: string;
  success?: string;
  outcomes: SiemOutcomes;
  risk: SiemRisk;
  // Reconnaissance, then an attempt, then one answered 2xx, within 30 minutes.
  chain?: { recon: string; attempt: string; success: string };
  sign_ins?: SiemSignIn[]; // in order; count and rules leave them out
  rules: SiemIncidentRule[]; // in the order they first matched
  paths: SiemTerm[];
  target?: string; // the asset most requests went to
  state: Exclude<SiemTriageState, "artex">;
  new?: number; // detections after the review's reviewed_through
  review?: SiemIncidentReview;
  by_groups?: boolean; // closed because every rule's triage group was
  history?: SiemIncidentChange[]; // every save of its review, in order
  handling?: SiemIncidentHandling; // none while nobody has reviewed it
}

export interface SiemIncidentRequest {
  source_ip: string;
  start: string;
  end: string;
  rules: { rule: string; last: string }[];
  status: SiemTriageStatus;
  verdict: SiemVerdict | "";
  note: string;
}

export type SiemReportFormat = "md" | "html"; // html is laid out for printing

export interface SiemIncidentSaved extends SiemIncidentReview {
  source_id: number;
  source_ip: string;
  history?: SiemIncidentChange[];
  handling?: SiemIncidentHandling;
}

// One stream's ingestion health (securitysource/opensearch_ingest.go).
export const SIEM_INGEST_STATUSES = ["receiving", "stopped", "sporadic", "empty", "error"] as const;
export type SiemIngestStatus = (typeof SIEM_INGEST_STATUSES)[number];

export interface SiemIngest {
  stream: string;
  label?: string;
  kind: "audit" | "alert";
  status: SiemIngestStatus;
  severity?: "high" | "medium";
  last?: string;
  // Hours of the 24 up to `last` with data, and their documents.
  active_hours: number;
  count: number;
  // A regular stream, called stopped after quiet_minutes of silence.
  watched: boolean;
  quiet_minutes?: number;
  error?: string;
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
  ingest?: SiemIngest[];
  approximate: boolean;
  warnings: string[];
}

// The drill-down behind an anomaly, a bar or a top-list value: exact values
// only (see securitysource/opensearch_trace.go).
export const SIEM_TRACE_STATUSES = ["4xx", "5xx", "auth"] as const;
export type SiemTraceStatus = (typeof SIEM_TRACE_STATUSES)[number];

// artex: ARTEX's own requests; unverified: a verification ID ARTEX did not
// issue; other: all but ARTEX's own.
export const SIEM_TRACE_ORIGINS = ["artex", "unverified", "other"] as const;
export type SiemTraceOrigin = (typeof SIEM_TRACE_ORIGINS)[number];

export interface SiemTraceFilter {
  source_ip?: string;
  user_agent?: string;
  user?: string;
  path?: string;
  status?: SiemTraceStatus;
  origin?: SiemTraceOrigin;
  rule?: string; // a detection rule's name: the requests its findings name
}

export interface SiemTraceRequest extends SiemTraceFilter {
  from?: string; // RFC 3339; a window inside the range
  to?: string;
}

export interface SiemTrace {
  range: SiemRange;
  start: string;
  end: string;
  interval: string;
  index?: string;
  filter: SiemTraceFilter;
  fields: SiemFields;
  streams: string[];
  total: number;
  artex: number | null; // of total, as in SiemLogs
  unverified: number | null;
  first?: string;
  last?: string;
  timeline: SiemBucket[];
  status_classes: boolean; // the timeline splits 4xx and 5xx
  status: SiemTerm[];
  methods: SiemTerm[];
  paths: SiemTerm[];
  sources: SiemTerm[];
  user_agents: SiemTerm[];
  users: SiemTerm[];
  actions: SiemTerm[];
  targets: SiemTerm[];
  events: SiemEvent[];
  // Where the page after events starts (traceEvents' before); absent when
  // events holds every request.
  next?: string;
  // One link per searched index into OpenSearch Dashboards Discover, with the
  // window and exact values (not the origin); empty without the connection's
  // Dashboards address.
  discover: SiemTraceDiscover[];
  approximate: boolean;
  warnings: string[];
}

export interface SiemTraceDiscover {
  index: string;
  url: string;
}

// A page of a trace's requests after the first. next may lead to an empty
// page; the trace's total says when every request is listed.
export interface SiemTraceEvents {
  events: SiemEvent[];
  next?: string;
  warnings: string[];
}

// The most requests one export lists (the server's TraceExportEvents).
export const SIEM_TRACE_EXPORT_MAX = 100_000;
export type SiemTraceExportFormat = "csv" | "json";

function siemQuery(range: SiemRange, index: string) {
  const query = new URLSearchParams({ range, tz: String(-new Date().getTimezoneOffset()) });
  if (index) query.set("index", index);
  return query;
}

/** A directly-chosen overview window: an explicit start and end, ISO 8601. */
export interface SiemWindow {
  start: string;
  end: string;
}

// The overview also takes a custom window (range=custom with start and end)
// instead of a preset length ending now; the server sizes its buckets to it.
function overviewQuery(range: SiemRange, index: string, custom?: SiemWindow) {
  if (!custom) return siemQuery(range, index);
  const query = new URLSearchParams({
    range: "custom",
    start: custom.start,
    end: custom.end,
    tz: String(-new Date().getTimezoneOffset()),
  });
  if (index) query.set("index", index);
  return query;
}

/** An open finding whose requests are in the log while no detection rule matches them. */
export interface DetectionGap {
  finding_id: string;
  task_id: string;
  name: string;
  vulnclass: string;
  severity: Severity;
  hard: boolean; // one request looks like normal use, so a rule can hardly tell it apart
  requests: number;
  succeeded: number;
  log_paths: string[];
  last?: string;
}

export interface DetectionGaps {
  open: number;
  alerted: number; // an alert stream holds an alert on their endpoint
  matched: number; // no such alert, but a rule matches the stored requests now
  absent: number;
  no_path: number;
  setting: number;
  unrecorded: string[]; // the attack travels in the query or the body, which the log lacks
  rules: number;
  gaps: DetectionGap[];
  warnings: string[];
}

export const siemApi = {
  detectionGaps: (sourceId: string) =>
    http<DetectionGaps>(`/purple/sources/${encodeURIComponent(sourceId)}/detection-gaps`),
  overview: (sourceId: string, range: SiemRange, index: string, custom?: SiemWindow) =>
    http<SiemOverview>(
      `/purple/sources/${encodeURIComponent(sourceId)}/overview?${overviewQuery(range, index, custom)}`,
    ),
  mutes: (sourceId: string) => http<SiemAnomalyMute[]>(`/purple/sources/${encodeURIComponent(sourceId)}/anomaly-mutes`),
  mute: (sourceId: string, request: SiemAnomalyMuteRequest) =>
    http<SiemAnomalyMute>(`/purple/sources/${encodeURIComponent(sourceId)}/anomaly-mutes`, {
      method: "POST",
      body: JSON.stringify(request),
    }),
  unmute: (sourceId: string, id: number) =>
    http<void>(`/purple/sources/${encodeURIComponent(sourceId)}/anomaly-mutes/${id}`, { method: "DELETE" }),
  // The blocks in force; the connection's logs say whether each held.
  practiceBlocks: (sourceId: string) =>
    http<SiemPracticeBlocks>(`/purple/practice-blocks?source=${encodeURIComponent(sourceId)}`),
  block: (request: SiemPracticeBlockRequest) =>
    http<{ block: SiemPracticeBlock; proxy: SiemPracticeProxy }>("/purple/practice-blocks", {
      method: "POST",
      body: JSON.stringify(request),
    }),
  unblock: (id: number) => http<{ block: SiemPracticeBlock }>(`/purple/practice-blocks/${id}`, { method: "DELETE" }),
  triage: (sourceId: string, request: SiemTriageRequest) =>
    http<SiemTriageSaved[]>(`/purple/sources/${encodeURIComponent(sourceId)}/triage`, {
      method: "PUT",
      body: JSON.stringify(request),
    }),
  ruleExamples: (sourceId: string, range: SiemRange, index: string, rule: string) => {
    const query = siemQuery(range, index);
    query.set("rule", rule);
    return http<SiemRuleExamples>(`/purple/sources/${encodeURIComponent(sourceId)}/rule-examples?${query}`);
  },
  // The period up to until, or to now.
  report: (sourceId: string, range: SiemReportRange, index: string, format: SiemReportFormat, until?: string) => {
    const query = siemQuery(range, index);
    query.set("format", format);
    if (until) query.set("until", until);
    return http<Blob>(`/purple/sources/${encodeURIComponent(sourceId)}/report?${query}`, undefined, "blob");
  },
  // The weekly and monthly reports made on their own, and whether they are.
  reports: (sourceId: string) => http<SiemReports>(`/purple/sources/${encodeURIComponent(sourceId)}/reports`),
  // Their weeks and months follow this viewer's day.
  scheduleReports: (sourceId: string, weekly: boolean, monthly: boolean) =>
    http<SiemReportSchedule>(`/purple/sources/${encodeURIComponent(sourceId)}/reports/schedule`, {
      method: "PUT",
      body: JSON.stringify({ weekly, monthly, tz: -new Date().getTimezoneOffset() }),
    }),
  openReport: (sourceId: string, id: number, format: SiemReportFormat) =>
    http<Blob>(`/purple/sources/${encodeURIComponent(sourceId)}/reports/${id}?format=${format}`, undefined, "blob"),
  deleteReport: (sourceId: string, id: number) =>
    http<void>(`/purple/sources/${encodeURIComponent(sourceId)}/reports/${id}`, { method: "DELETE" }),
  // Also sets the incident's groups in the triage queue.
  reviewIncident: (sourceId: string, request: SiemIncidentRequest) =>
    http<SiemIncidentSaved>(`/purple/sources/${encodeURIComponent(sourceId)}/incidents`, {
      method: "PUT",
      body: JSON.stringify(request),
    }),
  trace: (sourceId: string, range: SiemRange, index: string, request: SiemTraceRequest) =>
    http<SiemTrace>(`/purple/sources/${encodeURIComponent(sourceId)}/trace?${traceQuery(range, index, request)}`),
  // The page of a trace's requests that starts at before. request must pin
  // the trace's window (from and to), so the pages read the same requests.
  traceEvents: (sourceId: string, range: SiemRange, index: string, request: SiemTraceRequest, before: string) => {
    const query = traceQuery(range, index, request);
    query.set("before", before);
    return http<SiemTraceEvents>(`/purple/sources/${encodeURIComponent(sourceId)}/trace/events?${query}`);
  },
  // The trace's requests, newest first, up to SIEM_TRACE_EXPORT_MAX.
  exportTrace: (
    sourceId: string,
    range: SiemRange,
    index: string,
    request: SiemTraceRequest,
    format: SiemTraceExportFormat,
  ) => {
    const query = traceQuery(range, index, request);
    query.set("format", format);
    return http<Blob>(`/purple/sources/${encodeURIComponent(sourceId)}/trace/export?${query}`, undefined, "blob");
  },
};

function traceQuery(range: SiemRange, index: string, request: SiemTraceRequest) {
  const query = siemQuery(range, index);
  for (const [key, value] of Object.entries(request)) {
    if (value) query.set(key, value);
  }
  return query;
}
