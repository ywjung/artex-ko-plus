import { http } from "@/lib/api";
import type { LoopRule } from "@/lib/closedloop-api";
import type { FindingStatus, Severity } from "@/lib/types";

export type DefenseState = "unplanned" | "untested" | "current" | "stale";
export type DetectionResult = "detected" | "missed" | "not_tested";
export type PreventionResult = "blocked" | "not_blocked" | "not_tested";
export type RuleFormat = "query" | "sigma" | "other" | "event_filter";
export type ScenarioRuleFormat = "spl" | "sigma";

export interface DefensePlanFields {
  hypothesis: string;
  log_source: string;
  rule_format: RuleFormat;
  rule_text: string;
  remediation: string;
}

export interface DefensePlan extends DefensePlanFields {
  finding_id: string;
  revision: number;
  updated_at: string;
}

export interface DefenseValidation {
  id: string;
  finding_id: string;
  plan_revision: number;
  evidence_version: number;
  source_fingerprint: string;
  plan_snapshot: DefensePlan;
  detection: DetectionResult;
  prevention: PreventionResult;
  evidence: string;
  observed_at: string;
  notes: string;
  created_at: string;
}

export interface DefenseScenario {
  id: string;
  state: "current" | "stale";
  evidence_version: number;
  source_fingerprint: string;
  created_at: string;
  title: string;
  attack_steps: {
    id: string;
    description: string;
    basis: "observed" | "hypothetical";
    evidence: string;
  }[];
  stages: {
    id: string;
    attack_step_id: string;
    title: string;
    equipment: {
      kind: string;
      presence: "unknown" | "present" | "absent";
      basis: string;
    }[];
    log_sources: string[];
    required_fields: string[];
    rule_draft: {
      format: ScenarioRuleFormat;
      query: string;
      rationale: string;
      /** The conditions a Sigma draft was written from, as the closed loop takes them. */
      filter?: LoopRule;
    };
    benign_baseline: string;
    success_criteria: string;
    limitations: string[];
  }[];
}

// The finding is verified against a log connection every so many days (db/defense_schedule.go).
export interface DefenseSchedule {
  every_days: number;
  source_id: string;
  next_at: string;
  note: string; // why the last one could not be started
}

/** What a run lost that an earlier one had: noticed, stopped, or both; "" when nothing. */
export type DefenseRegression = "" | "detection" | "prevention" | "detection+prevention";

export interface FindingDefense {
  source_fingerprint: string;
  plan: DefensePlan | null;
  suggested_hypothesis: string;
  scenario: DefenseScenario | null;
  suggested_rule_format: ScenarioRuleFormat;
  evidence_version: number;
  validations: DefenseValidation[];
  state: DefenseState;
  schedule: DefenseSchedule | null;
}

export interface DefenseValidationInput {
  expected_source_fingerprint: string;
  plan_revision: number;
  expected_evidence_version: number;
  detection: DetectionResult;
  prevention: PreventionResult;
  evidence: string;
  observed_at: string;
  notes: string;
}

export interface PurpleOverview {
  stats: {
    total_findings: number;
    planned: number;
    validated: number;
    needs_revalidation: number;
    detected: number;
    missed: number;
    blocked: number;
    execution_total: number;
    execution_detected: number;
    execution_missed: number;
    execution_blocked: number;
    execution_inconclusive: number;
  };
  items: {
    finding_id: string;
    name: string;
    vulnclass: string;
    severity: Severity;
    finding_status: FindingStatus;
    state: DefenseState;
    plan_revision: number;
    detection: DetectionResult;
    prevention: PreventionResult;
    updated_at: string;
    execution_id?: string;
    execution_state: "none" | "current" | "stale";
    execution_status?: "pending" | "running" | "completed" | "failed" | "stopped";
    execution_detection?: "detected" | "missed" | "inconclusive";
    execution_prevention?: "blocked" | "not_blocked" | "inconclusive";
    basis?: "" | "run" | "manual"; // what the current verdict rests on
    result?: "" | "detected" | "missed";
    regression?: DefenseRegression; // of the last run
  }[];
  total: number;
  page: number;
  limit: number;
}

// Of the findings still to be handled; the same words as purpleFilters in db/purple.go.
export const PURPLE_FILTERS = ["all", "unchecked", "checked", "manual", "missed", "regressed"] as const;
export type PurpleFilter = (typeof PURPLE_FILTERS)[number];

const defensePath = (id: string) => `/exploration/findings/${encodeURIComponent(id)}/defense`;

export const purpleApi = {
  findingDefense: (id: string) => http<FindingDefense>(defensePath(id)),
  generateScenario: (id: string, format: ScenarioRuleFormat) =>
    http<FindingDefense>(`${defensePath(id)}/scenario/generate?format=${format}`, { method: "POST" }),
  savePlan: (id: string, fields: DefensePlanFields, expectedRevision: number) =>
    http<FindingDefense>(defensePath(id), {
      method: "PUT",
      body: JSON.stringify({ ...fields, expected_revision: expectedRevision }),
    }),
  recordValidation: (id: string, input: DefenseValidationInput) =>
    http<FindingDefense>(`${defensePath(id)}/validations`, {
      method: "POST",
      body: JSON.stringify(input),
    }),
  // everyDays 0 stops it.
  setSchedule: (id: string, everyDays: number, sourceId: string) =>
    http<FindingDefense>(`${defensePath(id)}/schedule`, {
      method: "PUT",
      body: JSON.stringify({ every_days: everyDays, source_id: sourceId }),
    }),
  overview: (page: number, limit: number, filter: PurpleFilter) =>
    http<PurpleOverview>(`/purple/overview?page=${page}&limit=${limit}&filter=${filter}`),
  startExecutions: (ids: string[], sourceId: string) =>
    http<{ started: number; skipped: number; missing: number }>("/purple/executions", {
      method: "POST",
      body: JSON.stringify({ ids: ids.map(Number), source_id: sourceId }),
    }),
};
