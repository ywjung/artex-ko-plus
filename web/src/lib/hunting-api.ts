import { http } from "@/lib/api";
import type { InvestigationCollection, InvestigationMapping, InvestigationScope } from "@/lib/investigation-api";

export interface HuntingRequest {
  term: string;
  research_term?: string; // the name looked for in public documents; the term itself without one
  research_urls?: string[];
  source_id: string;
  expected_source_revision: number;
  scope: InvestigationScope;
  mapping: InvestigationMapping;
  sourcetypes: string[];
}

export interface HuntingTrendReport {
  topic_key: string;
  term: string;
  title: string;
  summary: string;
  reason: string;
  priority: "high" | "medium" | "review";
  kind: "kev" | "news";
  vendor?: string;
  product?: string;
  published_at: string;
  references: { source: string; url: string; title: string }[];
  asset_matches?: HuntingTrendAssetMatch[];
  asset_match_count?: number;
}

export interface HuntingTrendAssetMatch {
  asset_id: string;
  label: string;
  target?: string;
  observed: string;
  basis: "kev_product" | "headline_technology";
  last_seen: string;
}

export interface HuntingTrendInventory {
  scanned_assets: number;
  truncated: boolean;
  available: boolean;
}

export interface HuntingTrendCollection {
  last_attempt: string | null;
  last_success: string | null;
  last_error: string;
  busy: boolean;
}

export interface HuntingResearchSource {
  id: string;
  url: string;
  title: string;
  excerpt: string;
  sha256: string;
  fetched_at: string;
}

export interface HuntingStage {
  id: string;
  attack_description: string;
  detection_question: string;
  required_fields: string[] | null;
  success_criteria: string;
  benign_alternatives: string[] | null;
  source_ids: string[] | null;
  /** The records the question is about; "not observed" speaks only of these. */
  event_kinds?: string[] | null;
  path_contains?: string[] | null;
  depends_on?: string[] | null;
}

export interface HuntingStageAssessment {
  stage_id: string;
  status: string;
  summary: string;
  evidence_refs: string[] | null;
  known_verification_refs: string[] | null;
  missing_fields: string[] | null;
  reasons: string[] | null;
  alternatives: string[] | null;
  next_steps: string[] | null;
  rejected_observations: number;
}

export interface HuntingEvent {
  sequence: number;
  stage: string;
  kind: string;
  summary: string;
  detail?: string;
  payload?: unknown;
  at: string;
}

export interface HuntingStoredEvent {
  sequence: number;
  kind: string;
  payload: unknown;
  created_at: string;
}

export interface HuntingResult {
  engine_version: string;
  status: string;
  stage: string;
  started_at: string;
  finished_at: string;
  research: {
    term: string;
    summary: string;
    cves: string[] | null;
    sources: HuntingResearchSource[] | null;
    claims: { text: string; source_ids: string[] | null }[] | null;
    warnings: string[] | null;
  };
  design: { title: string; summary: string; stages: HuntingStage[] | null };
  investigation: {
    status: string;
    summary: string;
    observations:
      | {
          stage_id: string;
          kind: string;
          summary: string;
          evidence_refs: string[] | null;
          /** Which cited records show the behaviour in question; absent on older runs. */
          matching_refs?: string[] | null;
          alternatives: string[] | null;
          next_steps: string[] | null;
        }[]
      | null;
    collections: InvestigationCollection[] | null;
    /** Records of the same logs and period left out because they name another target. */
    other_targets?: {
      events: number;
      names: { name: string; events: number }[] | null;
      more: boolean;
      unnamed: number;
      /** Index patterns without a target field to count by. */
      unchecked?: string[] | null;
    } | null;
    usage: {
      rounds: number;
      model_calls: number;
      queries: number;
      remote_queries: number;
      input_tokens: number;
      output_tokens: number;
    };
    gaps: string[] | null;
    next_steps: string[] | null;
  };
  verification: {
    status: string;
    summary: string;
    stages: HuntingStageAssessment[] | null;
    warnings: string[] | null;
    impact_confirmed: boolean;
  };
  events: HuntingEvent[] | null;
  error?: string;
}

export interface HuntingRun {
  id: string;
  status: string;
  request: HuntingRequest;
  result: HuntingResult | null;
  events: HuntingStoredEvent[] | null;
  error: string;
  created_at: string;
  updated_at: string;
}

export interface HuntingRunSummary {
  id: string;
  status: string;
  term?: string;
  request?: HuntingRequest;
  error?: string;
  created_at: string;
  updated_at: string;
}

const path = "/defensive/hunts";
const runPath = (id: string) => `${path}/${encodeURIComponent(id)}`;

export const huntingApi = {
  trends: () =>
    http<{ reports: HuntingTrendReport[]; collection: HuntingTrendCollection; inventory: HuntingTrendInventory }>(
      `${path}/trends`,
      {
        cache: "no-store",
      },
    ),
  collectTrends: () => http<{ started: boolean }>(`${path}/trends/collect`, { method: "POST" }),
  list: () => http<{ hunts: HuntingRunSummary[]; history_truncated?: boolean }>(path, { cache: "no-store" }),
  get: (id: string, signal?: AbortSignal) => http<HuntingRun>(runPath(id), { cache: "no-store", signal }),
  create: (request: HuntingRequest & { scope_confirmed: true }) =>
    http<HuntingRun>(path, { method: "POST", body: JSON.stringify(request) }),
  cancel: (id: string) => http<HuntingRun>(`${runPath(id)}/cancel`, { method: "POST" }),
  export: (id: string) => http<Blob>(`${runPath(id)}/export`, undefined, "blob"),
};

export function huntingRunActive(status: string) {
  return ["queued", "running", "researching", "designing", "investigating", "verifying"].includes(status);
}

// Run states that have a translated name (messages: hunting.status.*). A state
// this build does not know is shown as received.
export const HUNTING_RUN_STATUSES: ReadonlySet<string> = new Set([
  "queued",
  "running",
  "researching",
  "designing",
  "investigating",
  "verifying",
  "completed",
  "partial",
  "insufficient_data",
  "budget_exhausted",
  "cancelled",
  "interrupted",
  "model_error",
  "failed",
]);
