import type { Finding } from "./types";

// A task's report (server/task_report.go): what the report tab shows, and the
// names its files get.

export const REPORT_SEVERITIES = ["critical", "high", "medium", "low", "unknown"] as const;
export type ReportSeverity = (typeof REPORT_SEVERITIES)[number];

export interface ReportFinding {
  id: number;
  name: string;
  vulnclass: string;
  cwe?: string;
  severity: string;
  status: string;
  summary: string;
  evidence: string;
  report: string; // Markdown; empty until the report agent has written it
  found_at: string;
  confidence: NonNullable<Finding["confidence"]>; // empty when it was not recorded
  report_stale: boolean; // the evidence changed after the report was written
  report_unversioned: boolean; // from which evidence it was written is not known
  retest?: { verdict: "reproduced" | "fixed" | "inconclusive"; at: string }; // the last with a verdict
  retest_flag?: Finding["retest_flag"];
  cvss?: string;
  cvss_score?: number;
  accepted_reason?: string;
  accepted_until?: string;
  due_at?: string; // of an open finding
}

// An area of the OWASP testing guide, and what the task has to show for it (report/scope.go).
export interface ScopeArea {
  code: string;
  name: string;
  state: "found" | "tested" | "excluded" | "none"; // none: nothing says that it was tested
  findings: number;
  facts: number;
  tested: number; // of its tests
  tests: number;
  note: string; // what someone wrote, with note_state
  note_state?: "tested" | "excluded";
}

export interface ReportScope {
  areas: ScopeArea[];
  unmarked: number; // facts that name no area
  unplaced: number; // findings without one
  by_test: boolean; // whether the facts name single tests; those of older tasks name areas
}

export interface ReportCve {
  target: string;
  version: string;
  rounds: number;
  first: number;
  now: number;
  scanned_at: string;
}

export interface TaskReport {
  id: number;
  title: string;
  goal: string;
  status: string;
  started_at: string;
  finished_at?: string;
  generated_at: string;
  findings: ReportFinding[]; // the worst first
  excluded: ReportFinding[]; // false positives and duplicates
  assets: number; // in the task's scope
  cve: ReportCve[];
  scope: ReportScope;
}

export function severityOf(finding: Pick<ReportFinding, "severity">): ReportSeverity {
  return REPORT_SEVERITIES.find((level) => level === finding.severity) ?? "unknown";
}

export interface SeverityCount {
  severity: ReportSeverity;
  total: number;
  handled: number;
}

const HANDLED = new Set(["resolved", "fixed"]);

// severityCounts leaves "unknown" out when nothing is.
export function severityCounts(findings: Pick<ReportFinding, "severity" | "status">[]): SeverityCount[] {
  return REPORT_SEVERITIES.map((severity) => {
    const found = findings.filter((f) => severityOf(f) === severity);
    return { severity, total: found.length, handled: found.filter((f) => HANDLED.has(f.status)).length };
  }).filter((count) => count.severity !== "unknown" || count.total > 0);
}

// proofCounts says how sure the findings are: how each was found, what retests
// came to, and how many reports are older than their evidence, or may be.
export function proofCounts(
  findings: Pick<ReportFinding, "confidence" | "retest" | "report_stale" | "report_unversioned">[],
) {
  const count = (test: (f: (typeof findings)[number]) => boolean) => findings.filter(test).length;
  return {
    observed: count((f) => f.confidence === "observed"),
    inferred: count((f) => f.confidence === "inferred"),
    none: count((f) => !f.confidence),
    retested: count((f) => !!f.retest),
    reproduced: count((f) => f.retest?.verdict === "reproduced"),
    fixed: count((f) => f.retest?.verdict === "fixed"),
    inconclusive: count((f) => f.retest?.verdict === "inconclusive"),
    stale: count((f) => f.report_stale),
    unversioned: count((f) => f.report_unversioned),
  };
}

// withoutTitle drops a detail report's own title, which the screen shows above it.
export function withoutTitle(markdown: string): string {
  return markdown.trim().replace(/^#[ \t]+.*(\r?\n|$)/, "");
}

// reportFileName names a report's file by its task and the day it was made.
export function reportFileName(
  report: Pick<TaskReport, "id" | "title">,
  made: Date,
  extension: string,
  shared = false,
): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  const title = report.title
    .replace(/https?:\/\//g, "")
    .replace(/[^\p{L}\p{N}\p{M}.-]+/gu, "-")
    .slice(0, 60)
    .replace(/^[-.]+|[-.]+$/g, "");
  const day = `${made.getFullYear()}${pad(made.getMonth() + 1)}${pad(made.getDate())}`;
  return `${[shared ? "보고서-공유용" : "보고서", `작업${report.id}`, title, day].filter(Boolean).join("_")}.${extension}`;
}
