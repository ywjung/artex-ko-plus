// What one step of an autonomous investigation did, in words: the log keeps the
// model's tool calls and answers as they were, which are JSON (agent/capture.go).

export interface InvestigationStep {
  kind: string; // an activity's kind: tool_use, tool_result, result, …
  tool?: string;
  summary: string;
  detail?: string;
  is_error?: boolean;
  usage?: { model_calls: number; queries: number };
}

// The keys of investigationStep's messages.
export type InvestigationStepKey =
  | "plan"
  | "planOnly"
  | "planDone"
  | "search"
  | "searchFor"
  | "searchDone"
  | "read"
  | "readOnly"
  | "readDone"
  | "record"
  | "recordOnly"
  | "recordDone"
  | "call"
  | "callDone"
  | "answer"
  | "used";

export interface InvestigationStepText {
  key: InvestigationStepKey;
  values: { text?: string; count?: number; calls?: number; queries?: number };
}

const DONE: Record<string, InvestigationStepKey> = {
  plan_investigation: "planDone",
  search_evidence: "searchDone",
  read_evidence: "readDone",
  record_observation: "recordDone",
};

// The conditions of a search, in the order they narrow it.
const CONDITIONS = ["source_ip", "user", "session", "event_kind", "path_contains"];

function input(raw: string | undefined): Record<string, unknown> {
  try {
    const value: unknown = JSON.parse(raw ?? "");
    return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : {};
  } catch {
    return {}; // cut off: it is kept up to a length
  }
}

// withoutMarks is a model's text without the marks of a formatted one, for where
// it is shown as it is.
export const withoutMarks = (text: string) =>
  text
    .replace(/^#{1,6}\s+/gm, "")
    .replace(/\*\*(?=\S)([^*\n]+?)\*\*/g, "$1")
    .replace(/`([^`\n]+)`/g, "$1");

const words = (value: unknown) => (typeof value === "string" ? withoutMarks(value.trim()).split("\n")[0].trim() : "");

function call(step: InvestigationStep): InvestigationStepText {
  const given = input(step.detail);
  const told = (key: InvestigationStepKey, bare: InvestigationStepKey, text: string): InvestigationStepText =>
    text ? { key, values: { text } } : { key: bare, values: {} };
  switch (step.tool) {
    case "plan_investigation":
      return told("plan", "planOnly", words(given.objective) || words(given.reason));
    case "search_evidence":
      return told(
        "searchFor",
        "search",
        CONDITIONS.map((key) => words(given[key]))
          .filter(Boolean)
          .join(", "),
      );
    case "read_evidence":
      return Array.isArray(given.refs)
        ? { key: "read", values: { count: given.refs.length } }
        : { key: "readOnly", values: {} };
    case "record_observation":
      return told("record", "recordOnly", words(given.summary));
  }
  return { key: "call", values: {} };
}

// Whether what was kept of an answer is JSON, in a code block or not, whole or cut
// off; "[요약] …" only starts like it.
function isData(step: InvestigationStep): boolean {
  const text = (step.detail || step.summary).replace(/^\s*```\w*\s*/, "").trim();
  return /^(\{\s*("|\}|$)|\[\s*([[{"\]]|$))/.test(text);
}

// investigationStep names what a step did when its summary is raw data, and is
// null when the summary already says it in words, as an error's does.
export function investigationStep(step: InvestigationStep): InvestigationStepText | null {
  if (step.kind === "tool_use") return call(step);
  if (step.kind === "usage" && step.usage) {
    return { key: "used", values: { calls: step.usage.model_calls, queries: step.usage.queries } };
  }
  if (step.is_error || !isData(step)) return null;
  if (step.kind === "tool_result") return { key: DONE[step.tool ?? ""] ?? "callDone", values: {} };
  return step.kind === "result" || step.kind === "text" ? { key: "answer", values: {} } : null;
}
