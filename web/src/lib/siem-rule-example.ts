// False positives as examples for the practice rules' check
// (lab/practice-opensearch/tests/rule-events/<rule>.json).

// Types only, so the node tests can load this file on its own.
import type { SiemRuleEvent } from "@/lib/siem-api";

// The text to paste right under the file's `"negative": [`: every example
// ends with a comma, as the list already holds others after it.
export function negativeSnippet(events: readonly SiemRuleEvent[]) {
  return events
    .map((event) => `${JSON.stringify(event, null, 2)},\n`)
    .join("")
    .replace(/^(?=.)/gm, "    ");
}

// "GET /search?q=apple · email=a@b.c", as one line of the list.
export function ruleEventLabel(event: SiemRuleEvent) {
  const url = `${event.path ?? ""}${event.query ? `?${event.query}` : ""}`;
  return [[event.method, url].filter(Boolean).join(" "), event.body_fields].filter(Boolean).join(" · ");
}
