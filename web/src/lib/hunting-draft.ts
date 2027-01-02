// What is typed in the hunting form, kept in the browser tab until the hunt
// starts: a reload, or a look at the log connections, would empty the form. It
// holds no consent: the scope is confirmed again for what is seen then.

// Types only, so the node tests can load this file on its own.
import type { InvestigationMapping } from "@/lib/investigation-api";
import type { SecuritySourceType } from "@/lib/security-api";

export interface HuntingDraft {
  researchTerm: string;
  term: string;
  researchURLs: string;
  sourceId: string;
  backend: SecuritySourceType; // whose field names the mapping starts from
  sourcetypes: string[];
  target: string;
  pathPrefix: string;
  start: string;
  end: string;
  mapping: InvestigationMapping;
  open: boolean; // the form was on the screen, rather than a run or the trends
  fromSiem: boolean;
}

const KEY = "artex.hunting.draft";
const TEXTS = ["researchTerm", "term", "researchURLs", "sourceId", "target", "pathPrefix", "start", "end"] as const;
const BACKENDS: Record<SecuritySourceType, true> = { splunk: true, opensearch: true };
const FIELDS: Record<keyof InvestigationMapping, true> = {
  timestamp: true,
  event_id: true,
  target: true,
  path: true,
  source_ip: true,
  user: true,
  session: true,
  action: true,
  status: true,
  bytes: true,
  verification_id: true,
  event_kind: true,
  response_complete: true,
};

const text = (value: unknown): value is string => typeof value === "string";

// parseHuntingDraft is the kept form, or null for anything else: an older
// version's, or what a person changed by hand.
export function parseHuntingDraft(raw: string | null): HuntingDraft | null {
  let value: unknown;
  try {
    value = JSON.parse(raw ?? "");
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const draft = value as Record<keyof HuntingDraft, unknown>;
  const { mapping } = draft;
  const whole =
    TEXTS.every((key) => text(draft[key])) &&
    text(draft.backend) &&
    Object.hasOwn(BACKENDS, draft.backend) &&
    Array.isArray(draft.sourcetypes) &&
    draft.sourcetypes.every(text) &&
    typeof mapping === "object" &&
    mapping !== null &&
    Object.keys(mapping).length === Object.keys(FIELDS).length &&
    Object.entries(mapping).every(([key, field]) => Object.hasOwn(FIELDS, key) && text(field)) &&
    typeof draft.open === "boolean" &&
    typeof draft.fromSiem === "boolean";
  return whole ? (value as HuntingDraft) : null;
}

export function readHuntingDraft(): HuntingDraft | null {
  try {
    return parseHuntingDraft(window.sessionStorage.getItem(KEY));
  } catch {
    return null; // the browser keeps nothing for this page
  }
}

// keepHuntingDraft keeps what the form holds; a form with nothing typed in it and
// no connection chosen is not kept.
export function keepHuntingDraft(draft: HuntingDraft | null) {
  const typed =
    draft &&
    [draft.researchTerm, draft.term, draft.researchURLs, draft.sourceId, draft.target, draft.pathPrefix].some((v) =>
      v.trim(),
    );
  try {
    if (typed) window.sessionStorage.setItem(KEY, JSON.stringify(draft));
    else window.sessionStorage.removeItem(KEY);
  } catch {
    // The form still works, it is only not kept.
  }
}
