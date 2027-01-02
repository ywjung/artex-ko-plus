import { parseHuntingDraft } from "./hunting-draft.ts";
import assert from "node:assert/strict";
import test from "node:test";

const draft = {
  researchTerm: "SQL injection",
  term: "출발지 10.0.0.7 조사",
  researchURLs: "https://cwe.mitre.org/data/definitions/89.html",
  sourceId: "1",
  backend: "opensearch",
  sourcetypes: ["practice.audit"],
  target: "juice-shop:3000",
  pathPrefix: "/rest",
  start: "2026-12-20T09:00:00",
  end: "2026-12-21T09:00:00",
  mapping: {
    timestamp: "@timestamp",
    event_id: "id",
    target: "host",
    path: "path",
    source_ip: "source_ip",
    user: "user",
    session: "session",
    action: "action",
    status: "status",
    bytes: "bytes",
    verification_id: "artex_verification_id",
    event_kind: "event_kind",
    response_complete: "response_complete",
  },
  open: true,
  fromSiem: false,
};

test("a kept form is read back as it was", () => {
  assert.deepEqual(parseHuntingDraft(JSON.stringify(draft)), draft);
});

test("anything that is no form of this version is left out", () => {
  assert.equal(parseHuntingDraft(null), null);
  assert.equal(parseHuntingDraft(""), null);
  assert.equal(parseHuntingDraft("{"), null);
  assert.equal(parseHuntingDraft("[]"), null);
  assert.equal(parseHuntingDraft(JSON.stringify({ ...draft, target: 3 })), null);
  assert.equal(parseHuntingDraft(JSON.stringify({ ...draft, sourcetypes: [1] })), null);
  assert.equal(parseHuntingDraft(JSON.stringify({ ...draft, mapping: { ...draft.mapping, target: 1 } })), null);
  // The form draws a field for each name of the mapping, and the server refuses one it does not know.
  const { user: _user, ...fewer } = draft.mapping;
  assert.equal(parseHuntingDraft(JSON.stringify({ ...draft, mapping: fewer })), null);
  assert.equal(parseHuntingDraft(JSON.stringify({ ...draft, mapping: { ...draft.mapping, host: "host" } })), null);
  assert.equal(parseHuntingDraft(JSON.stringify({ ...draft, mapping: [] })), null);
  assert.equal(parseHuntingDraft(JSON.stringify({ ...draft, backend: "other" })), null);
  const { start: _start, ...older } = draft;
  assert.equal(parseHuntingDraft(JSON.stringify(older)), null);
});
