import { negativeSnippet, ruleEventLabel } from "./siem-rule-example.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const search = { event_kind: "audit", method: "GET", path: "/search", status: 200, query: 'q="a"\\b' };
const login = { event_kind: "audit", method: "POST", path: "/login", body_fields: "email=a@b.c" };

test("the copied text goes right under a rule file's negative list", () => {
  const file = readFileSync(
    new URL("../../../lab/practice-opensearch/tests/rule-events/sql_injection.json", import.meta.url),
    "utf8",
  );
  const head = '"negative": [\n';
  assert.equal(file.split(head).length, 2);
  const text = file.replace(head, () => head + negativeSnippet([search, login]));
  const before = JSON.parse(file);
  assert.deepEqual(JSON.parse(text), { ...before, negative: [search, login, ...before.negative] });
  // Indented as the file is.
  assert.equal(text, `${JSON.stringify(JSON.parse(text), null, 2)}\n`);
  assert.equal(negativeSnippet([]), "");
});

test("a request reads as one line", () => {
  assert.equal(ruleEventLabel(search), 'GET /search?q="a"\\b');
  assert.equal(ruleEventLabel(login), "POST /login · email=a@b.c");
});
