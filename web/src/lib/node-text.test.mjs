import { nodeText } from "./node-text.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a node says the first field its payload fills in, or the payload itself", () => {
  const finding = JSON.stringify({ name: " ", summary: "검색에 SQL 삽입", tests: ["injection"] });
  assert.equal(nodeText(finding, ["name", "summary"]), "검색에 SQL 삽입");
  assert.equal(nodeText('{"summary":"방향"}', ["text"]), '{"summary":"방향"}');
  for (const plain of ["옛 형식의 방향", "null", "42", "{"]) assert.equal(nodeText(plain, ["summary"]), plain);
  for (const empty of [undefined, "", "  "]) assert.equal(nodeText(empty, ["summary"]), "");
});
