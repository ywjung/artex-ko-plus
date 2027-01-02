import { investigationStep, withoutMarks } from "./investigation-step.ts";
import assert from "node:assert/strict";
import test from "node:test";

const step = (kind, tool, detail, over = {}) =>
  investigationStep({ kind, tool, summary: `${tool} ${detail.slice(0, 40)}`, detail, ...over });

test("a tool call is told by what it does", () => {
  const plan = JSON.stringify({ action: "investigate", reason: "401", objective: "간격을 확인" });
  assert.deepEqual(step("tool_use", "plan_investigation", plan), { key: "plan", values: { text: "간격을 확인" } });
  // A plan that ends the question has no objective; why it ends is its gist.
  const end = JSON.stringify({ action: "complete", reason: "모두 확인함" });
  assert.deepEqual(step("tool_use", "plan_investigation", end), { key: "plan", values: { text: "모두 확인함" } });
  assert.deepEqual(step("tool_use", "read_evidence", JSON.stringify({ refs: ["a", "b"] })), {
    key: "read",
    values: { count: 2 },
  });
  const search = {
    scope: { target: "shop" },
    source_ip: "10.0.0.7",
    path_contains: "/login",
    remote: true,
    offset: 20,
  };
  assert.deepEqual(step("tool_use", "search_evidence", JSON.stringify(search)), {
    key: "searchFor",
    values: { text: "10.0.0.7, /login" },
  });
  assert.deepEqual(step("tool_use", "search_evidence", "{}"), { key: "search", values: {} });
  const note = JSON.stringify({ kind: "observed", summary: "로그인 실패 2건" });
  assert.deepEqual(step("tool_use", "record_observation", note), {
    key: "record",
    values: { text: "로그인 실패 2건" },
  });
});

test("a call cut off in the middle is still named", () => {
  assert.deepEqual(step("tool_use", "plan_investigation", '{"action":"inv'), { key: "planOnly", values: {} });
  assert.deepEqual(step("tool_use", "record_observation", "{"), { key: "recordOnly", values: {} });
  assert.deepEqual(step("tool_use", "read_evidence", "{"), { key: "readOnly", values: {} });
  assert.deepEqual(step("tool_use", "some_new_tool", "{}"), { key: "call", values: {} });
});

test("an answer in JSON is told by whose it is, and one in words stays", () => {
  assert.deepEqual(step("tool_result", "search_evidence", '{"events":[]}', { summary: '{"events":[]}' }), {
    key: "searchDone",
    values: {},
  });
  assert.deepEqual(step("tool_result", "read_evidence", "[{", { summary: "[{" }), { key: "readDone", values: {} });
  const refused = "저장된 로그에 없는 ref입니다";
  assert.equal(step("tool_result", "read_evidence", refused, { summary: refused, is_error: true }), null);
  assert.deepEqual(step("result", undefined, '{"action":"complete"}', { summary: '{"action":"complete"}' }), {
    key: "answer",
    values: {},
  });
  assert.equal(step("result", undefined, "관측 기록 완료", { summary: "관측 기록 완료" }), null);
  assert.equal(step("stage", undefined, "", { summary: "계획을 검토합니다." }), null);
});

test("only data is told by whose it is, not words that start like it", () => {
  const said = (kind, text, over = {}) => step(kind, undefined, text, { summary: text.split("\n")[0], ...over });
  assert.equal(said("text", "[요약] 로그인 실패 12건을 확인"), null);
  assert.equal(said("result", "{주의} 아직 확인하지 못했습니다"), null);
  // What was cut off in the middle is still data.
  assert.deepEqual(said("text", '{"action":"inv'), { key: "answer", values: {} });
  assert.deepEqual(said("text", '[{"ref":"a'), { key: "answer", values: {} });
  // A model often puts its JSON in a code block, whose first line says nothing.
  assert.deepEqual(said("result", '```json\n{"action":"complete"}\n```'), { key: "answer", values: {} });
  assert.equal(said("result", "```\nGET /login\n```"), null);
  // A refusal is never told as an answer received.
  const refused = '{"error":"범위 밖입니다"}';
  assert.equal(step("tool_result", "search_evidence", refused, { summary: refused, is_error: true }), null);
});

test("what a step used is told from its numbers", () => {
  const usage = { model_calls: 2, queries: 1 };
  assert.deepEqual(investigationStep({ kind: "usage", summary: "조사 진행: usage", usage }), {
    key: "used",
    values: { calls: 2, queries: 1 },
  });
  assert.equal(investigationStep({ kind: "usage", summary: "모델을 2회 호출했습니다" }), null);
});

test("a call is told in one line, without the marks of a formatted text", () => {
  const note = JSON.stringify({ summary: "## **로그인 실패** `401` 2건\n\n- 출발지 10.0.0.7" });
  assert.deepEqual(step("tool_use", "record_observation", note), {
    key: "record",
    values: { text: "로그인 실패 401 2건" },
  });
  assert.equal(withoutMarks("**가**\n- `나` 2*3*4 **다"), "가\n- 나 2*3*4 **다");
});
