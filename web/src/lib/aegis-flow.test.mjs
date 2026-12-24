import { flowSteps } from "./aegis-flow.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const todos = (tasks, sources, open, reproduced, checked, missed) =>
  flowSteps({ tasks, sources, flow: { open, reproduced, checked, missed } }).map(({ todo }) => todo?.key);

test("each step says what it still needs, in the order of the work", () => {
  assert.deepEqual(todos(0, 0, 0, 0, 0, 0), ["startTask", undefined, undefined]);
  assert.deepEqual(todos(2, 0, 30, 12, 0, 0), ["reproduce", "connect", undefined]);
  assert.deepEqual(todos(2, 1, 30, 30, 4, 3), [undefined, "check", "improve"]);
  assert.deepEqual(todos(2, 1, 5, 5, 5, 0), [undefined, undefined, undefined]);
  // Findings that were imported without a task are work as well.
  assert.deepEqual(todos(0, 1, 1, 0, 1, 1), ["reproduce", undefined, "improve"]);
});

test("the counts are what is left and what is done", () => {
  const [attack, defend, improve] = flowSteps({
    tasks: 2,
    sources: 1,
    flow: { open: 30, reproduced: 12, checked: 10, missed: 4 },
  });
  assert.deepEqual([attack.done, attack.total, attack.todo?.count], [12, 30, 18]);
  assert.deepEqual([defend.done, defend.total, defend.todo?.count], [10, 30, 20]);
  assert.deepEqual([improve.done, improve.total, improve.todo?.count], [6, 10, 4]);
});
