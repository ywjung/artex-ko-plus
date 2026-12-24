import { flowSteps } from "./aegis-flow.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const none = {
  open: 0,
  reproduced: 0,
  checked: 0,
  manual: 0,
  missed: 0,
  recurred: 0,
  conflict: 0,
  overdue: 0,
  regressed: 0,
};
const todos = (tasks, sources, open, reproduced, checked, missed) =>
  flowSteps({ tasks, sources, flow: { ...none, open, reproduced, checked, missed } }).map(({ todo }) => todo?.key);

test("each step says what it still needs, in the order of the work", () => {
  assert.deepEqual(todos(0, 0, 0, 0, 0, 0), ["startTask", undefined, undefined]);
  assert.deepEqual(todos(2, 0, 30, 12, 0, 0), ["reproduce", "connect", undefined]);
  assert.deepEqual(todos(2, 1, 30, 30, 4, 3), [undefined, "check", "improve"]);
  assert.deepEqual(todos(2, 1, 5, 5, 5, 0), [undefined, undefined, undefined]);
  // Findings that were imported without a task are work as well.
  assert.deepEqual(todos(0, 1, 1, 0, 1, 1), ["reproduce", undefined, "improve"]);
});

test("the counts are what is left and what is done, and open the list of what they count", () => {
  const [attack, defend, improve] = flowSteps({
    tasks: 2,
    sources: 1,
    flow: { ...none, open: 30, reproduced: 12, checked: 10, missed: 4 },
  });
  assert.deepEqual([attack.done, attack.total, attack.todo?.count], [12, 30, 18]);
  assert.deepEqual([defend.done, defend.total, defend.todo?.count], [10, 30, 20]);
  assert.deepEqual([improve.done, improve.total, improve.todo?.count], [6, 10, 4]);
  assert.deepEqual(
    [attack, defend, improve].map(({ todo }) => todo?.href),
    [
      "/function/findings/?status=open&confidence=unproven",
      "/function/purple/?filter=unchecked",
      "/function/purple/?filter=missed",
    ],
  );
  assert.deepEqual([attack.notes, defend.notes, improve.notes], [[], [], []]);
});

test("a record by hand is no run, but is no longer to be checked either", () => {
  const [attack, defend, improve] = flowSteps({
    tasks: 1,
    sources: 1,
    flow: {
      ...none,
      open: 10,
      reproduced: 10,
      checked: 3,
      manual: 2,
      missed: 1,
      recurred: 1,
      conflict: 2,
      overdue: 3,
      regressed: 1,
    },
  });
  assert.deepEqual([defend.done, defend.todo?.count], [3, 5]);
  assert.deepEqual(defend.notes, [{ key: "manual", count: 2, href: "/function/purple/?filter=manual" }]);
  assert.deepEqual([improve.done, improve.total], [4, 5]);
  assert.deepEqual(improve.notes, [{ key: "regressed", count: 1, href: "/function/purple/?filter=regressed" }]);
  assert.deepEqual(
    attack.notes.map(({ key, count, href }) => [key, count, href]),
    [
      ["overdue", 3, "/function/findings/?due=overdue"],
      ["recurred", 1, "/function/findings/?retestFlag=recurred"],
      ["conflict", 2, "/function/findings/?retestFlag=conflict"],
    ],
  );
});
