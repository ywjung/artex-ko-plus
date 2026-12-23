import { parseRefresh, refreshDelay } from "./auto-refresh.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a saved interval is read, and anything else is the default", () => {
  assert.equal(parseRefresh("0"), 0);
  assert.equal(parseRefresh("300"), 300);
  for (const saved of [null, "", "7", "abc"]) assert.equal(parseRefresh(saved), 60);
});

test("the wait doubles with each failure, up to five minutes", () => {
  assert.deepEqual(
    [0, 1, 2, 3, 4, 50].map((failures) => refreshDelay(30, failures) / 1000),
    [30, 60, 120, 240, 300, 300],
  );
  assert.equal(refreshDelay(300, 3), 300_000);
  assert.equal(refreshDelay(0, 3), 0); // off stays off
});
