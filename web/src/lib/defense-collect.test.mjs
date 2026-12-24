import { autoCollect } from "./defense-collect.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const ended = Date.parse("2026-12-24T10:00:00Z");
const run = (over = {}, retest = {}) => ({
  source_kind: "splunk",
  assessments: [],
  retest: { status: "completed", finished_at: "2026-12-24T10:00:00Z", ...retest },
  ...over,
});

test("logs are read three minutes after the run, and overdue a little later", () => {
  assert.deepEqual(autoCollect(run(), ended + 1000), { due: ended + 180_000, overdue: false });
  assert.equal(autoCollect(run(), ended + 240_000).overdue, false);
  assert.equal(autoCollect(run(), ended + 300_000).overdue, true);
});

test("nothing is announced for a run nobody reads", () => {
  assert.equal(autoCollect(run({ source_kind: "file" }), ended), null);
  assert.equal(autoCollect(run({ assessments: [{}] }), ended), null);
  assert.equal(autoCollect(run({}, { status: "stopped" }), ended), null);
  assert.equal(autoCollect(run({}, { status: "running", finished_at: null }), ended), null);
});
