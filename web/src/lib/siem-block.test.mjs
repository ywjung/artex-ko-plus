import { practiceBlockFor, practiceBlockStatus } from "./siem-block.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const block = (over = {}) => ({
  id: 1,
  ip: "10.0.0.7",
  reason: "",
  approved_from: "local",
  created_at: "2026-12-22T00:00:00Z",
  until: "2026-12-23T00:00:00Z",
  applied: true,
  ...over,
});

test("practiceBlockStatus says whether the proxy took a block up", () => {
  assert.equal(practiceBlockStatus(block({ applied: false }), true), "pending");
  assert.equal(practiceBlockStatus(block({ applied: false, applied_at: "2026-12-22T00:00:02Z" }), true), "dropped");
  // A proxy that cannot be asked says nothing either way.
  assert.equal(practiceBlockStatus(block({ applied: false, applied_at: "2026-12-22T00:00:02Z" }), false), "unknown");
  assert.equal(practiceBlockStatus(block({ applied_at: "2026-12-22T00:00:02Z" }), true), "applied");
});

test("practiceBlockStatus reads the logs since the block held", () => {
  const applied = { applied_at: "2026-12-22T00:00:02Z" };
  assert.equal(practiceBlockStatus(block({ ...applied, effect: { total: 0, blocked: 0, passed: 0 } }), true), "quiet");
  assert.equal(practiceBlockStatus(block({ ...applied, effect: { total: 4, blocked: 4, passed: 0 } }), true), "held");
  assert.equal(practiceBlockStatus(block({ ...applied, effect: { total: 5, blocked: 4, passed: 1 } }), true), "passed");
});

test("practiceBlockFor finds the block on an address", () => {
  const list = [block(), block({ id: 2, ip: "10.0.0.9" })];
  assert.equal(practiceBlockFor(list, "10.0.0.9")?.id, 2);
  assert.equal(practiceBlockFor(list, "10.0.0.8"), undefined);
});
