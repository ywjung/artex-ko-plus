import { applySaved, triageCounts, triageRequest, triageShown, verdictSummary } from "./siem-triage.ts";
import assert from "node:assert/strict";
import test from "node:test";

const group = (state, extra = {}) => ({
  rule: "SQL injection attempt",
  level: "high",
  source_ip: "10.0.0.7",
  count: 3,
  first: "2026-12-22T03:00:00Z",
  last: "2026-12-22T03:05:00Z",
  state,
  ...extra,
});

test("to do is what nobody closed, and what reopened", () => {
  const groups = ["new", "reopened", "in_progress", "closed", "artex"].map((s) => group(s));
  assert.deepEqual(
    groups.filter((g) => triageShown(g, "todo")).map((g) => g.state),
    ["new", "reopened", "in_progress"],
  );
  assert.deepEqual(
    groups.filter((g) => triageShown(g, "done")).map((g) => g.state),
    ["closed", "artex"],
  );
  assert.deepEqual(triageCounts(groups), { todo: 3, done: 2, all: 5 });
});

test("a save covers each group's last match, and a verdict only on close", () => {
  const groups = [group("new"), group("new", { source_ip: "", last: "2026-12-22T04:00:00Z" })];
  assert.deepEqual(triageRequest(groups, "closed", "false_positive", "  사내 점검 "), {
    groups: [
      { rule: "SQL injection attempt", source_ip: "10.0.0.7", reviewed_through: "2026-12-22T03:05:00Z" },
      { rule: "SQL injection attempt", source_ip: "", reviewed_through: "2026-12-22T04:00:00Z" },
    ],
    status: "closed",
    verdict: "false_positive",
    note: "사내 점검",
  });
  assert.equal(triageRequest(groups, "in_progress", "false_positive", "").verdict, "");
});

test("a saved review sets the group's state and clears what was new", () => {
  const groups = [group("reopened", { new: 2 }), group("new", { source_ip: "10.0.0.8" })];
  const saved = [
    {
      source_id: 1,
      rule: "SQL injection attempt",
      source_ip: "10.0.0.7",
      status: "closed",
      verdict: "true_positive",
      reviewed_through: "2026-12-22T03:05:00Z",
      updated_at: "2026-12-22T05:00:00Z",
    },
  ];
  const [closed, untouched] = applySaved(groups, saved);
  assert.equal(closed.state, "closed");
  assert.equal(closed.new, 0);
  assert.deepEqual(closed.triage, {
    status: "closed",
    verdict: "true_positive",
    reviewed_through: "2026-12-22T03:05:00Z",
    updated_at: "2026-12-22T05:00:00Z",
  });
  assert.equal(untouched, groups[1]);
});

test("the verdict summary lists the counted verdicts in order", () => {
  const label = (v) => ({ true_positive: "실제 공격", false_positive: "오탐", benign: "정상", test: "검증" })[v];
  const order = ["true_positive", "false_positive", "benign", "test"];
  assert.equal(
    verdictSummary({ false_positive: 1, true_positive: 2, benign: 0 }, label, order),
    "실제 공격 2 · 오탐 1",
  );
  assert.equal(verdictSummary(undefined, label, order), "");
});
