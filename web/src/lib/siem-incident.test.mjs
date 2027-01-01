import {
  applyIncident,
  incidentBar,
  incidentCounts,
  incidentKey,
  incidentRequest,
  incidentShown,
  incidentTail,
  incidentWindow,
  spanParts,
} from "./siem-incident.ts";
import assert from "node:assert/strict";
import test from "node:test";

const incident = (over = {}) => ({
  source_ip: "10.0.0.7",
  start: "2026-12-22T03:00:00Z",
  end: "2026-12-22T03:40:00Z",
  state: "new",
  rules: [
    { rule: "Scanner", first: "2026-12-22T03:00:00Z", last: "2026-12-22T03:10:00Z" },
    { rule: "SQL injection", first: "2026-12-22T03:20:00Z", last: "2026-12-22T03:40:00Z" },
  ],
  ...over,
});

test("only a closed incident leaves the queue", () => {
  const list = ["new", "reopened", "in_progress", "closed"].map((state) => incident({ state }));
  assert.deepEqual(incidentCounts(list), { todo: 3, done: 1, all: 4 });
  assert.deepEqual(
    list.filter((i) => incidentShown(i, "todo")).map((i) => i.state),
    ["new", "reopened", "in_progress"],
  );
});

test("a save names each rule's last match, and a verdict only when closing", () => {
  assert.deepEqual(incidentRequest(incident(), "closed", "test", " 점검 "), {
    source_ip: "10.0.0.7",
    start: "2026-12-22T03:00:00Z",
    end: "2026-12-22T03:40:00Z",
    rules: [
      { rule: "Scanner", last: "2026-12-22T03:10:00Z" },
      { rule: "SQL injection", last: "2026-12-22T03:40:00Z" },
    ],
    status: "closed",
    verdict: "test",
    note: "점검",
  });
  assert.equal(incidentRequest(incident(), "in_progress", "test", "").verdict, "");
});

test("a saved review applies to its incident only", () => {
  const list = [incident({ new: 2, by_groups: true }), incident({ start: "2026-12-21T03:00:00Z" })];
  const history = [{ status: "closed", verdict: "benign", at: "y" }];
  const handling = { detected: "x", started: "y", closed: "y" };
  const saved = {
    source_id: 1,
    source_ip: "10.0.0.7",
    status: "closed",
    verdict: "benign",
    started_at: "x",
    history,
    handling,
  };
  const [first, second] = applyIncident(list, incidentKey(list[0]), saved);
  assert.equal(first.state, "closed");
  assert.equal(first.new, 0);
  assert.equal(first.by_groups, false);
  assert.deepEqual(first.review, { status: "closed", verdict: "benign", started_at: "x" });
  assert.deepEqual([first.history, first.handling], [history, handling]);
  assert.equal(second, list[1]);
});

test("an incident near the end of a past period may go on after it, not now", () => {
  const near = incident({ ongoing: true }); // ends at 03:40
  assert.equal(incidentTail(near, Date.parse("2026-12-22T04:30:00Z")), "ongoing");
  assert.equal(incidentTail(near, Date.parse("2026-12-22T04:41:00Z")), "after");
  assert.equal(incidentTail(incident(), Date.parse("2026-12-22T03:41:00Z")), "");
});

test("the window takes in the last detection", () => {
  assert.deepEqual(incidentWindow(incident()), { from: "2026-12-22T03:00:00Z", to: "2026-12-22T03:40:01.000Z" });
});

test("bars stay inside the incident", () => {
  const i = incident();
  assert.deepEqual(incidentBar(i, i.rules[1].first, i.rules[1].last), { left: 50, width: 50 });
  assert.deepEqual(incidentBar(i, i.end, i.end), { left: 98.5, width: 1.5 });
  assert.deepEqual(incidentBar(incident({ end: i.start }), i.start, i.start), { left: 0, width: 100 });
});

test("spans read in minutes, then hours, then days", () => {
  const at = (seconds) => new Date(Date.parse("2026-12-22T03:00:00Z") + seconds * 1000).toISOString();
  assert.deepEqual(spanParts(at(0), at(59)), { unit: "under", n: 1 });
  assert.deepEqual(spanParts(at(0), at(300)), { unit: "minutes", n: 5 });
  assert.deepEqual(spanParts(at(0), at(9000)), { unit: "hours", n: 2.5 });
  assert.deepEqual(spanParts(at(0), at(48 * 3600 - 60)), { unit: "hours", n: 48 });
  assert.deepEqual(spanParts(at(0), at(60 * 3600)), { unit: "days", n: 2.5 });
});
