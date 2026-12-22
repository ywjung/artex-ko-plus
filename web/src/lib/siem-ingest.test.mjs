import { elapsed, ingestName, ingestProblems } from "./siem-ingest.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("elapsed picks minutes, hours, then days", () => {
  const now = Date.UTC(2026, 11, 22, 12, 0, 0);
  const ago = (ms) => elapsed(now - ms, now);
  assert.deepEqual(ago(-60_000), { unit: "minutes", n: 0 });
  assert.deepEqual(ago(59_000), { unit: "minutes", n: 0 });
  assert.deepEqual(ago(59 * 60_000), { unit: "minutes", n: 59 });
  assert.deepEqual(ago(60 * 60_000), { unit: "hours", n: 1 });
  assert.deepEqual(ago(47 * 3_600_000 + 59 * 60_000), { unit: "hours", n: 47 });
  assert.deepEqual(ago(48 * 3_600_000), { unit: "days", n: 2 });
  assert.deepEqual(ago(30 * 86_400_000), { unit: "days", n: 30 });
});

test("ingestProblems counts stopped and unreadable streams", () => {
  const s = (status) => ({ stream: status, kind: "audit", status, active_hours: 0, count: 0, watched: false });
  assert.deepEqual(
    ingestProblems([s("receiving"), s("stopped"), s("stopped"), s("error"), s("sporadic"), s("empty")]),
    {
      stopped: 2,
      failed: 1,
    },
  );
  assert.deepEqual(ingestProblems([]), { stopped: 0, failed: 0 });
});

test("ingestName prefers the stream's label", () => {
  assert.equal(ingestName({ stream: "logs-* · web", label: "웹" }), "웹");
  assert.equal(ingestName({ stream: "logs-* · web", label: "" }), "logs-* · web");
  assert.equal(ingestName({ stream: "logs-*" }), "logs-*");
});
