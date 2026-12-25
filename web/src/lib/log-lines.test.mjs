import { LOG_LINES_MAX, mergeLogLine } from "./log-lines.ts";
import assert from "node:assert/strict";
import test from "node:test";

const line = (seq, text, over = {}) => ({
  seq,
  ts: `2026-12-25T00:00:${String(seq).padStart(2, "0")}Z`,
  level: "info",
  tag: "srv",
  text,
  ...over,
});

test("a line the stream sends again is shown once", () => {
  const shown = [line(1, "one"), line(2, "two")];
  assert.equal(mergeLogLine(shown, line(2, "two")), shown);
  assert.deepEqual(
    mergeLogLine(shown, line(3, "three")).map((l) => l.text),
    ["one", "two", "three"],
  );
});

test("after the server restarts its numbering starts over, and the new lines are still shown", () => {
  const shown = [line(1, "one"), line(2, "two"), line(3, "three")];
  // The restarted server calls its first new line 1 again.
  const fresh = { ...line(1, "started again"), ts: "2026-12-25T00:05:00Z" };
  assert.deepEqual(
    mergeLogLine(shown, fresh).map((l) => l.text),
    ["one", "two", "three", "started again"],
  );
});

test("a line read back from the database is the one already on screen", () => {
  const shown = [line(1, "one"), line(2, "two")];
  // Same line, renumbered by the restarted server and now with its database id.
  const restored = { ...line(2, "two"), seq: 1, db_id: 77 };
  assert.equal(mergeLogLine(shown, restored), shown);
  const stored = [{ ...line(1, "one"), db_id: 76 }];
  assert.equal(mergeLogLine(stored, { ...line(9, "one"), db_id: 76 }), stored);
  assert.equal(mergeLogLine(stored, { ...line(9, "other"), db_id: 78 }).length, 2);
});

test("older lines loaded by hand are not cut off by the next live line", () => {
  const shown = Array.from({ length: LOG_LINES_MAX - 1 }, (_, i) => line(i + 1, `l${i + 1}`, { ts: `t${i + 1}` }));
  const next = mergeLogLine(shown, line(LOG_LINES_MAX, "newest", { ts: "tn" }));
  assert.equal(next.length, LOG_LINES_MAX);
  assert.equal(next[0].text, "l1");
  assert.equal(mergeLogLine(next, line(LOG_LINES_MAX + 1, "more", { ts: "tm" }))[0].text, "l2");
});
