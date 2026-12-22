import { dayOf, reportPeriod, reportRange } from "./siem-report.ts";
import assert from "node:assert/strict";
import test from "node:test";

const now = new Date(2026, 11, 22, 21, 30);

test("a past day ends the period at its midnight, and covers whole days", () => {
  assert.deepEqual(reportPeriod("7d", "2026-12-20", now), {
    until: new Date(2026, 11, 21).toISOString(),
    first: "2026-12-14",
    last: "2026-12-20",
  });
  // Across a month's end.
  assert.equal(reportPeriod("30d", "2026-11-30", now).first, "2026-11-01");
  assert.equal(reportPeriod("24h", "2026-11-30", now).first, "2026-11-30");
  assert.equal(reportPeriod("24h", "2026-11-30", now).until, new Date(2026, 11, 1).toISOString());
});

test("today, a day to come and no day all run up to now", () => {
  assert.equal(dayOf(now), "2026-12-22");
  for (const day of ["2026-12-22", "2026-12-23", "", "next week"]) assert.deepEqual(reportPeriod("7d", day, now), {});
});

test("an hour's view opens a week's report", () => {
  assert.equal(reportRange("1h"), "7d");
  assert.equal(reportRange("30d"), "30d");
});
