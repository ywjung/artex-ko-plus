import {
  dayOf,
  keptPeriod,
  nextReport,
  reportCovering,
  reportHolds,
  reportPeriod,
  reportRange,
} from "./siem-report.ts";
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

test("a period chosen directly opens the shortest report that holds it", () => {
  const at = (day, hour, minute = 0) => new Date(2026, 11, day, hour, minute).toISOString();
  const covering = (start, end) => {
    const report = reportCovering({ start, end }, now);
    return { ...report, whole: reportHolds(report.range, report.day, { start, end }, now) };
  };
  // Within one past day, then over its midnight, then whole days up to a midnight.
  assert.deepEqual(covering(at(20, 9), at(20, 17)), { range: "24h", day: "2026-12-20", whole: true });
  assert.deepEqual(covering(at(19, 23), at(20, 1)), { range: "7d", day: "2026-12-20", whole: true });
  assert.deepEqual(covering(at(14, 0), at(21, 0)), { range: "7d", day: "2026-12-20", whole: true });
  assert.deepEqual(covering(at(13, 23, 59), at(21, 0)), { range: "30d", day: "2026-12-20", whole: true });
  // Up to today, a report counts back from now.
  assert.deepEqual(covering(at(22, 1), at(22, 21)), { range: "24h", day: "2026-12-22", whole: true });
  assert.deepEqual(covering(at(21, 20), at(22, 21)), { range: "7d", day: "2026-12-22", whole: true });
  assert.deepEqual(covering(at(22, 1), at(25, 0)), { range: "24h", day: "2026-12-22", whole: true });
  // Nothing holds 31 days.
  const month = covering(new Date(2026, 10, 20).toISOString(), at(21, 0));
  assert.deepEqual(month, { range: "30d", day: "2026-12-20", whole: false });
});

test("a report holds a period when none of it is before its first or after its last moment", () => {
  const window = { start: new Date(2026, 11, 15, 9).toISOString(), end: new Date(2026, 11, 20, 8).toISOString() };
  const holds = (range, day) => reportHolds(range, day, window, now);
  assert.equal(holds("7d", "2026-12-20"), true);
  assert.equal(holds("24h", "2026-12-20"), false);
  assert.equal(holds("7d", "2026-12-19"), false); // the last night is missing
  assert.equal(holds("7d", "2026-12-21"), true);
  assert.equal(holds("7d", "2026-12-22"), false); // up to now, a week begins at 21:30 on the 15th
  assert.equal(holds("30d", "2026-12-22"), true);
  // The part of a period that is still to come is in no report.
  const open = { start: new Date(2026, 11, 22, 1).toISOString(), end: new Date(2026, 11, 25).toISOString() };
  assert.equal(reportHolds("24h", "2026-12-22", open, now), true);
});

test("a kept report names its days in the time zone it was made for", () => {
  const week = { start: "2026-12-13T15:00:00Z", end: "2026-12-20T15:00:00Z", tz: 540 };
  assert.deepEqual(keptPeriod(week), { first: "2026-12-14", last: "2026-12-20" });
  const month = { start: "2026-11-01T05:00:00Z", end: "2026-12-01T05:00:00Z", tz: -300 };
  assert.deepEqual(keptPeriod(month), { first: "2026-11-01", last: "2026-11-30" });
});

test("the next report is the sooner one, or the one being made", () => {
  const at = Date.parse("2026-12-23T00:00:00Z");
  const weekly = "2026-12-27T16:00:00Z";
  const monthly = "2026-12-31T16:00:00Z";
  assert.equal(nextReport({ weekly: false, monthly: false }, at), undefined);
  assert.deepEqual(nextReport({ next_weekly: weekly, next_monthly: monthly }, at), new Date(weekly));
  assert.equal(nextReport({ next_weekly: weekly, next_monthly: "2026-12-01T00:00:00Z" }, at), "now");
});
