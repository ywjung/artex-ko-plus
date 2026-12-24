import { cvssRating, dayAfter, dayOf, daysLeft, dueState, endOfDay } from "./finding-triage.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("a picked day lasts until its end where the user is", () => {
  assert.equal(endOfDay("2026-12-31"), new Date(2026, 11, 31, 23, 59, 59).toISOString());
  assert.equal(dayOf(endOfDay("2028-02-29")), "2028-02-29");
  for (const wrong of ["", "2026-02-30", "31.12.2026", "2026-12-31T00:00:00Z"])
    assert.equal(endOfDay(wrong), undefined, wrong);
  assert.equal(dayAfter(30, new Date(2026, 11, 24, 23, 59)), "2027-01-23");
});

test("a deadline counts calendar days, and is over when its moment is", () => {
  const now = new Date(2026, 11, 24, 15, 0);
  const at = (day, hour) => new Date(2026, 11, day, hour).toISOString();
  assert.equal(daysLeft(at(25, 1), now), 1);
  assert.deepEqual(dueState(at(24, 23), now), { state: "soon", days: 0 });
  assert.deepEqual(dueState(at(24, 9), now), { state: "overdue", days: 0 });
  assert.deepEqual(dueState(at(20, 23), now), { state: "overdue", days: 4 });
  assert.deepEqual(dueState(at(31, 15), now), { state: "soon", days: 7 });
  assert.deepEqual(dueState(at(31, 16), now), { state: "later", days: 7 });
});

test("a CVSS score is rated at the borders of the specification", () => {
  const rated = [0, 0.1, 3.9, 4, 6.9, 7, 8.9, 9, 10].map(cvssRating);
  assert.deepEqual(rated, [undefined, "low", "low", "medium", "medium", "high", "high", "critical", "critical"]);
});
