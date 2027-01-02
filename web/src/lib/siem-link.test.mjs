import {
  barWindow,
  HUNT_TERM_MAX,
  huntLink,
  parseSiemLink,
  pinnedTrace,
  rangeCovering,
  siemLinkSearch,
  traceSpan,
} from "./siem-link.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("a shared trace survives the round trip", () => {
  const link = {
    source: "1",
    range: "24h",
    index: "practice-juice-shop-*",
    trace: {
      source_ip: "10.210.1.1",
      user_agent: "sqlmap/1.8#stable (https://sqlmap.org)",
      user: "j.o+tag@example.com",
      path: "/rest/user/login?x=1&y=2",
      status: "auth",
      origin: "unverified",
      rule: "ARTEX practice - SQL injection attempt",
      from: "2026-12-21T03:30:00.000Z",
      to: "2026-12-21T04:00:00.000Z",
    },
  };
  assert.deepEqual(parseSiemLink(`?${siemLinkSearch(link)}`), link);
});

test("an open trace without conditions is kept; a closed one is not", () => {
  assert.deepEqual(parseSiemLink("?source=1&trace=1"), { source: "1", trace: {} });
  assert.deepEqual(parseSiemLink("?source=1&source_ip=10.0.0.7"), { source: "1" });
  assert.equal(siemLinkSearch({ source: "1", range: "7d" }), "source=1&range=7d");
});

test("malformed values are dropped, not sent on", () => {
  const long = "a".repeat(1025);
  const link = parseSiemLink(
    `?source=1;drop&range=2y&trace=1&status=5xx;x&origin=root&from=yesterday&to=2026-12-21T04:00:00Z&path=${long}`,
  );
  assert.deepEqual(link, { badPeriod: true, trace: { to: "2026-12-21T04:00:00.000Z" } });
  // A window that ends before it starts keeps only its start.
  assert.deepEqual(parseSiemLink("?trace=1&from=2026-12-21T04:00:00Z&to=2026-12-21T03:00:00Z").trace, {
    from: "2026-12-21T04:00:00.000Z",
  });
});

test("an aged window widens the range to reach it", () => {
  const now = Date.parse("2026-12-21T12:00:00Z");
  assert.equal(rangeCovering("24h", undefined, now), "24h");
  assert.equal(rangeCovering("24h", "2026-12-21T03:00:00Z", now), "24h");
  assert.equal(rangeCovering("1h", "2026-12-21T03:00:00Z", now), "24h");
  // A window copied a few seconds after it was read still fits its range.
  assert.equal(rangeCovering("1h", "2026-12-21T10:59:50Z", now), "1h");
  assert.equal(rangeCovering("1h", "2026-12-21T10:59:20Z", now), "24h");
  assert.equal(rangeCovering("24h", "2026-12-18T03:00:00Z", now), "7d");
  assert.equal(rangeCovering("30d", "2026-12-21T11:30:00Z", now), "30d");
  assert.equal(rangeCovering("1h", "2025-01-01T00:00:00Z", now), "30d");
});

test("a trace asks in a period that holds its window", () => {
  const now = Date.parse("2026-12-21T12:00:00Z");
  assert.equal(traceSpan("1h", { from: "2026-12-21T03:00:00Z" }, now), "24h");
  const chosen = { start: "2026-12-01T01:00:00.000Z", end: "2026-12-01T03:10:00.000Z" };
  assert.equal(traceSpan(chosen, { source_ip: "10.0.0.7" }, now), chosen);
  assert.equal(traceSpan(chosen, { from: "2026-12-01T03:00:00Z", to: "2026-12-01T03:10:00Z" }, now), chosen);
  // An incident may end, and an attacker sign in, after the end of a chosen period.
  assert.deepEqual(traceSpan(chosen, { from: "2026-12-01T03:00:00Z", to: "2026-12-01T03:25:01.000Z" }, now), {
    start: "2026-12-01T03:00:00Z",
    end: "2026-12-01T03:25:01.000Z",
  });
  // The requests after a sign-in have no end: an hour of them.
  assert.deepEqual(traceSpan(chosen, { from: "2026-12-01T03:25:00Z" }, now), {
    start: "2026-12-01T03:25:00Z",
    end: "2026-12-01T04:25:00.000Z",
  });
  assert.equal(traceSpan(chosen, { from: "2026-12-01T01:30:00Z" }, now), chosen);
  // Nothing is asked of the future.
  const today = { start: "2026-12-21T10:00:00.000Z", end: "2026-12-21T11:30:00.000Z" };
  assert.deepEqual(traceSpan(today, { from: "2026-12-21T11:40:00Z" }, now), {
    start: "2026-12-21T11:40:00Z",
    end: "2026-12-21T12:00:00.000Z",
  });
});

test("a shared trace is pinned to the window the server read", () => {
  const start = "2026-12-20T12:00:00Z";
  const end = "2026-12-21T12:00:00Z";
  assert.deepEqual(pinnedTrace({ source_ip: "10.0.0.7" }, start, end), { source_ip: "10.0.0.7", from: start, to: end });
  const bar = { from: "2026-12-21T03:30:00Z", to: "2026-12-21T04:00:00Z" };
  assert.deepEqual(pinnedTrace(bar, bar.from, bar.to), bar);
  // A window asked to end after "now" was read up to now: the link keeps that.
  assert.deepEqual(pinnedTrace({ from: start, to: "2026-12-21T12:30:00Z" }, start, end), { from: start, to: end });
});

test("a bar's window is cut to the period its chart counted", () => {
  const start = "2026-12-20T12:07:23.000Z";
  const end = "2026-12-21T12:07:23.000Z";
  const step = 30 * 60_000;
  // First bar: aligned to the clock boundary, before the period.
  assert.deepEqual(barWindow("2026-12-20T12:00:00.000Z", step, start, end), {
    from: start,
    to: "2026-12-20T12:30:00.000Z",
  });
  // A bar inside the period is left as it is.
  assert.deepEqual(barWindow("2026-12-21T03:30:00.000Z", step, start, end), {
    from: "2026-12-21T03:30:00.000Z",
    to: "2026-12-21T04:00:00.000Z",
  });
  // Last bar: still filling, so it ends where the period ends.
  assert.deepEqual(barWindow("2026-12-21T12:00:00.000Z", step, start, end), {
    from: "2026-12-21T12:00:00.000Z",
    to: end,
  });
});

test("a hunt link carries its scope and clips a long question", () => {
  const start = Date.parse("2026-12-22T03:00:00Z");
  const hunt = { source: "1", term: "가".repeat(HUNT_TERM_MAX + 1), start, end: start + 60_000 };
  const params = new URL(huntLink({ ...hunt, target: "juice-shop:3000" }), "http://x").searchParams;
  assert.equal(Array.from(params.get("term")).length, HUNT_TERM_MAX);
  assert.ok(params.get("term").endsWith("…"));
  assert.equal(params.get("from"), "siem");
  assert.equal(params.get("target"), "juice-shop:3000");
  assert.equal(params.get("end"), "2026-12-22T03:01:00.000Z");
  assert.equal(params.has("path"), false);
  assert.equal(params.has("research_term"), false);
  const named = new URL(huntLink({ ...hunt, researchTerm: "SQL injection" }), "http://x").searchParams;
  assert.equal(named.get("research_term"), "SQL injection");
});

test("a notice's report is read, and is not part of the view", () => {
  const link = parseSiemLink("?source=1&report=12");
  assert.deepEqual(link, { source: "1", report: "12" });
  assert.equal(siemLinkSearch(link), "source=1");
  assert.equal(parseSiemLink("?source=1&report=1e3").report, undefined);
});

test("a custom window survives the round trip", () => {
  const link = {
    source: "1",
    index: "practice-juice-shop-*",
    custom: { start: "2026-12-20T00:00:00.000Z", end: "2026-12-26T00:00:00.000Z" },
  };
  assert.deepEqual(parseSiemLink(`?${siemLinkSearch(link)}`), link);
  assert.equal(
    siemLinkSearch({ source: "1", custom: { start: "2026-12-20T00:00:00.000Z", end: "2026-12-26T00:00:00.000Z" } }),
    "source=1&range=custom&start=2026-12-20T00%3A00%3A00.000Z&end=2026-12-26T00%3A00%3A00.000Z",
  );
});

test("a malformed custom window is dropped, a preset still read", () => {
  const dropped = { badPeriod: true };
  assert.deepEqual(parseSiemLink("?source=1&range=custom&start=2026-12-20T00:00:00Z"), { source: "1", ...dropped });
  assert.deepEqual(parseSiemLink("?range=custom&start=2026-12-20T00:00:00Z&end=2026-12-19T00:00:00Z"), dropped);
  assert.deepEqual(parseSiemLink("?range=custom&start=2026-11-01T00:00:00Z&end=2026-12-20T00:00:00Z"), dropped);
  assert.equal(parseSiemLink("?range=24h").range, "24h");
});

test("a period that cannot be used is told apart from none", () => {
  const custom = (start, end) => parseSiemLink(`?source=1&range=custom&start=${start}&end=${end}`);
  const bad = { source: "1", badPeriod: true };
  assert.deepEqual(custom("2026-11-01T00:00:00Z", "2026-12-21T00:00:00Z"), bad); // over 31 days
  assert.deepEqual(custom("yesterday", "2026-12-21T00:00:00Z"), bad);
  assert.deepEqual(custom("2026-12-21T00:00:00Z", "2026-12-20T00:00:00Z"), bad);
  assert.deepEqual(parseSiemLink("?source=1&range=2y"), bad);
  assert.deepEqual(parseSiemLink("?source=1"), { source: "1" });
  assert.equal(siemLinkSearch({ source: "1", range: "24h", badPeriod: true }), "source=1&range=24h");
});
