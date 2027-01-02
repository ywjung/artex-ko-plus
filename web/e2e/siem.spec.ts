import { expect, type Page } from "@playwright/test";

import type { SecuritySource } from "../src/lib/security-api";
import type {
  SiemAnomalyMute,
  SiemBucket,
  SiemEvent,
  SiemIncidentRequest,
  SiemIncidentSaved,
  SiemOverview,
  SiemPracticeBlock,
  SiemPracticeBlockRequest,
  SiemPracticeBlocks,
  SiemReports,
  SiemTrace,
  SiemTraceEvents,
  SiemTriageRequest,
  SiemTriageSaved,
  SiemVerdict,
} from "../src/lib/siem-api";
import { dimTexts, LOOKS, wear } from "./contrast";
import { type ApiCall, fakeApi, test } from "./fake-api";
import { readFile } from "node:fs/promises";

// The SIEM overview (Defensive → SIEM 개요) against a fake API: what the
// screen asks for and what it does with the answers.

const NOW = Date.parse("2026-12-21T12:00:00Z");
const MIN = 60_000;
const iso = (ms: number) => new Date(ms).toISOString();
const START = NOW - 24 * 60 * MIN;
const SPIKE = START + 40 * 30 * MIN; // the bar the request spike is in

const source: SecuritySource = {
  id: "1",
  name: "실습 OpenSearch",
  revision: 1,
  enabled: true,
  credential_set: true,
  updated_at: iso(NOW),
  config: {
    type: "opensearch",
    base_url: "https://search.example.test:9200",
    streams: [{ index: "web-audit", sourcetype: "", kind: "audit" }],
    correlation_field: "artex_verification_id",
    action_field: "action",
    tls_fingerprint: "",
  },
};

const fields = {
  timestamp: "@timestamp",
  dataset: "event.dataset",
  path: "path",
  method: "method",
  status: "status",
  source_ip: "source_ip",
  user_agent: "user_agent",
  action: "",
  run: "",
};

const buckets = (from: number, step: number, n: number, total: (i: number) => number): SiemBucket[] =>
  Array.from({ length: n }, (_, i) => ({
    time: iso(from + i * step),
    total: total(i),
    client_errors: 0,
    server_errors: 0,
  }));

const overview: SiemOverview = {
  range: "24h",
  start: iso(START),
  end: iso(NOW),
  interval: "30m",
  indexes: ["web-audit"],
  fields,
  approximate: false,
  warnings: [],
  alerts: null,
  ingest: [
    {
      stream: "web-audit",
      label: "웹 감사",
      kind: "audit",
      status: "stopped",
      severity: "high",
      last: iso(NOW - 7 * 60 * MIN),
      active_hours: 24,
      count: 2400,
      watched: true,
      quiet_minutes: 60,
    },
    {
      stream: "waf-alerts · waf.alert",
      kind: "alert",
      status: "sporadic",
      last: iso(NOW - 3 * 24 * 60 * MIN),
      active_hours: 4,
      count: 50,
      watched: false,
    },
    {
      stream: "app-audit",
      kind: "audit",
      status: "receiving",
      last: iso(NOW - 5 * MIN),
      active_hours: 20,
      count: 999,
      watched: true,
      quiet_minutes: 180,
    },
    {
      stream: "gone-*",
      kind: "audit",
      status: "error",
      active_hours: 0,
      count: 0,
      watched: false,
      error: "인덱스가 없습니다",
    },
  ],
  logs: {
    streams: ["web-audit"],
    total: 1820,
    sources: 3,
    client_errors: 160,
    server_errors: 0,
    auth_failures: 150,
    runs: null,
    artex: null,
    unverified: null,
    timeline: buckets(START, 30 * MIN, 48, (i) => (i === 40 ? 900 : 20)),
    status: [
      { key: "200", count: 1660 },
      { key: "401", count: 150 },
    ],
    methods: [{ key: "GET", count: 1820 }],
    paths: [{ key: "/rest/user/login", count: 300 }],
    top_sources: [
      { key: "10.0.0.7", count: 1200 },
      { key: "10.0.0.8", count: 620 },
    ],
    user_agents: [{ key: "sqlmap/1.8", count: 40 }],
    actions: [],
    auth_sources: [{ key: "10.0.0.7", count: 150 }],
    run_list: [],
    recent: [],
    anomalies: [
      { kind: "request_spike", severity: "high", time: iso(SPIKE), count: 900, baseline: 20 },
      { kind: "auth_failures", severity: "high", subject: "10.0.0.7", count: 150 },
      {
        kind: "attack_tool",
        severity: "medium",
        subject: "sqlmap/1.8",
        count: 40,
        sources: [{ key: "10.0.0.7", count: 40 }],
      },
    ],
    anomaly_checks: ["request_spike", "error_spike", "auth_failures", "path_scan", "attack_tool"],
  },
  detections: {
    streams: ["web-audit"],
    total: 3,
    truncated: false,
    missing: 1,
    timeline: buckets(START, 30 * MIN, 48, (i) => (i === 40 ? 3 : 0)),
    rules: [
      {
        name: "Scanner user agent",
        level: "medium",
        count: 3,
        last: iso(SPIKE + 5 * MIN),
        artex: 1,
        unverified: 1,
        sources: [{ key: "10.0.0.7", count: 3 }],
        outcomes: { ok: 2, rejected: 1 },
      },
    ],
    levels: [{ key: "medium", count: 3 }],
    tactics: [],
    techniques: [],
    sources: [{ key: "10.0.0.7", count: 3 }],
    recent: [],
    groups: [
      {
        rule: "Scanner user agent",
        level: "medium",
        source_ip: "10.0.0.9",
        count: 4,
        first: iso(SPIKE - 60 * MIN),
        last: iso(SPIKE + 2 * MIN),
        state: "reopened",
        new: 2,
        triage: {
          status: "closed",
          verdict: "true_positive",
          note: "차단 요청함",
          reviewed_through: iso(SPIKE - 30 * MIN),
          updated_at: iso(SPIKE - 20 * MIN),
        },
      },
      {
        rule: "Scanner user agent",
        level: "medium",
        source_ip: "10.0.0.7",
        count: 2,
        first: iso(SPIKE),
        last: iso(SPIKE + 5 * MIN),
        unverified: 1,
        paths: [{ key: "/rest/products/search", count: 2 }],
        state: "new",
        outcomes: { ok: 2 },
      },
      {
        rule: "Scanner user agent",
        level: "medium",
        source_ip: "10.0.0.8",
        count: 1,
        first: iso(SPIKE + MIN),
        last: iso(SPIKE + MIN),
        artex: 1,
        state: "artex",
      },
    ],
    // 10.0.0.7 scanned, then its injection was answered 2xx with far more
    // than the path usually returns; 10.0.0.5 only scanned paths (an anomaly,
    // no detection); 10.0.0.8 is ARTEX's own diagnosis.
    attackers: [
      {
        source_ip: "10.0.0.7",
        stage: "success",
        level: "high",
        recon: iso(SPIKE),
        attempt: iso(SPIKE + 2 * MIN),
        success: iso(SPIKE + 3 * MIN),
        last: iso(SPIKE + 5 * MIN),
        detections: 5,
        outcomes: { ok: 4, rejected: 1, success: 2, large: 1 },
        rules: [
          { key: "Scanner user agent", count: 3 },
          { key: "SQL injection attempt", count: 2 },
        ],
        risk: { score: 98, level: "high", detections: 48, anomalies: 0, success: 50 },
      },
      {
        source_ip: "10.0.0.5",
        stage: "recon",
        detections: 0,
        outcomes: {},
        rules: [],
        anomalies: ["path_scan"],
        risk: { score: 15, level: "low", detections: 0, anomalies: 15, success: 0 },
      },
      {
        source_ip: "10.0.0.8",
        stage: "attempt",
        level: "high",
        attempt: iso(SPIKE + MIN),
        last: iso(SPIKE + MIN),
        detections: 1,
        outcomes: { rejected: 1 },
        rules: [{ key: "SQL injection attempt", count: 1 }],
        artex: 1,
        risk: { score: 0, level: "low", detections: 0, anomalies: 0, success: 0 },
      },
    ],
    attacker_total: 4,
    // One sitting of 10.0.0.7 went from a scan to an answered injection; the
    // other address was only refused.
    incidents: [
      {
        source_ip: "10.0.0.7",
        start: iso(SPIKE),
        end: iso(SPIKE + 5 * MIN),
        count: 5,
        stage: "success",
        level: "high",
        recon: iso(SPIKE),
        attempt: iso(SPIKE + 2 * MIN),
        success: iso(SPIKE + 3 * MIN),
        outcomes: { ok: 4, rejected: 1, success: 2, large: 1 },
        risk: { score: 98, level: "high", detections: 48, anomalies: 0, success: 50 },
        chain: { recon: iso(SPIKE), attempt: iso(SPIKE + 2 * MIN), success: iso(SPIKE + 3 * MIN) },
        rules: [
          {
            rule: "Scanner user agent",
            level: "medium",
            stage: "recon",
            count: 3,
            first: iso(SPIKE),
            last: iso(SPIKE + 4 * MIN),
            outcomes: { ok: 2, rejected: 1 },
          },
          {
            rule: "SQL injection attempt",
            level: "high",
            stage: "success",
            count: 2,
            first: iso(SPIKE + 2 * MIN),
            last: iso(SPIKE + 5 * MIN),
            success: iso(SPIKE + 3 * MIN),
            outcomes: { ok: 2, success: 2, large: 1 },
          },
        ],
        paths: [{ key: "/rest/products/search", count: 4 }],
        target: "juice-shop:3000",
        state: "new",
      },
      {
        source_ip: "10.0.0.9",
        start: iso(START + 10 * MIN),
        end: iso(START + 10 * MIN),
        cut: true,
        count: 1,
        stage: "attempt",
        level: "high",
        attempt: iso(START + 10 * MIN),
        outcomes: { rejected: 1 },
        risk: { score: 30, level: "medium", detections: 30, anomalies: 0, success: 0 },
        rules: [
          {
            rule: "SQL injection attempt",
            level: "high",
            stage: "attempt",
            count: 1,
            first: iso(START + 10 * MIN),
            last: iso(START + 10 * MIN),
            outcomes: { rejected: 1 },
          },
        ],
        paths: [],
        state: "closed",
        by_groups: true,
        review: {
          status: "closed",
          verdict: "benign",
          started_at: iso(START + 10 * MIN),
          reviewed_through: iso(START + 10 * MIN),
          updated_at: iso(START + 30 * MIN),
        },
        // Closed by its groups: when is known, who took it up is not.
        handling: { detected: iso(START + 10 * MIN), closed: iso(START + 30 * MIN) },
      },
    ],
    incident_total: 2,
    size_field: "response_bytes",
    // ARTEX's diagnosis set off the scanner rule; the injection rule matched
    // others only; the traversal rule never matched in the range.
    coverage: {
      detectors: 1,
      rules: 4,
      read: true,
      techniques: [
        {
          id: "T1595.002",
          tactics: ["reconnaissance"],
          status: "validated",
          rules: [{ id: "r1", name: "Scanner user agent", level: "medium", count: 3, artex: 1 }],
        },
        {
          id: "T1190",
          tactics: ["initial_access"],
          status: "detected",
          rules: [{ id: "r2", name: "SQL injection attempt", level: "high", count: 2 }],
        },
        {
          id: "T1083",
          tactics: ["discovery"],
          status: "rule",
          rules: [{ id: "r3", name: "Path traversal attempt", level: "medium" }],
        },
      ],
      untagged: [{ id: "r4", name: "Odd header", level: "low" }],
    },
  },
};

const STATE_OF = { open: "new", in_progress: "in_progress", closed: "closed" } as const;

// The overview as the server answers once reviews are saved: each group takes
// its review, and a rule counts its closed groups' verdicts.
function reviewed(base: SiemOverview, reviews: Map<string, SiemTriageSaved>): SiemOverview {
  const detections = base.detections;
  if (!detections || reviews.size === 0) return base;
  const groups = detections.groups.map((g) => {
    const r = reviews.get(g.source_ip);
    if (!r) return g;
    const { source_id: _id, rule: _rule, source_ip: _ip, ...triage } = r;
    return { ...g, state: STATE_OF[r.status], new: 0, triage };
  });
  const verdicts: Partial<Record<SiemVerdict, number>> = {};
  for (const r of reviews.values()) if (r.verdict) verdicts[r.verdict] = (verdicts[r.verdict] ?? 0) + 1;
  return {
    ...base,
    detections: { ...detections, groups, rules: detections.rules.map((rule) => ({ ...rule, verdicts })) },
  };
}

// The spike bar's requests: 150, one every 10 seconds back from its end.
const TRACE_TOTAL = 150;
const traceEvents: SiemEvent[] = Array.from({ length: TRACE_TOTAL }, (_, i) => ({
  time: iso(SPIKE + 30 * MIN - 5000 - i * 10_000),
  index: "web-audit",
  method: "GET",
  path: `/rest/products/${i}`,
  status: "200",
  source_ip: "10.0.0.7",
}));

function trace(call: ApiCall, events: SiemEvent[], next?: string): SiemTrace {
  // Without a window of its own, a directly-chosen period is read whole.
  const from = call.query.get("from") ?? call.query.get("start") ?? iso(SPIKE);
  const to = call.query.get("to") ?? call.query.get("end") ?? iso(SPIKE + 30 * MIN);
  return {
    range: "24h",
    start: from,
    end: to,
    interval: "1m",
    filter: { source_ip: call.query.get("source_ip") ?? undefined, rule: call.query.get("rule") ?? undefined },
    fields,
    streams: ["web-audit"],
    total: TRACE_TOTAL,
    artex: null,
    unverified: null,
    timeline: buckets(Date.parse(from), MIN, 30, () => 5),
    status_classes: true,
    status: [{ key: "200", count: TRACE_TOTAL }],
    methods: [{ key: "GET", count: TRACE_TOTAL }],
    paths: [],
    sources: [{ key: "10.0.0.7", count: TRACE_TOTAL }],
    user_agents: [],
    users: [],
    actions: [],
    targets: [],
    events,
    next,
    discover: [],
    approximate: false,
    warnings: [],
  };
}

// The screen's own calls; mutes is the rule list the fake keeps, reviews the
// detection reviews by source address, blocks the practice proxy's blocks.
function withIncident(o: SiemOverview, saved?: SiemIncidentSaved): SiemOverview {
  if (!saved || !o.detections?.incidents) return o;
  const { source_id: _id, source_ip, history, handling, ...review } = saved;
  const incidents = o.detections.incidents.map((i) =>
    i.source_ip === source_ip ? { ...i, state: STATE_OF[saved.status], new: 0, review, history, handling } : i,
  );
  return { ...o, detections: { ...o.detections, incidents } };
}

function siemApi(
  mutes: SiemAnomalyMute[],
  reviews: Map<string, SiemTriageSaved>,
  blocks: SiemPracticeBlocks,
  base: SiemOverview,
) {
  let incident: SiemIncidentSaved | undefined;
  const kept: SiemReports = { schedule: { weekly: false, monthly: false }, reports: [] };
  return (call: ApiCall) => {
    const { method, path } = call;
    if (method === "GET" && path === "/purple/practice-blocks") return { json: blocks };
    if (method === "POST" && path === "/purple/practice-blocks") {
      const body = call.body as SiemPracticeBlockRequest;
      const applied = iso(NOW);
      const block: SiemPracticeBlock = {
        id: 5,
        ip: body.ip,
        source_id: body.source_id,
        reason: body.reason,
        approved_from: "local",
        created_at: iso(NOW),
        until: iso(NOW + body.hours * 60 * MIN),
        applied: true,
        applied_at: applied,
      };
      // Read back, the logs since show the address's requests were blocked.
      blocks.blocks.splice(0, blocks.blocks.length, { ...block, effect: { total: 3, blocked: 3, passed: 0 } });
      return { status: 201, json: { block, proxy: blocks.proxy } };
    }
    if (method === "DELETE" && path === "/purple/practice-blocks/5") {
      blocks.blocks.splice(0);
      return { json: { block: {} } };
    }
    if (method === "GET" && path === "/purple/sources") return { json: { sources: [source] } };
    if (method === "GET" && path === "/purple/sources/1/overview") {
      return { json: withIncident(reviewed(base, reviews), incident) };
    }
    if (method === "PUT" && path === "/purple/sources/1/triage") {
      const body = call.body as SiemTriageRequest;
      const saved = body.groups.map((g) => ({
        ...g,
        source_id: 1,
        status: body.status,
        ...(body.verdict ? { verdict: body.verdict } : {}),
        ...(body.note ? { note: body.note } : {}),
        updated_at: iso(NOW),
      }));
      for (const r of saved) reviews.set(r.source_ip, r);
      return { json: saved };
    }
    if (method === "GET" && path === "/purple/sources/1/rule-examples") {
      const event = { event_kind: "audit", method: "GET", path: "/robots.txt", status: 200, user_agent: "curl/8.7.1" };
      const search = { ...event, path: "/rest/products/search", query: "q=order by price" };
      return {
        json: {
          examples: [
            { event, count: 2, last: iso(SPIKE + 5 * MIN) },
            { event: search, count: 1, last: iso(SPIKE + 4 * MIN) },
          ],
          distinct: 2,
          requests: 3,
          sources: 1,
          warnings: ["요청이 많아 최근 1000건에서만 골랐습니다"],
        },
      };
    }
    if (method === "GET" && path === "/purple/sources/1/report") {
      const html = call.query.get("format") === "html";
      return {
        body: html ? "<!DOCTYPE html><title>r</title><h1>SIEM 기간 보고서</h1>" : "# SIEM 기간 보고서\n",
        contentType: html ? "text/html; charset=utf-8" : "text/markdown; charset=utf-8",
      };
    }
    if (method === "GET" && path === "/purple/sources/1/reports") {
      const now = { json: structuredClone(kept) };
      // Switched on, last week's report is ready by the next look.
      if (kept.schedule.weekly && kept.reports.length === 0) {
        kept.schedule.next_weekly = iso(Date.UTC(2026, 11, 27, 16));
        kept.reports.push({
          id: 12,
          kind: "weekly",
          start: iso(Date.UTC(2026, 11, 13, 15)),
          end: iso(Date.UTC(2026, 11, 20, 15)),
          tz: 540,
          created_at: iso(NOW),
        });
      }
      return now;
    }
    if (method === "PUT" && path === "/purple/sources/1/reports/schedule") {
      const { weekly, monthly } = call.body as { weekly: boolean; monthly: boolean };
      kept.schedule = { weekly, monthly, next_weekly: weekly ? iso(NOW - 60 * MIN) : undefined };
      return { json: kept.schedule };
    }
    if (method === "GET" && path === "/purple/sources/1/reports/12") {
      kept.reports[0].opened_at = iso(NOW);
      return { body: "# SIEM 주간 보고서\n", contentType: "text/markdown; charset=utf-8" };
    }
    if (method === "DELETE" && path === "/purple/sources/1/reports/12") {
      kept.reports = [];
      kept.schedule = { weekly: false, monthly: false };
      return { status: 204 };
    }
    if (method === "PUT" && path === "/purple/sources/1/incidents") {
      const { start, end, rules: _rules, ...body } = call.body as SiemIncidentRequest;
      const { status, note } = body;
      const verdict = body.verdict || undefined;
      incident = {
        ...body,
        verdict,
        source_id: 1,
        started_at: start,
        reviewed_through: end,
        updated_at: iso(NOW),
        history: [
          { status: "in_progress", note: "확인 중", at: iso(SPIKE + 15 * MIN) },
          { status, verdict, note, at: iso(NOW) },
        ],
        handling: { detected: start, started: iso(SPIKE + 15 * MIN), closed: iso(NOW) },
      };
      return { json: incident };
    }
    if (method === "GET" && path === "/purple/sources/1/anomaly-mutes") return { json: mutes };
    if (method === "POST" && path === "/purple/sources/1/anomaly-mutes") {
      const body = call.body as { kind: SiemAnomalyMute["kind"]; subject: string; days: number; reason: string };
      const mute: SiemAnomalyMute = {
        id: 7,
        source_id: 1,
        kind: body.kind,
        subject: body.subject,
        reason: body.reason,
        created_at: iso(NOW),
        until: iso(NOW + body.days * 24 * 60 * MIN),
      };
      mutes.splice(0, mutes.length, mute);
      return { status: 201, json: mute };
    }
    if (method === "DELETE" && path === "/purple/sources/1/anomaly-mutes/7") {
      mutes.splice(0);
      return { status: 204 };
    }
    if (method === "GET" && path === "/purple/sources/1/trace" && call.query.get("source_ip") === "192.0.2.1") {
      return { json: { ...trace(call, []), total: 0, first: undefined, last: undefined, sources: [] } };
    }
    if (method === "GET" && path === "/purple/sources/1/trace") {
      return { json: trace(call, traceEvents.slice(0, 100), traceEvents[99].time) };
    }
    if (method === "GET" && path === "/purple/sources/1/trace/events") {
      const before = Date.parse(call.query.get("before") ?? "");
      const page: SiemTraceEvents = {
        events: traceEvents.filter((e) => Date.parse(e.time) < before).slice(0, 100),
        warnings: [],
      };
      return { json: page };
    }
    if (method === "GET" && path === "/purple/sources/1/trace/export") {
      return {
        body: "\ufefftime,index,method,path\n",
        contentType: "text/csv; charset=utf-8",
        headers: { "X-Trace-Total": String(TRACE_TOTAL), "X-Trace-Exported": String(TRACE_TOTAL) },
      };
    }
    return undefined;
  };
}

// A block the proxy has enforced for an hour, approved from another machine.
const practiceBlock = (over: Partial<SiemPracticeBlock>): SiemPracticeBlock => ({
  id: 1,
  ip: "10.0.0.7",
  reason: "",
  approved_from: "remote 192.0.2.9",
  created_at: iso(NOW - 60 * MIN),
  until: iso(NOW + 23 * 60 * MIN),
  applied: true,
  applied_at: iso(NOW - 59 * MIN),
  ...over,
});

async function open(
  page: Page,
  search = "?source=1&range=24h",
  blocks: SiemPracticeBlocks = { enabled: false, blocks: [] },
  base = overview,
) {
  const mutes: SiemAnomalyMute[] = [];
  const reviews = new Map<string, SiemTriageSaved>();
  await page.clock.setFixedTime(NOW);
  const api = await fakeApi(page, siemApi(mutes, reviews, blocks, base));
  await page.goto(`/defensive/siem/${search}`);
  return { api, mutes, reviews };
}

const triageCard = (page: Page) => page.getByTestId("siem-triage");

const anomalyCard = (page: Page) =>
  page.locator("[data-slot=card]").filter({ has: page.locator("[data-slot=card-title]", { hasText: /^이상 징후/ }) });
const rulesCard = (page: Page) =>
  page
    .locator("[data-slot=card]")
    .filter({ has: page.locator("[data-slot=card-title]", { hasText: /^탐지 규칙별$/ }) });

test.describe("SIEM 개요", () => {
  // The clock stands still in these tests; moving it on makes a refresh due.
  const overviewCalls = (calls: ApiCall[]) => calls.filter((c) => c.path === "/purple/sources/1/overview").length;
  const TICKS = 1_500; // long enough for a due refresh to have started

  test("1분마다 스스로 새로고침하고, 다른 탭을 보거나 창을 열어 둔 동안에는 쉬며, 고른 주기를 기억한다", async ({
    page,
  }) => {
    const base = structuredClone(overview);
    const { api } = await open(page, undefined, undefined, base);
    const requests = page.locator("[data-slot=card]").filter({ hasText: "요청" }).first();
    const every = page.getByLabel("자동 새로고침");
    await expect(requests).toBeVisible();
    await expect(every).toHaveValue("60");
    const first = overviewCalls(api.calls);

    await page.clock.setFixedTime(NOW + 59_000);
    await page.waitForTimeout(TICKS);
    expect(overviewCalls(api.calls)).toBe(first);

    if (base.logs) base.logs.total = 987_654;
    await page.clock.setFixedTime(NOW + 61_000);
    await expect(page.getByText("987,654").first()).toBeVisible();
    expect(overviewCalls(api.calls)).toBe(first + 1);

    // Nothing is loaded behind an open dialog; it is made up for afterwards.
    await triageCard(page).getByRole("button", { name: "분류", exact: true }).first().click();
    const note = page.getByRole("dialog").getByRole("textbox");
    await note.fill("확인하는 중");
    await page.clock.setFixedTime(NOW + 5 * MIN);
    await page.waitForTimeout(TICKS);
    expect(overviewCalls(api.calls)).toBe(first + 1);
    await expect(note).toHaveValue("확인하는 중");
    await page.keyboard.press("Escape");
    await expect.poll(() => overviewCalls(api.calls)).toBe(first + 2);

    // Nor while the browser tab is hidden.
    const hide = (hidden: boolean) =>
      page.evaluate((value) => Object.defineProperty(document, "hidden", { value, configurable: true }), hidden);
    await hide(true);
    await page.clock.setFixedTime(NOW + 10 * MIN);
    await page.waitForTimeout(TICKS);
    expect(overviewCalls(api.calls)).toBe(first + 2);
    await hide(false);
    await expect.poll(() => overviewCalls(api.calls)).toBe(first + 3);

    await every.selectOption("0");
    await page.clock.setFixedTime(NOW + 60 * MIN);
    await page.waitForTimeout(TICKS);
    expect(overviewCalls(api.calls)).toBe(first + 3);
    await page.reload();
    await expect(every).toHaveValue("0");
    expect(api.unexpected).toEqual([]);
  });

  test("자동 새로고침이 실패하면 보던 내용을 두고 언제 것인지 알리며, 다시 되면 알림을 지운다", async ({ page }) => {
    const { api } = await open(page);
    await expect(triageCard(page)).toBeVisible();
    const url = "**/api/purple/sources/1/overview**";
    let failed = 0;
    await page.route(url, (route) => {
      failed++;
      return route.fulfill({ status: 502, json: { error: "연결이 끊겼습니다" } });
    });
    await page.clock.setFixedTime(NOW + 61_000);
    const alert = page.getByRole("alert").filter({ hasText: "자동 새로고침에 실패해" });
    await expect(alert).toContainText("연결이 끊겼습니다");
    await expect(triageCard(page)).toBeVisible();

    // The next try waits twice as long.
    await page.clock.setFixedTime(NOW + 61_000 + 90_000);
    await page.waitForTimeout(TICKS);
    expect(failed).toBe(1);
    await page.unroute(url);
    const before = overviewCalls(api.calls);
    await page.clock.setFixedTime(NOW + 61_000 + 121_000);
    await expect(alert).toHaveCount(0);
    expect(overviewCalls(api.calls)).toBe(before + 1);
  });

  test("이상 징후마다 확인할 것·막는 방법·오탐인 경우를 펼쳐 본다", async ({ page }) => {
    const { api } = await open(page);
    const row = anomalyCard(page).locator("ul").first().locator("> li").filter({ hasText: "공격 도구 User-Agent" });
    const guide = row.locator("details");
    await expect(guide.getByText("확인할 것")).toBeHidden();
    await guide.getByText("대응 안내").click();
    for (const part of ["확인할 것", "막는 방법", "오탐인 경우"]) {
      await expect(guide.getByText(part, { exact: true })).toBeVisible();
    }
    await expect(guide).toContainText("승인받은 점검인지 먼저 확인합니다");
    expect(api.unexpected).toEqual([]);
  });

  test("이상 징후를 기간을 정해 무시하고, 해제하면 다시 보인다", async ({ page }) => {
    const { api } = await open(page);
    const card = anomalyCard(page);
    await expect(card.locator("[data-slot=card-title]")).toHaveText("이상 징후3");
    const rows = card.locator("ul").first().locator("> li");
    // Spikes have no subject to mute.
    await expect(rows.filter({ hasText: "요청 급증" }).getByRole("button", { name: "무시" })).toHaveCount(0);

    await rows.filter({ hasText: "인증 실패 반복" }).getByRole("button", { name: "무시" }).click();
    const popover = page.locator("[data-slot=popover-content]");
    await expect(popover).toContainText("인증 실패 반복 · 10.0.0.7");
    await popover.getByLabel("기간").selectOption("30");
    await popover.getByLabel("이유 (선택)").fill("사내 점검 스캐너");
    await popover.getByRole("button", { name: "무시", exact: true }).click();

    await expect(page.getByText("2027-01-20 21:00까지 무시합니다")).toBeVisible();
    const saved = api.calls.find((c) => c.method === "POST");
    expect(saved?.body).toEqual({ kind: "auth_failures", subject: "10.0.0.7", days: 30, reason: "사내 점검 스캐너" });
    await expect(card.locator("[data-slot=card-title]")).toHaveText("이상 징후2");
    await expect(rows.filter({ hasText: "인증 실패 반복" })).toHaveCount(0);

    await card.getByRole("button", { name: /무시 규칙 1개/ }).click();
    await expect(card).toContainText("2027-01-20 21:00까지 · 사내 점검 스캐너");
    await expect(card).toContainText("10.0.0.7에 401·403 응답 150회");
    await card.getByRole("button", { name: "해제" }).click();

    await expect(page.getByText("무시 규칙을 해제했습니다")).toBeVisible();
    await expect(card.locator("[data-slot=card-title]")).toHaveText("이상 징후3");
    await expect(rows.filter({ hasText: "인증 실패 반복" })).toHaveCount(1);
    expect(api.calls.some((c) => c.method === "DELETE")).toBe(true);
    expect(api.unexpected).toEqual([]);
  });

  test("스트림마다 마지막 수신 시각을 보이고, 평소보다 오래 조용한 스트림은 멈춤으로 표시한다", async ({ page }) => {
    const { api } = await open(page);
    const card = page.getByTestId("siem-ingest");
    await expect(card.getByText("멈춤 1", { exact: true })).toBeVisible();
    await expect(card.getByText("읽기 실패 1", { exact: true })).toBeVisible();
    const row = (name: string) => card.getByRole("row").filter({ hasText: name });
    await expect(row("웹 감사")).toContainText("멈춤");
    await expect(row("웹 감사")).toContainText("7시간 전");
    await expect(row("웹 감사")).toContainText("24/24시간 · 2,400건");
    await expect(row("웹 감사")).toContainText("1시간 넘게 조용하면 멈춤");
    await expect(row("웹 감사")).toContainText("감사 로그 · web-audit");
    await expect(row("waf-alerts")).toContainText("간헐적");
    await expect(row("waf-alerts")).toContainText("3일 전");
    await expect(row("waf-alerts")).toContainText("멈춤 판단 안 함");
    await expect(row("app-audit")).toContainText("수신 중");
    await expect(row("app-audit")).toContainText("5분 전");
    await expect(row("app-audit")).toContainText("3시간 넘게 조용하면 멈춤");
    await expect(row("gone-*")).toContainText("조회하지 못했습니다: 인덱스가 없습니다");
    expect(api.unexpected).toEqual([]);
  });

  test("한 출발지의 탐지를 사건으로 묶고, 공격 연쇄와 규칙별 흐름을 보이고, 사건을 추적·조사한다", async ({ page }) => {
    const { api } = await open(page);
    const card = page.getByTestId("siem-incidents");
    await expect(card.locator("[data-slot=card-title]")).toContainText("사건1공격 연쇄 1건");
    const rows = card.locator("li[data-state]");
    // The closed one is out of the queue.
    await expect(rows).toHaveCount(1);
    const row = rows.first();
    await expect(row).toHaveAttribute("data-chain", "");
    await expect(row).toContainText("10.0.0.7");
    await expect(row).toContainText("(5분)");
    await expect(row).toContainText("새 사건");
    await expect(row.getByText("공격 연쇄 · 3분", { exact: true })).toHaveAttribute(
      "title",
      /정찰 .* → 공격 시도 .* → 성공 응답/,
    );
    await expect(row).toContainText("위험 98");
    await expect(row).toContainText("성공 응답 2 · 큰 응답 1");
    await expect(row).toContainText("Scanner user agent (3) → SQL injection attempt (2)");

    await row.getByRole("button", { name: "자세히" }).click();
    const flow = row.getByRole("list", { name: "규칙별 시간 흐름" }).getByRole("button");
    await expect(flow).toHaveCount(2);
    await expect(flow.nth(1)).toContainText("SQL injection attempt");
    await expect(row).toContainText("많이 걸린 경로: /rest/products/search (4)");
    // Neither rule here has a guide or says anything of itself.
    await expect(row.getByRole("region", { name: "대응 안내" })).toHaveCount(0);

    // The hunt is filled with the incident's scope, and starts nothing here.
    const href = await row.getByRole("link", { name: "AI 조사" }).getAttribute("href");
    const hunt = new URL(href ?? "", "http://x").searchParams;
    expect(hunt.get("target")).toBe("juice-shop:3000");
    expect(hunt.get("start")).toBe(iso(SPIKE));
    expect(hunt.get("end")).toBe(iso(SPIKE + 5 * MIN + 1000));
    expect(hunt.get("term")).toContain("출발지 10.0.0.7의 SIEM 사건(Scanner user agent, SQL injection attempt)");
    expect(hunt.get("research_term")).toBe("SQL injection");

    await flow.nth(1).click();
    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet).toContainText("사건 · 10.0.0.7 · SQL injection attempt");
    const traced = api.calls.find((c) => c.path === "/purple/sources/1/trace");
    expect(traced?.query.get("source_ip")).toBe("10.0.0.7");
    expect(traced?.query.get("rule")).toBe("SQL injection attempt");
    expect(traced?.query.get("from")).toBe(iso(SPIKE));
    expect(traced?.query.get("to")).toBe(iso(SPIKE + 5 * MIN + 1000));
    expect(api.unexpected).toEqual([]);
  });

  test("비밀번호 대입 뒤 로그인에 성공한 사건을 표시하고, 로그인한 뒤의 요청을 추적한다", async ({ page }) => {
    const found = overview.detections;
    const [chain, ...rest] = found?.incidents ?? [];
    const [attacker, ...others] = found?.attackers ?? [];
    if (!found || !chain || !attacker) throw new Error("the fake overview has no incident or address");
    const signIns = [
      { account: "admin@lab.test", at: iso(SPIKE + 3 * MIN), failures: 24 },
      { account: "jim@lab.test", at: iso(SPIKE + 4 * MIN), failures: 14, accounts: 13 },
    ];
    const { api } = await open(page, "", undefined, {
      ...overview,
      detections: {
        ...found,
        incidents: [{ ...chain, chain: undefined, sign_ins: signIns }, ...rest],
        attackers: [{ ...attacker, sign_ins: signIns }, ...others],
      },
    });
    const card = page.getByTestId("siem-incidents");
    await expect(card.locator("[data-slot=card-title]")).toContainText("사건1로그인 성공 1건");
    const row = card.locator("li[data-state]").first();
    await expect(row.getByText("비밀번호 대입 뒤 로그인", { exact: true })).toBeVisible();
    const lines = row.getByRole("list", { name: "비밀번호 대입 뒤 로그인" }).getByRole("listitem");
    await expect(lines).toHaveCount(2);
    await expect(lines.nth(0)).toContainText("admin@lab.test 계정에 24번 실패한 뒤 로그인했습니다");
    await expect(lines.nth(1)).toContainText("계정 13개에 14번 실패한 뒤 jim@lab.test 계정으로 로그인했습니다");
    // The address says the same; its own trace covers the whole range.
    const address = page.getByTestId("siem-attackers").locator("tr[data-stage]").first();
    await expect(address).toContainText("admin@lab.test 계정에 24번 실패한 뒤 로그인했습니다");

    await lines.nth(0).getByRole("button", { name: "로그인 뒤 요청" }).click();
    await expect(page.locator("[data-slot=sheet-content]")).toContainText("admin@lab.test 로그인 뒤 · 10.0.0.7");
    const traced = api.calls.find((c) => c.path === "/purple/sources/1/trace")?.query;
    expect(traced?.get("source_ip")).toBe("10.0.0.7");
    expect(traced?.get("from")).toBe(iso(SPIKE + 3 * MIN));
    expect(traced?.get("to")).toBeNull();
    expect(api.unexpected).toEqual([]);
  });

  test("직접 지정한 기간이 끝난 뒤에 로그인한 사건도 그 로그인까지 추적한다", async ({ page }) => {
    const found = overview.detections;
    const [chain, ...rest] = found?.incidents ?? [];
    if (!found || !chain) throw new Error("the fake overview has no incident");
    const start = NOW - 21 * 24 * 60 * MIN;
    const [end, first, signedIn] = [start + 90 * MIN, start + 80 * MIN, start + 105 * MIN];
    const incident = {
      ...chain,
      start: iso(first),
      end: iso(signedIn),
      chain: undefined,
      ongoing: true,
      sign_ins: [{ account: "admin@lab.test", at: iso(signedIn), failures: 24 }],
    };
    const search = `?source=1&range=custom&start=${encodeURIComponent(iso(start))}&end=${encodeURIComponent(iso(end))}`;
    const { api } = await open(page, search, undefined, {
      ...overview,
      start: iso(start),
      end: iso(end),
      detections: { ...found, incidents: [incident, ...rest] },
    });
    const row = page.getByTestId("siem-incidents").locator("li[data-state]").first();
    // Three weeks ago is not "in the last hour".
    await expect(row.getByText("기간 뒤로 이어질 수 있음")).toBeVisible();
    await expect(row.getByText("진행 중일 수 있음")).toHaveCount(0);

    const asked = () => {
      const query = api.calls.filter((c) => c.path === "/purple/sources/1/trace").at(-1)?.query;
      return ["range", "start", "end", "from", "to"].map((key) => query?.get(key) ?? null);
    };
    await row.getByRole("button", { name: "로그인 뒤 요청" }).click();
    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    expect(asked()).toEqual(["custom", iso(signedIn), iso(signedIn + 60 * MIN), iso(signedIn), null]);
    await page.keyboard.press("Escape");
    await row.getByRole("button", { name: "추적", exact: true }).click();
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    expect(asked()).toEqual(["custom", iso(first), iso(signedIn + 1000), iso(first), iso(signedIn + 1000)]);
    expect(api.unexpected).toEqual([]);
  });

  test("기간과 마지막 날을 골라 보고서를 내려받거나 인쇄용으로 연다", async ({ page }) => {
    const { api } = await open(page);
    await page.getByRole("button", { name: "보고서", exact: true }).click();
    const popover = page.locator("[data-slot=popover-content][data-state=open]");
    // It opens on the screen's range, up to now.
    await expect(popover.getByLabel("기간")).toHaveValue("24h");
    await expect(popover.getByLabel("마지막 날")).toHaveValue("2026-12-21");
    await expect(popover).toContainText("지금까지 하루");
    await popover.getByLabel("기간").selectOption("7d");
    await popover.getByLabel("마지막 날").fill("2026-12-20");
    await expect(popover).toContainText("2026-12-14 ~ 2026-12-20, 0시부터 24시까지");
    const download = page.waitForEvent("download");
    await popover.getByRole("button", { name: "Markdown 받기" }).click();
    expect((await download).suggestedFilename()).toBe("siem-report-2026-12-20-7d.md");
    await expect(page.getByText("보고서를 내려받았습니다")).toBeVisible();
    const query = api.calls.find((c) => c.path === "/purple/sources/1/report")?.query;
    expect(query?.get("format")).toBe("md");
    expect(query?.get("range")).toBe("7d");
    expect(query?.get("until")).toBe("2026-12-20T15:00:00.000Z");
    expect(query?.get("tz")).toBe("540");

    await page.getByRole("button", { name: "보고서", exact: true }).click();
    await popover.getByRole("button", { name: "인쇄 · PDF 저장" }).click();
    // The printed page is a frame of its own that may run no script.
    const frame = page.locator("#print-page");
    await expect(frame).toHaveAttribute("sandbox", "allow-same-origin allow-modals");
    await expect(frame.contentFrame().locator("h1")).toHaveText("SIEM 기간 보고서");
    const printed = api.calls.filter((c) => c.path === "/purple/sources/1/report")[1];
    expect(printed.query.get("format")).toBe("html");
    expect(printed.query.has("until")).toBe(false);
    expect(api.unexpected).toEqual([]);
  });

  test("기간을 직접 지정했으면 그 기간을 담는 가장 짧은 보고서로 시작한다", async ({ page }) => {
    // 12월 13일 09:00 ~ 12월 15일 18:00 (서울)
    const start = encodeURIComponent(iso(Date.UTC(2026, 11, 13, 0)));
    const end = encodeURIComponent(iso(Date.UTC(2026, 11, 15, 9)));
    const { api } = await open(page, `?source=1&range=custom&start=${start}&end=${end}`);
    await page.getByRole("button", { name: "보고서", exact: true }).click();
    const popover = page.locator("[data-slot=popover-content][data-state=open]");
    await expect(popover.getByLabel("기간")).toHaveValue("7d");
    await expect(popover.getByLabel("마지막 날")).toHaveValue("2026-12-15");
    await expect(popover).toContainText("화면의 기간(12/13 09:00:00 ~ 12/15 18:00:00)을 모두 담습니다");
    await popover.getByRole("button", { name: "인쇄 · PDF 저장" }).click();
    await expect(page.locator("#print-page")).toBeAttached();
    const query = api.calls.find((c) => c.path === "/purple/sources/1/report")?.query;
    expect(query?.get("range")).toBe("7d");
    expect(query?.get("until")).toBe("2026-12-15T15:00:00.000Z");
    expect(api.unexpected).toEqual([]);
  });

  test("화면의 기간을 다 담지 못하는 보고서는 고르는 대로 그렇다고 알린다", async ({ page }) => {
    // 11월 20일 09:00 ~ 12월 20일 08:00 (서울): 30일이 안 되지만 날로는 31일에 걸친다
    const start = encodeURIComponent(iso(Date.UTC(2026, 10, 20, 0)));
    const end = encodeURIComponent(iso(Date.UTC(2026, 11, 19, 23)));
    await open(page, `?source=1&range=custom&start=${start}&end=${end}`);
    await page.getByRole("button", { name: "보고서", exact: true }).click();
    const popover = page.locator("[data-slot=popover-content][data-state=open]");
    const part = "화면의 기간(11/20 09:00:00 ~ 12/20 08:00:00)을 다 담지는 못합니다";
    await expect(popover.getByLabel("기간")).toHaveValue("30d");
    await expect(popover).toContainText(part);
    await expect(popover).not.toContainText("30일보다 길어");

    // What is chosen in the dialog counts, not what it opened with.
    await open(page, `?source=1&range=custom&start=${encodeURIComponent(iso(Date.UTC(2026, 11, 15, 0)))}&end=${end}`);
    await page.getByRole("button", { name: "보고서", exact: true }).click();
    const whole = "화면의 기간(12/15 09:00:00 ~ 12/20 08:00:00)을 모두 담습니다";
    await expect(popover).toContainText(whole);
    await popover.getByLabel("기간").selectOption("24h");
    await expect(popover).toContainText("을 다 담지는 못합니다");
    await popover.getByLabel("기간").selectOption("30d");
    await expect(popover).toContainText(whole);
    await popover.getByLabel("마지막 날").fill("2026-12-18");
    await expect(popover).toContainText("을 다 담지는 못합니다");
  });

  test("키보드로도 막대 하나를 골라 그 시간의 로그를 연다", async ({ page }) => {
    await open(page);
    const chart = page.getByRole("application", { name: "요청 추이" });
    await chart.focus();
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("dialog")).toContainText(/요청 추이 · .+부터 30분/);
  });

  test("기간에 잘린 막대는 잘린 만큼의 길이로 부른다", async ({ page }) => {
    // The bars are half an hour each, and the period ends ten minutes into the last but one.
    const end = iso(NOW - 50 * MIN);
    const base: SiemOverview = {
      ...overview,
      end,
      logs: overview.logs ? { ...overview.logs, timeline: overview.logs.timeline.slice(0, 47) } : null,
    };
    await open(
      page,
      `?source=1&range=custom&start=${encodeURIComponent(iso(START))}&end=${encodeURIComponent(end)}`,
      undefined,
      base,
    );
    const chart = page.getByRole("application", { name: "요청 추이" });
    await chart.focus();
    for (let i = 0; i < 46; i++) await page.keyboard.press("ArrowRight");
    await page.keyboard.press("Enter");
    await expect(page.getByRole("dialog")).toContainText("요청 추이 · 12/21 20:00:00부터 10분");
  });

  test("자동 보고서를 켜면 지난주 보고서를 보관하고, 열기 전까지 새 것으로 알리며, 지울 수 있다", async ({ page }) => {
    // A notice's link opens the list.
    const { api } = await open(page, "?source=1&range=24h&report=12");
    const popover = page.locator("[data-slot=popover-content][data-state=open]");
    const auto = popover.getByRole("region", { name: "자동 보고서" });
    const weekly = auto.getByRole("switch", { name: "매주 만들기" });
    // Nothing is made until someone asks for it.
    await expect(weekly).not.toBeChecked();
    await expect(auto.getByRole("switch", { name: "매월 만들기" })).not.toBeChecked();
    expect(new URL(page.url()).searchParams.has("report")).toBe(false);

    await weekly.click();
    await expect(auto).toContainText("지난 기간의 보고서를 만드는 중입니다");
    expect(api.calls.find((c) => c.path.endsWith("/reports/schedule"))?.body).toEqual({
      weekly: true,
      monthly: false,
      tz: 540,
    });
    const row = auto.getByRole("list", { name: "보관한 보고서" }).getByRole("listitem");
    // The screen looks again by itself while one is being made.
    await expect(row).toContainText("주간 2026-12-14 ~ 2026-12-20", { timeout: 10_000 });
    await expect(row).toContainText("새 보고서");
    await expect(auto).toContainText("다음 보고서: 2026-12-28 01:00");
    const button = page.getByRole("button", { name: /^보고서/ });
    await expect(button).toContainText("새 1");

    const download = page.waitForEvent("download");
    await row.getByRole("button", { name: /Markdown 받기$/ }).click();
    expect((await download).suggestedFilename()).toBe("siem-report-2026-12-20-7d.md");
    await expect(row).not.toContainText("새 보고서");
    await expect(button).not.toContainText("새 1");

    // Deleting asks first.
    await row.getByRole("button", { name: /지우기$/ }).click();
    await expect(row).toContainText("지우면 다시 만들지 않습니다");
    expect(api.calls.some((c) => c.method === "DELETE")).toBe(false);
    await row.getByRole("button", { name: /지우기$/ }).click();
    await expect(row).toHaveCount(0);
    expect(api.unexpected).toEqual([]);
  });

  test("사건을 분류하면 규칙마다 마지막으로 본 탐지까지 함께 보내고, 종료한 사건은 목록에서 빠진다", async ({
    page,
  }) => {
    const { api } = await open(page);
    const card = page.getByTestId("siem-incidents");
    const rows = card.locator("li[data-state]");
    await card.getByRole("button", { name: /^닫힘/ }).click();
    await expect(rows).toHaveCount(1);
    await expect(rows.first()).toContainText("종료 · 정상 활동");
    await expect(rows.first().getByText("종료 · 정상 활동")).toHaveAttribute("title", /탐지 분류 묶음을 모두 닫아/);
    await expect(rows.first()).toContainText("기간 앞에서 이어질 수 있음");
    await expect(rows.first().getByText("종료까지 20분", { exact: true })).toBeVisible();
    await card.getByRole("button", { name: /^처리할 것/ }).click();

    await rows.first().getByRole("button", { name: "사건 분류" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("10.0.0.7");
    await expect(dialog).toContainText("탐지 5건");
    // Closing needs a verdict.
    await expect(dialog.getByRole("button", { name: "저장" })).toBeDisabled();
    await dialog.getByLabel("판정").selectOption("true_positive");
    await dialog.getByLabel("메모").fill("계정 점검함");
    await dialog.getByRole("button", { name: "저장" }).click();
    await expect(page.getByText("사건을 분류했습니다")).toBeVisible();
    await expect(dialog).toHaveCount(0);
    expect(api.calls.find((c) => c.method === "PUT")?.body).toEqual({
      source_ip: "10.0.0.7",
      start: iso(SPIKE),
      end: iso(SPIKE + 5 * MIN),
      rules: [
        { rule: "Scanner user agent", last: iso(SPIKE + 4 * MIN) },
        { rule: "SQL injection attempt", last: iso(SPIKE + 5 * MIN) },
      ],
      status: "closed",
      verdict: "true_positive",
      note: "계정 점검함",
    });
    // Closed, it says how long that took and keeps what was saved before.
    await card.getByRole("button", { name: /^닫힘/ }).click();
    const closed = rows.filter({ hasText: "10.0.0.7" });
    await expect(closed).toContainText(/처리 시작까지 15분 · 종료까지 [\d.]+(분|시간)/);
    await closed.getByRole("button", { name: "자세히" }).click();
    const history = closed.getByRole("list", { name: "처리 기록" }).getByRole("listitem");
    await expect(history).toHaveCount(2);
    await expect(history.first()).toContainText("종료 · 실제 공격");
    await expect(history.first()).toContainText("계정 점검함");
    await expect(history.last()).toContainText("조사 중");
    await expect(history.last()).toContainText("확인 중");
    expect(api.unexpected).toEqual([]);
  });

  test("출발지마다 정찰·공격 시도·성공 응답 중 어디까지 갔는지 보이고, 누르면 그 출발지를 추적한다", async ({
    page,
  }) => {
    const { api } = await open(page);
    const card = page.getByTestId("siem-attackers");
    await expect(card.getByText("위험 높음 1곳", { exact: true })).toBeVisible();
    await expect(card.getByText("성공 응답 1곳", { exact: true })).toBeVisible();
    const rows = card.locator("tbody tr");
    await expect(rows).toHaveCount(3);
    await expect(rows.nth(0)).toHaveAttribute("data-stage", "success");
    await expect(rows.nth(0)).toContainText("10.0.0.7");
    await expect(rows.nth(0)).toContainText("성공 응답 2 · 큰 응답 1");
    await expect(rows.nth(0)).toContainText("응답 2xx 4 · 4xx 1");
    await expect(rows.nth(0)).toContainText("Scanner user agent (3), SQL injection attempt (2)");
    await expect(rows.nth(0)).toContainText("탐지 5건");
    await expect(rows.nth(0)).toContainText("위험 98");
    await expect(rows.nth(0).getByText("위험 98")).toHaveAttribute("title", /탐지 48 · 이상 징후 0 · 성공 응답 50점/);
    // Only a high risk is notified, so only it can be muted.
    await expect(rows.nth(0).getByRole("button", { name: "무시" })).toHaveCount(1);
    await expect(rows.nth(1).getByRole("button", { name: "무시" })).toHaveCount(0);
    // A stage only an anomaly shows has no time; the row names the anomaly.
    await expect(rows.nth(1)).toContainText("이상 징후: 경로 탐색(스캔) 의심");
    await expect(rows.nth(1)).not.toContainText("탐지 0건");
    await expect(rows.nth(2)).toContainText("ARTEX 진단");
    await expect(card).toContainText("4곳 중 3곳만 보입니다.");
    await expect(card).not.toContainText("응답 크기 필드");

    await rows.nth(0).getByRole("button", { name: "추적" }).click();
    await expect.poll(() => api.calls.some((c) => c.path === "/purple/sources/1/trace")).toBe(true);
    const call = api.calls.find((c) => c.path === "/purple/sources/1/trace");
    expect(call?.query.get("source_ip")).toBe("10.0.0.7");
    expect(call?.query.get("rule")).toBeNull();
    // The rule and the triage group say how their requests were answered.
    await page.keyboard.press("Escape");
    await expect(rulesCard(page).getByRole("button", { name: /Scanner user agent/ })).toContainText(
      "응답 2xx 2 · 4xx 1",
    );
    await expect(triageCard(page).locator("tbody tr").filter({ hasText: "10.0.0.7" })).toContainText("응답 2xx 2");
    expect(api.unexpected).toEqual([]);
  });

  test("규칙이 10개를 넘게 걸리면 많이 걸린 10개를 먼저 보이고 나머지는 더 보기로 펼친다", async ({ page }) => {
    const many = structuredClone(overview);
    if (!many.detections) throw new Error("the fixture has no detections");
    const [first] = many.detections.rules;
    many.detections.rules = Array.from({ length: 12 }, (_, n) => ({
      ...first,
      name: `Custom rule ${String(n + 1).padStart(2, "0")}`,
      count: 12 - n,
    }));
    const { api } = await open(page, undefined, undefined, many);
    const rules = rulesCard(page).getByRole("button", { name: /Custom rule/ });
    await expect(rules).toHaveCount(10);
    await expect(rules.last()).toContainText("Custom rule 10");
    await rulesCard(page).getByRole("button", { name: "더 보기 (남은 2개)" }).click();
    await expect(rules).toHaveCount(12);
    await expect(rules.last()).toContainText("Custom rule 12");
    await rulesCard(page).getByRole("button", { name: "접기" }).click();
    await expect(rules).toHaveCount(10);
    expect(api.unexpected).toEqual([]);
  });

  test("탐지 규칙이 다루는 ATT&CK 기법을 전술별로 보이고, 걸렸는지와 ARTEX로 검증됐는지 가른다", async ({ page }) => {
    const { api } = await open(page);
    const card = page.getByTestId("siem-coverage");
    await expect(card).toContainText("켜진 탐지기 1개의 규칙 4개");
    for (const badge of ["ARTEX 검증 1", "탐지됨 1", "규칙만 1"]) {
      await expect(card.getByText(badge, { exact: true })).toBeVisible();
    }
    // In matrix order, each technique under its tactic, linked to ATT&CK.
    await expect(card.locator("[data-tactic]")).toHaveCount(3);
    await expect(card.locator("[data-tactic]").first()).toHaveAttribute("data-tactic", "reconnaissance");
    const recon = card.locator('[data-tactic="reconnaissance"]');
    await expect(recon).toContainText("정찰");
    const scanner = recon.getByRole("link", { name: /T1595\.002/ });
    await expect(scanner).toHaveAttribute("data-status", "validated");
    await expect(scanner).toHaveAttribute("href", "https://attack.mitre.org/techniques/T1595/002/");
    await expect(scanner).toHaveAttribute("target", "_blank");
    await expect(scanner).toHaveAttribute("title", /Scanner user agent \(중간\): 3건, 그중 ARTEX 진단 1건/);
    await expect(card.locator('[data-tactic="initial_access"]').getByRole("link", { name: /T1190/ })).toHaveAttribute(
      "data-status",
      "detected",
    );
    const traversal = card.locator('[data-tactic="discovery"]').getByRole("link", { name: /T1083/ });
    await expect(traversal).toHaveAttribute("data-status", "rule");
    await expect(traversal).toHaveAttribute("title", /Path traversal attempt \(중간\): 이 기간 0건/);
    await expect(card).toContainText("기법 표시가 없는 규칙 1개: Odd header");
    await expect(card.getByRole("note")).toHaveCount(0);

    const download = page.waitForEvent("download");
    await card.getByRole("button", { name: "Navigator로 내보내기" }).click();
    const file = await download;
    expect(file.suggestedFilename()).toMatch(/^attack-navigator_\d{4}-\d\d-\d\d\.json$/);
    const layer = JSON.parse(await readFile(await file.path(), "utf8"));
    expect(layer).toMatchObject({ domain: "enterprise-attack", versions: { layer: "4.5" } });
    expect(
      layer.techniques.map((cell: Record<string, string>) => [cell.techniqueID, cell.tactic, cell.comment]),
    ).toEqual([
      ["T1595.002", "reconnaissance", "ARTEX 검증"],
      ["T1190", "initial-access", "탐지됨"],
      ["T1083", "discovery", "규칙만"],
    ]);
    expect(api.unexpected).toEqual([]);
  });

  test("위험 높은 출발지의 알림을 기간을 정해 끄고, 해제하면 다시 끌 수 있다", async ({ page }) => {
    const { api } = await open(page);
    const card = page.getByTestId("siem-attackers");
    const row = card.locator("tbody tr").filter({ hasText: "10.0.0.7" });
    await row.getByRole("button", { name: "무시" }).click();
    const popover = page.locator("[data-slot=popover-content]");
    await expect(popover).toContainText("이 출발지의 위험 알림 끄기");
    await expect(popover).toContainText("점수는 그대로 계산하고");
    await popover.getByLabel("기간").selectOption("7");
    await popover.getByRole("button", { name: "무시", exact: true }).click();

    await expect(page.getByText("2026-12-28 21:00까지 무시합니다")).toBeVisible();
    expect(api.calls.find((c) => c.method === "POST")?.body).toEqual({
      kind: "risk",
      subject: "10.0.0.7",
      days: 7,
      reason: "",
    });
    // Still scored and listed, only not notified.
    await expect(row).toContainText("2026-12-28 21:00까지 알림 꺼 둠");
    await expect(row).toContainText("위험 98");
    await expect(row.getByRole("button", { name: "무시" })).toHaveCount(0);
    // The anomaly and rule panels list their own rules only.
    await expect(anomalyCard(page).getByRole("button", { name: /무시 규칙/ })).toHaveCount(0);
    await expect(rulesCard(page).getByRole("button", { name: /무시 규칙/ })).toHaveCount(0);
    await card.getByRole("button", { name: /무시 규칙 1개/ }).click();
    await expect(card).toContainText("이 기간에 보이는 출발지 1곳");
    await expect(card).toContainText("위험 출발지 · 10.0.0.7");
    await expect(card).toContainText("이 기간 위험도 98");
    await card.getByRole("button", { name: "해제" }).click();

    await expect(page.getByText("무시 규칙을 해제했습니다")).toBeVisible();
    await expect(row.getByRole("button", { name: "무시" })).toHaveCount(1);
    expect(api.calls.some((c) => c.method === "DELETE")).toBe(true);
    expect(api.unexpected).toEqual([]);
  });

  test("승인한 출발지만 실습 프록시에서 막고, 적용과 로그로 막혔는지 보이며 해제할 수 있다", async ({ page }) => {
    const { api } = await open(page, undefined, {
      enabled: true,
      proxy: { reachable: true, gateway: "10.0.0.5" },
      blocks: [],
      max: 256,
    });
    const card = page.getByTestId("siem-attackers");
    const row = (ip: string) => card.locator("tbody tr").filter({ hasText: ip });
    await expect(row("10.0.0.7").getByRole("button", { name: "차단" })).toHaveCount(1);
    // ARTEX's own diagnosis is never offered for blocking.
    await expect(row("10.0.0.8").getByRole("button", { name: "차단" })).toHaveCount(0);
    // Nothing is blocked until approved, and the list shows only when there is one.
    await expect(page.getByTestId("siem-blocks")).toHaveCount(0);
    // The one open; a closing one lingers while it fades out.
    const popover = page.locator("[data-slot=popover-content][data-state=open]");
    // Blocking the proxy's gateway would shut this machine out too.
    await row("10.0.0.5").getByRole("button", { name: "차단" }).click();
    await expect(popover.getByRole("alert")).toContainText("게이트웨이");
    await popover.getByRole("button", { name: "취소" }).click();

    await row("10.0.0.7").getByRole("button", { name: "차단" }).click();
    await expect(popover).toContainText("실습 프록시에서 이 출발지 막기");
    await expect(popover).toContainText("10.0.0.7의 요청을 대상에 넘기지 않고 403");
    await expect(popover.getByRole("alert")).toHaveCount(0);
    await popover.getByLabel("기간").selectOption("168");
    await popover.getByLabel("이유 (선택)").fill("SQL 인젝션 성공 응답");
    await popover.getByRole("button", { name: "차단 승인" }).click();

    await expect(page.getByText("10.0.0.7의 요청을 2026-12-28 21:00까지 막습니다")).toBeVisible();
    expect(api.calls.find((c) => c.method === "POST")?.body).toEqual({
      ip: "10.0.0.7",
      hours: 168,
      reason: "SQL 인젝션 성공 응답",
      source_id: 1,
    });
    await expect(row("10.0.0.7")).toContainText("2026-12-28 21:00까지 차단");
    await expect(row("10.0.0.7")).toContainText("차단 확인 3건");
    await expect(row("10.0.0.7").getByRole("button", { name: "차단" })).toHaveCount(0);
    // The list says whether it held, and who approved it, against the connection's logs.
    const blocks = page.getByTestId("siem-blocks");
    await expect(blocks).toContainText("실습 프록시 차단");
    const listed = blocks.locator("tbody tr").filter({ hasText: "10.0.0.7" });
    await expect(listed.locator("[data-status=held]")).toHaveText("차단 확인 3건");
    await expect(listed).toContainText("이 기기에서 승인");
    await expect(listed).toContainText("SQL 인젝션 성공 응답");
    expect(
      api.calls.some(
        (c) => c.method === "GET" && c.path === "/purple/practice-blocks" && c.query.get("source") === "1",
      ),
    ).toBe(true);
    await listed.getByRole("button", { name: "해제" }).click();

    await expect(page.getByText("10.0.0.7의 차단을 해제했습니다")).toBeVisible();
    await expect(page.getByTestId("siem-blocks")).toHaveCount(0);
    await expect(row("10.0.0.7").getByRole("button", { name: "차단" })).toHaveCount(1);
    expect(api.calls.some((c) => c.method === "DELETE" && c.path === "/purple/practice-blocks/5")).toBe(true);
    expect(api.unexpected).toEqual([]);
  });

  test("막은 뒤에도 차단되지 않은 요청과 아직 적용되지 않은 차단을 드러낸다", async ({ page }) => {
    await open(page, undefined, {
      enabled: true,
      proxy: { reachable: true, gateway: "172.18.0.1" },
      blocks: [
        practiceBlock({ effect: { total: 5, blocked: 4, passed: 1 } }),
        practiceBlock({ id: 2, ip: "10.0.0.9", applied: false, applied_at: undefined }),
      ],
    });
    const blocks = page.getByTestId("siem-blocks");
    await expect(blocks.locator("[data-block='1'] [data-status=passed]")).toHaveText("차단 후 통과 1건");
    await expect(blocks.locator("[data-block='1']")).toContainText("192.0.2.9에서 승인");
    await expect(blocks.locator("[data-block='2'] [data-status=pending]")).toHaveText("적용 대기");
    await expect(blocks.getByRole("note")).toHaveCount(0);
  });

  test("실습 프록시에 닿지 않으면 그렇다고 알리고, 차단마다 적용을 확인하지 못했다고 한다", async ({ page }) => {
    await open(page, undefined, {
      enabled: true,
      proxy: { reachable: false, error: "실습 프록시에 닿지 않습니다. 실습 환경이 켜져 있는지 확인해 주세요" },
      blocks: [practiceBlock({ applied: false })],
    });
    const blocks = page.getByTestId("siem-blocks");
    await expect(blocks.getByRole("note")).toContainText("실습 프록시에 닿지 않습니다");
    await expect(blocks.locator("[data-block='1'] [data-status=unknown]")).toHaveText("적용 확인 못 함");
  });

  test("탐지 추이 아래에 원본 문서가 없는 탐지 결과 수를 적는다", async ({ page }) => {
    const { api } = await open(page);
    await expect(page.getByText("원본 문서가 없는 탐지 결과 1건은 세지 않았습니다.", { exact: false })).toBeVisible();
    await expect(page.locator("[data-slot=alert]")).toHaveCount(0);
    expect(api.unexpected).toEqual([]);
  });

  test("탐지 규칙마다 마지막 시각·출발지·출처를 보이고, 누르면 그 규칙의 요청을 추적한다", async ({ page }) => {
    const { api } = await open(page);
    const card = rulesCard(page);
    const rule = card.getByRole("button", { name: /Scanner user agent/ });
    await expect(rule).toContainText("10.0.0.7 (3)");
    await expect(rule).toContainText("ARTEX 진단 1건");
    await expect(rule).toContainText("확인 안 된 검증 ID 1건");
    await expect(rule).toContainText("마지막");
    await rule.click();

    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet).toContainText("탐지 규칙 Scanner user agent");
    const call = api.calls.find((c) => c.path === "/purple/sources/1/trace");
    expect(call?.query.get("rule")).toBe("Scanner user agent");
    expect(call?.query.get("source_ip")).toBeNull();
    // The rule is a condition like the others: removing it widens the trace.
    await sheet.getByRole("button", { name: "조건 빼기" }).click();
    await expect.poll(() => api.calls.filter((c) => c.path === "/purple/sources/1/trace").length).toBe(2);
    expect(api.calls.filter((c) => c.path === "/purple/sources/1/trace")[1].query.get("rule")).toBeNull();
    expect(api.unexpected).toEqual([]);
  });

  test("사건을 펼치면 규칙마다 확인할 것·막는 방법·오탐인 경우를 보이고, 안내가 없는 규칙은 작성자의 설명을 보인다", async ({
    page,
  }) => {
    const found = overview.detections;
    const [chain, ...rest] = found?.incidents ?? [];
    if (!found || !chain) throw new Error("the fake overview has no incident");
    const [scanner, injection] = chain.rules;
    const { api } = await open(page, "", undefined, {
      ...overview,
      detections: {
        ...found,
        incidents: [
          {
            ...chain,
            rules: [
              { ...scanner, rule: "ARTEX practice - Scanner user agent" },
              { ...injection, rule: "ARTEX practice - SQL injection attempt" },
              { ...scanner, rule: "Web shell", level: "low" },
            ],
          },
          ...rest,
        ],
        about: { "Web shell": { description: "A known web shell was requested.", false_positives: ["Admin tools"] } },
      },
    });
    const row = page.getByTestId("siem-incidents").locator("li[data-state]").first();
    const guide = row.getByRole("region", { name: "대응 안내" });
    await expect(guide).toHaveCount(0);
    await row.getByRole("button", { name: "자세히" }).click();

    // The rule that got furthest comes first, open; the others open by hand.
    const rules = guide.locator("details");
    await expect(rules).toHaveCount(3);
    await expect(rules.nth(0).locator("summary")).toContainText("SQL injection attempt");
    await expect(rules.nth(0)).toHaveAttribute("open", "");
    for (const part of ["확인할 것", "막는 방법", "오탐인 경우"]) {
      await expect(rules.nth(0).getByText(part, { exact: true })).toBeVisible();
    }
    await expect(rules.nth(0)).toContainText("매개변수 바인딩");
    await expect(rules.nth(1)).not.toHaveAttribute("open");
    await rules.nth(1).locator("summary").click();
    await expect(rules.nth(1).getByText("승인받은 취약점 점검입니다.", { exact: false })).toBeVisible();
    await expect(rules.nth(0)).toHaveAttribute("open", "");

    await rules.nth(2).locator("summary").click();
    await expect(rules.nth(2)).toContainText("규칙 작성자가 적어 둔 설명");
    await expect(rules.nth(2).getByText("A known web shell was requested.")).toBeVisible();
    await expect(rules.nth(2).getByText("Admin tools")).toBeVisible();
    await expect(rules.nth(2).getByText("확인할 것", { exact: true })).toHaveCount(0);
    await rules.nth(0).locator("summary").click();
    await expect(rules.nth(0)).not.toHaveAttribute("open");
    expect(api.unexpected).toEqual([]);
  });

  test("창이 좁아도 규칙 이름이 잘리지 않는다", async ({ page }) => {
    await open(page);
    const listed = rulesCard(page).getByText("Scanner user agent", { exact: true });
    const inline = page.getByText(/Scanner user agent \(\d+\)/); // an incident's course and a source's rules
    await expect(listed).toBeVisible();
    await expect(inline.first()).toBeVisible();
    // Names long enough to need more than a line wherever they stand.
    for (const names of [listed, inline])
      await names.evaluateAll((all) => {
        for (const e of all) {
          e.textContent = "Backup or confidential file probe ".repeat(8);
          e.setAttribute("data-long-name", "");
        }
      });
    const long = page.locator("[data-long-name]");
    expect(await long.count()).toBeGreaterThanOrEqual(3);
    for (const width of [390, 768, 1024, 1280, 1536]) {
      await page.setViewportSize({ width, height: 800 });
      const cut = await long.evaluateAll((all) => all.filter((e) => e.scrollWidth > e.clientWidth + 1).length);
      expect(cut, `${width}px`).toBe(0);
    }
  });

  test("탐지 규칙의 알림을 기간을 정해 끄고, 해제하면 다시 끌 수 있다", async ({ page }) => {
    const { api } = await open(page);
    const card = rulesCard(page);
    const row = card.locator("ul").first().locator("li").filter({ hasText: "Scanner user agent" });
    await row.getByRole("button", { name: "무시" }).click();
    const popover = page.locator("[data-slot=popover-content]");
    await expect(popover).toContainText("이 탐지 규칙의 알림 끄기");
    await expect(popover).toContainText("탐지 결과는 그대로 세고");
    await popover.getByLabel("기간").selectOption("7");
    await popover.getByRole("button", { name: "무시", exact: true }).click();

    await expect(page.getByText("2026-12-28 21:00까지 무시합니다")).toBeVisible();
    const saved = api.calls.find((c) => c.method === "POST");
    expect(saved?.body).toEqual({ kind: "detection", subject: "Scanner user agent", days: 7, reason: "" });
    // Still counted and listed, only not notified.
    await expect(row.getByRole("button", { name: /Scanner user agent/ })).toContainText(
      "2026-12-28 21:00까지 알림 꺼 둠",
    );
    await expect(row.getByRole("button", { name: "무시" })).toHaveCount(0);
    // The anomaly panel lists its own rules only.
    await expect(anomalyCard(page).getByRole("button", { name: /무시 규칙/ })).toHaveCount(0);
    await card.getByRole("button", { name: /무시 규칙 1개/ }).click();
    await expect(card).toContainText("이 기간에 걸린 규칙 1개");
    await expect(card).toContainText("탐지 규칙 · Scanner user agent");
    await expect(card).toContainText("이 기간에 3건 걸림");
    await card.getByRole("button", { name: "해제" }).click();

    await expect(page.getByText("무시 규칙을 해제했습니다")).toBeVisible();
    await expect(row.getByRole("button", { name: "무시" })).toHaveCount(1);
    expect(api.calls.some((c) => c.method === "DELETE")).toBe(true);
    expect(api.unexpected).toEqual([]);
  });

  test("상세 추적에서 더 보기로 이전 요청을 이어서 본다", async ({ page }) => {
    const { api } = await open(page);
    const card = anomalyCard(page);
    await card
      .locator("ul")
      .first()
      .locator("li")
      .filter({ hasText: "요청 급증" })
      .getByRole("button", { name: "추적" })
      .click();

    const sheet = page.locator("[data-slot=sheet-content]");
    const rows = sheet.locator("tbody tr");
    await expect(rows).toHaveCount(100);
    await expect(sheet).toContainText("최근 100건을 보여 줍니다(전체 150건)");
    const first = api.calls.find((c) => c.path === "/purple/sources/1/trace");
    expect(first?.query.get("from")).toBe(iso(SPIKE));
    expect(first?.query.get("to")).toBe(iso(SPIKE + 30 * MIN));

    await sheet.getByRole("button", { name: "더 보기" }).click();
    await expect(rows).toHaveCount(150);
    await expect(sheet).toContainText("조건에 맞는 요청 전체입니다.");
    await expect(sheet.getByRole("button", { name: "더 보기" })).toHaveCount(0);
    // The next page reads the same window, from where the first one ended.
    const more = api.calls.find((c) => c.path === "/purple/sources/1/trace/events");
    expect(more?.query.get("before")).toBe(traceEvents[99].time);
    expect(Date.parse(more?.query.get("from") ?? "")).toBe(SPIKE);
    expect(Date.parse(more?.query.get("to") ?? "")).toBe(SPIKE + 30 * MIN);
    await expect(rows.last()).toContainText("/rest/products/149");
    expect(api.unexpected).toEqual([]);
  });

  test("계정을 노린 로그인 공격은 퍼진 정도와 성공 응답을 보이고, 누르면 그 계정을 추적한다", async ({ page }) => {
    const account = "admin@juice-sh.op";
    if (!overview.logs) throw new Error("the fixture has logs");
    const base: SiemOverview = {
      ...overview,
      fields: { ...overview.fields, user: "user" },
      logs: {
        ...overview.logs,
        anomaly_checks: ["auth_failures", "account_attack", "password_spray"],
        anomalies: [
          {
            kind: "account_attack",
            severity: "high",
            subject: account,
            count: 36,
            source_count: 12,
            sources: [{ key: "10.0.0.7", count: 3 }],
            succeeded: 1,
            succeeded_by: [{ key: "10.0.0.9", count: 1 }],
          },
          { kind: "password_spray", severity: "medium", subject: "10.0.0.8", count: 24, accounts: 24 },
        ],
      },
    };
    const { api } = await open(page, undefined, undefined, base);
    const rows = anomalyCard(page).locator("ul").first().locator("> li");
    await expect(rows.nth(0)).toContainText("한 계정에 여러 출발지");
    await expect(rows.nth(0)).toContainText(
      `${account} 계정에 출발지 12곳에서 401·403 응답 36회 · 실패한 출발지 중 1곳은 이 계정으로 2xx 응답도 받음: 10.0.0.9`,
    );
    await expect(rows.nth(1)).toContainText("10.0.0.8 · 계정 24개로 401·403 응답 24회");
    await expect(rows.nth(1)).not.toContainText("2xx 응답도 받음");
    await expect(rows.nth(1).getByRole("button", { name: "무시" })).toBeVisible();

    await rows.nth(0).getByRole("button", { name: "추적" }).click();
    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet).toContainText(`계정 ${account}`);
    const call = api.calls.find((c) => c.path === "/purple/sources/1/trace");
    expect(call?.query.get("user")).toBe(account);
    expect(call?.query.get("status")).toBeNull();
    expect(new URL(page.url()).searchParams.get("user")).toBe(account);
    expect(api.unexpected).toEqual([]);
  });

  // Every table of the screen, with rows as long as a real log's.
  const RULE = "Backup or confidential file probe through an encoded path";
  const AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0";
  const PATH = `/rest/products/search?q=${"%27%20OR%201%3D1".repeat(6)}`;
  const HIT = "/ftp/encrypt.pyc%2500.md/legal/acquisitions.md/old.bak";
  const full = (): SiemOverview => {
    const o = structuredClone(overview);
    if (!o.logs || !o.detections) throw new Error("fixture has no logs");
    o.logs.baseline = {
      since: iso(START - 7 * 24 * 60 * MIN),
      requests: 9000,
      previous: {
        start: iso(START - 24 * 60 * MIN),
        end: iso(START),
        total: 1210345,
        sources: 12,
        client_errors: 84,
        server_errors: 2,
        auth_failures: 1,
      },
      new_sources: [],
      new_paths: [],
      new_user_agents: [],
    };
    o.logs.recent = Array.from({ length: 3 }, (_, i) => ({
      time: iso(NOW - i * MIN),
      index: "web-audit",
      method: "DELETE",
      path: PATH,
      status: "500",
      source_ip: `203.0.113.${200 + i}`,
      user_agent: AGENT,
      action: "blocked",
      origin: "unverified" as const,
    }));
    o.fields = { ...o.fields, run: "artex_verification_id" };
    o.logs.run_list = [
      {
        id: "3f2b8c1e-5d4a-4f6b-9a7c-0123456789ab",
        events: 1234,
        first: iso(NOW - 90 * MIN),
        last: iso(NOW - MIN),
        actions: [
          { key: "success", count: 1200 },
          { key: "blocked", count: 34 },
        ],
        origin: "artex",
      },
    ];
    o.detections.groups = o.detections.groups.map((g, i) => ({
      ...g,
      rule: RULE,
      source_ip: `203.0.113.${200 + i}`,
      paths: [{ key: HIT, count: 3 }],
    }));
    o.detections.recent = [
      { time: iso(NOW), index: "web-audit", rule: RULE, level: "critical", source_ip: "203.0.113.200", path: PATH },
    ];
    return o;
  };
  const SCREENS = [390, 768, 1024, 1280, 1440];

  for (const width of SCREENS) {
    test(`${width}px에서 표를 옆으로 밀지 않아도 내용과 단추가 모두 보인다`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await open(page, undefined, undefined, full());
      await expect(triageCard(page)).toBeVisible();
      const wide = await page.locator("main [data-slot=table-container]").evaluateAll((all) =>
        all
          .filter((e) => e.scrollWidth > e.clientWidth + 1)
          .map((e) => {
            const card = e.closest("[data-slot=card]")?.querySelector("[data-slot=card-title]")?.textContent;
            return `${card}: ${e.scrollWidth - e.clientWidth}px`;
          }),
      );
      expect(wide).toEqual([]);

      await triageCard(page).getByRole("button", { name: /^전체/ }).click();
      const row = triageCard(page).locator("tbody tr").filter({ hasText: "203.0.113.200" });
      await expect(row).toHaveCount(1);
      for (const text of [RULE, "203.0.113.200", "새 2", "다시 탐지됨"]) {
        await expect(row.getByText(text).filter({ visible: true }).first(), text).toBeInViewport({ ratio: 1 });
      }
      for (const button of await row.getByRole("button").all()) await expect(button).toBeInViewport({ ratio: 1 });

      // What a narrow table leaves out of its columns is still in the row.
      const events = page.locator("[data-slot=card]").filter({
        has: page.locator("[data-slot=card-title]", { hasText: /^최근 이벤트$/ }),
      });
      const event = events.locator("tbody tr").first();
      for (const text of ["DELETE", "500", "203.0.113.200", "Mozilla/5.0", "blocked"]) {
        await expect(event.getByText(text).filter({ visible: true }).first(), text).toBeVisible();
      }
      const run = page.locator("main tbody tr").filter({ hasText: "3f2b8c1e-5d4a-4f6b-9a7c-0123456789ab" });
      for (const text of ["1,234", "success 1200 · blocked 34", "ARTEX 진단"]) {
        await expect(run.getByText(text).filter({ visible: true }), text).toHaveCount(1);
      }
      // A wide window has the room for what a rule was hit on.
      if (width >= 1280) {
        const hit = row.getByText(HIT);
        expect(await hit.evaluate((e) => [e.textContent, e.scrollWidth - e.clientWidth])).toEqual([HIT, 0]);
      }
    });
  }

  test("숫자 카드의 비교 문구가 창 너비와 관계없이 끝까지 보인다", async ({ page }) => {
    await open(page, undefined, undefined, full());
    const compared = page.getByText(/^직전 24시간 /);
    await expect(compared).toHaveCount(4);
    for (const width of [...SCREENS, 1920]) {
      await page.setViewportSize({ width, height: 900 });
      const cut = await compared.evaluateAll((all) =>
        all.filter((e) => e.scrollWidth > e.clientWidth + 1).map((e) => e.textContent),
      );
      expect(cut, `${width}px`).toEqual([]);
      // Where a line has room for both, the change stands beside the count it belongs to.
      const apart = await compared.evaluateAll((all) =>
        all
          .filter((e) => {
            const text = e.firstChild as Text;
            const range = document.createRange();
            range.setStart(text, text.data.search(/\S+\s·/));
            range.setEnd(text, text.data.length);
            const lines = [...range.getClientRects()].map((box) => box.width);
            return lines.length > 1 && lines.reduce((sum, width) => sum + width) < e.clientWidth - 4;
          })
          .map((e) => e.textContent),
      );
      expect(apart, `${width}px`).toEqual([]);
    }
  });

  test("추적 창의 작은 제목은 그 조건을 빼면 사라진다", async ({ page }) => {
    await open(page);
    await page.getByTestId("siem-attackers").getByRole("button", { name: "추적" }).first().click();
    const sheet = page.locator("[data-slot=sheet-content]");
    const subtitle = sheet.locator("[data-slot=sheet-description]");
    await expect(subtitle).toContainText("10.0.0.7");
    // Narrowing it further keeps what it was opened for.
    await sheet.getByLabel("응답 종류").selectOption("4xx");
    await expect(subtitle).toContainText("10.0.0.7");
    await sheet
      .locator("[data-slot=badge]")
      .filter({ hasText: "10.0.0.7" })
      .getByRole("button", { name: "조건 빼기" })
      .click();
    await expect(subtitle).not.toContainText("10.0.0.7");
  });

  // Where the logs name accounts too, the trace has the most columns. What an attack wrote
  // into the address is what one looks for there.
  for (const width of [390, 1280, 1920]) {
    test(`${width}px에서 추적 창의 요청은 주소에 적힌 공격 값까지 보인다`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.clock.setFixedTime(NOW);
      const event: SiemEvent = {
        ...traceEvents[0],
        path: "/rest/products/search",
        query: `q=${"%20".repeat(8)}%27))%20UNION%20SELECT%20id,email,password%20FROM%20Users--`,
        user: "admin@juice-sh.op",
        user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        action: "blocked",
      };
      const answer = siemApi([], new Map(), { enabled: false, blocks: [] }, overview);
      await fakeApi(page, (call) =>
        call.path === "/purple/sources/1/trace"
          ? { json: { ...trace(call, [event]), total: 1, fields: { ...fields, user: "user" } } }
          : answer(call),
      );
      await page.goto("/defensive/siem/?source=1&range=24h&trace=1&source_ip=10.0.0.7");
      const row = page.locator("[data-slot=sheet-content] tbody tr");
      const path = row.locator("p").filter({ hasText: "FROM%20Users--" });
      await expect(path).toBeVisible();
      expect(await path.evaluate((e) => [e.scrollHeight - e.clientHeight, e.scrollWidth - e.clientWidth])).toEqual([
        0, 0,
      ]);
      for (const text of ["10.0.0.7", "admin@juice-sh.op", "Mozilla/5.0", "blocked"]) {
        await expect(row.getByText(text).filter({ visible: true }), text).toHaveCount(1);
      }
    });
  }

  for (const [what, period] of [
    ["31일을 넘는", "range=custom&start=2026-11-01T00:00:00Z&end=2026-12-21T00:00:00Z"],
    ["읽을 수 없는", "range=custom&start=yesterday&end=2026-12-21T00:00:00Z"],
    ["모르는", "range=2y"],
  ]) {
    test(`주소에 적힌 기간이 ${what} 것이면 다른 기간을 보인다고 알린다`, async ({ page }) => {
      await open(page, `?source=1&${period}`);
      const told = page.getByRole("alert").filter({ hasText: "주소에 적힌 기간" });
      await expect(told).toContainText("24시간");
      // It is about the address; choosing a period settles it.
      await page.getByRole("button", { name: "7일", exact: true }).click();
      await expect(told).toHaveCount(0);
    });
  }

  test("공유 링크는 고정한 구간과 조건으로 추적을 연다", async ({ page }) => {
    const from = iso(SPIKE);
    const to = iso(SPIKE + 30 * MIN);
    const { api } = await open(
      page,
      `?source=1&range=24h&trace=1&from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}&source_ip=10.0.0.7`,
    );
    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    await expect(sheet).toContainText("10.0.0.7");
    const call = api.calls.find((c) => c.path === "/purple/sources/1/trace");
    expect(call?.query.get("source_ip")).toBe("10.0.0.7");
    expect(call?.query.get("from")).toBe(from);
    expect(call?.query.get("to")).toBe(to);
    expect(api.unexpected).toEqual([]);
  });

  for (const [screen, width] of [
    ["넓은 화면", 1440],
    ["휴대폰 너비", 390],
  ] as const) {
    test(`${screen}에서 추적 창을 끝까지 내려도 닫기 단추가 보인다`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 });
      await open(page, "?source=1&range=24h&trace=1&source_ip=10.0.0.7");
      const sheet = page.locator("[data-slot=sheet-content]");
      const close = sheet.getByRole("button", { name: "닫기" });
      await expect(close).toBeInViewport({ ratio: 1 });
      await sheet.locator("tbody tr").last().scrollIntoViewIfNeeded();
      await expect(sheet.locator("tbody tr").last()).toBeInViewport();
      await expect(close).toBeInViewport({ ratio: 1 });
      await close.click();
      await expect(sheet).toBeHidden();
    });
  }

  test("휴대폰 너비에서 카드의 설명이 단추 옆에 눌리지 않고, 단추는 카드 안에 있다", async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 844 });
    await open(page);
    for (const id of ["siem-incidents", "siem-triage", "siem-coverage"]) {
      const card = page.getByTestId(id);
      await expect(card).toBeVisible();
      const { width = 0, x = 0 } = (await card.boundingBox()) ?? {};
      const described = await card.locator("[data-slot=card-description]").first().boundingBox();
      expect(described?.width, id).toBeGreaterThan(width * 0.8);
      for (const button of await card.locator("[data-slot=card-action]").getByRole("button").all()) {
        const box = await button.boundingBox();
        expect((box?.x ?? 0) + (box?.width ?? 9999), id).toBeLessThanOrEqual(x + width);
      }
    }
  });

  test("추적 창은 열자마자도, 조건을 뺀 뒤에도 키보드로 내려 볼 수 있다", async ({ page }) => {
    await open(page, "?source=1&range=24h&trace=1&source_ip=10.0.0.7&path=%2Flogin");
    const sheet = page.locator("[data-slot=sheet-content]");
    const body = sheet.getByRole("region", { name: "추적한 요청" });
    const down = () => body.evaluate((el) => el.scrollTop);
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    await page.keyboard.press("PageDown");
    await expect.poll(down).toBeGreaterThan(100);
    await page.keyboard.press("Home");
    await expect.poll(down).toBe(0);
    await sheet.getByRole("button", { name: "조건 빼기" }).first().click();
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    await page.keyboard.press("PageDown");
    await expect.poll(down).toBeGreaterThan(100);
  });

  test("추적 창에서 키보드로 고르고, 더 보고, 닫아도 하던 자리에 남는다", async ({ page }) => {
    await open(page);
    const start = page.getByRole("button", { name: "추적", exact: true }).first();
    await start.focus();
    await page.keyboard.press("Enter");
    const sheet = page.locator("[data-slot=sheet-content]");
    const body = sheet.getByRole("region", { name: "추적한 요청" });
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    await sheet.getByRole("button", { name: "더 보기" }).focus();
    await page.keyboard.press("Enter");
    await expect(sheet.locator("tbody tr")).toHaveCount(150);
    await expect(body).toBeFocused(); // the button is gone
    const status = sheet.getByLabel("응답 종류");
    await status.focus();
    const chosen = await status.locator("option").evaluateAll((all) => all.map((o) => (o as HTMLOptionElement).value));
    for (const value of chosen.slice(1, 3)) {
      await page.keyboard.press("ArrowDown");
      await expect(status).toHaveValue(value);
      await expect(sheet.locator("tbody tr")).toHaveCount(100);
      await expect(status).toBeFocused();
    }
    await page.keyboard.press("Escape");
    await expect(sheet).toHaveCount(0);
    await expect(start).toBeFocused();
  });

  test("더 볼 요청이 남았으면 더 보기에 머물러 이어서 누를 수 있다", async ({ page }) => {
    const answer = siemApi([], new Map(), { enabled: false, blocks: [] }, overview);
    const { promise: held, resolve: release } = Promise.withResolvers<void>();
    await page.clock.setFixedTime(NOW);
    const api = await fakeApi(page, (call) => {
      const events = traceEvents.slice(0, 100);
      const next = traceEvents[99].time;
      if (call.path === "/purple/sources/1/trace") return { json: { ...trace(call, events, next), total: 350 } };
      if (call.path === "/purple/sources/1/trace/events") return { json: { events, next, warnings: [] } };
      return answer(call);
    });
    await page.route(
      (url) => url.pathname.endsWith("/trace/events"),
      async (route) => {
        await held;
        await route.fallback();
      },
    );
    await page.goto("/defensive/siem/?source=1&range=24h&trace=1&source_ip=10.0.0.7");
    const sheet = page.locator("[data-slot=sheet-content]");
    const rows = sheet.locator("tbody tr");
    await expect(rows).toHaveCount(100);
    const more = sheet.getByRole("button", { name: "더 보기" });
    await more.focus();
    await page.keyboard.press("Enter");
    await expect(sheet.getByRole("button", { name: /불러오는 중/ })).toBeFocused();
    await page.keyboard.press("Enter"); // asks for nothing more while it waits
    release();
    await expect(rows).toHaveCount(200);
    await expect(more).toBeFocused();
    expect(api.calls.filter((c) => c.path === "/purple/sources/1/trace/events")).toHaveLength(1);
    await page.keyboard.press("Enter");
    await expect(rows).toHaveCount(300);
    await expect(more).toBeFocused();
  });

  test("차트에서 키보드로 연 추적을 닫으면 차트로 돌아간다", async ({ page }) => {
    await open(page);
    const chart = page.getByRole("application", { name: "요청 추이" });
    await chart.focus();
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("Enter");
    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    await page.keyboard.press("Escape");
    await expect(sheet).toHaveCount(0);
    await expect(chart).toBeFocused();
  });

  test("조건에 맞는 요청이 없는 추적은 그렇게 알리고 화면은 그대로 쓸 수 있다", async ({ page }) => {
    const { api } = await open(page, "?source=1&range=24h&trace=1&source_ip=192.0.2.1");
    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet).toContainText("조건에 맞는 요청이 없습니다");
    await expect(sheet.locator("tbody tr")).toHaveCount(0);
    await expect(sheet.getByRole("button", { name: "CSV" })).toBeDisabled();
    await sheet.getByRole("button", { name: "조건 빼기" }).first().click();
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    expect(api.unexpected).toEqual([]);
  });

  test("CSV 내보내기는 지금 구간을 파일로 받는다", async ({ page }) => {
    const { api } = await open(page);
    await anomalyCard(page)
      .locator("li")
      .filter({ hasText: "요청 급증" })
      .getByRole("button", { name: "추적" })
      .click();
    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    const download = page.waitForEvent("download");
    await sheet.getByRole("button", { name: "CSV" }).click();
    expect((await download).suggestedFilename()).toMatch(/^siem-trace-\d{8}-\d{6}\.csv$/);
    await expect(page.getByText("요청 150건을 내보냈습니다")).toBeVisible();
    const call = api.calls.find((c) => c.path === "/purple/sources/1/trace/export");
    expect(call?.query.get("format")).toBe("csv");
    expect(call?.query.get("from")).toBe(iso(SPIKE));
    expect(api.unexpected).toEqual([]);
  });
  test("더 보기를 읽는 중에 조건을 바꾸거나 창을 닫아도 다음 추적에서 더 볼 수 있다", async ({ page }) => {
    await open(page);
    // The next page never comes: only leaving it behind can free the button.
    await page.route("**/trace/events?*", () => undefined);
    const trace = page.getByRole("button", { name: /\/rest\/user\/login/ });
    const sheet = page.locator("[data-slot=sheet-content]");
    const more = sheet.getByRole("button", { name: "더 보기" });
    const waiting = sheet.getByRole("button", { name: "불러오는 중…" });
    await trace.click();
    await more.click();
    await expect(waiting).toBeDisabled();
    await sheet.getByLabel("응답 종류").selectOption("4xx");
    await expect(more).toBeEnabled();
    await more.click();
    await expect(waiting).toBeDisabled();
    await page.keyboard.press("Escape");
    await expect(sheet).toHaveCount(0);
    await trace.click();
    await expect(more).toBeEnabled();
  });

  test("직접 지정한 기간에서는 추적, 더 보기, 내보내기, 링크 복사, 오탐 예시도 그 기간을 본다", async ({ page }) => {
    // Three weeks back and an hour and a half long: no preset range is it.
    const start = iso(NOW - 21 * 24 * 60 * MIN);
    const end = iso(Date.parse(start) + 90 * MIN);
    await page.addInitScript(() => {
      const copied: string[] = [];
      Object.assign(window, { copied });
      Object.defineProperty(navigator, "clipboard", {
        value: { writeText: async (text: string) => void copied.push(text) },
      });
    });
    if (!overview.logs || !overview.detections) throw new Error("the fixture has logs and detections");
    const base: SiemOverview = {
      ...overview,
      start,
      end,
      ingest_at: iso(NOW),
      logs: {
        ...overview.logs,
        baseline: {
          previous: {
            start: iso(Date.parse(start) - 90 * MIN),
            end: start,
            total: 910,
            sources: 2,
            client_errors: 80,
            server_errors: 0,
            auth_failures: 10,
          },
          since: iso(Date.parse(start) - 7 * 24 * 60 * MIN),
          requests: 4000,
          new_sources: [],
          new_paths: [],
          new_user_agents: [],
        },
      },
      detections: {
        ...overview.detections,
        rules: overview.detections.rules.map((rule) => ({ ...rule, verdicts: { false_positive: 1 } })),
      },
    };
    const search = `?source=1&range=custom&start=${encodeURIComponent(start)}&end=${encodeURIComponent(end)}`;
    const { api } = await open(page, search, undefined, base);
    const asked = (name: string) => {
      const query = api.calls.find((c) => c.path === `/purple/sources/1/${name}`)?.query;
      return query ? { range: query.get("range"), start: query.get("start"), end: query.get("end") } : undefined;
    };
    const chosen = { range: "custom", start, end };
    await expect(page.getByText("바로 앞 1.5시간(")).toBeVisible();
    expect(asked("overview")).toEqual(chosen);
    // Whoever opens the link sees which period it is.
    await expect(page.getByLabel("시작", { exact: true })).toHaveValue("2026-11-30T21:00");
    await expect(page.getByLabel("종료", { exact: true })).toHaveValue("2026-11-30T22:30");
    // Whether logs still arrive is told as of now, not of the window's end.
    await expect(page.getByTestId("siem-ingest").locator("tbody tr").first()).toContainText("7시간 전");

    await rulesCard(page).getByRole("button", { name: "오탐 예시" }).click();
    await expect(page.getByRole("dialog")).toContainText("출발지 1곳의 요청 3건");
    expect(asked("rule-examples")).toEqual(chosen);
    await page.keyboard.press("Escape");

    await page.getByRole("button", { name: /\/rest\/user\/login/ }).click();
    const sheet = page.locator("[data-slot=sheet-content]");
    await expect(sheet.locator("tbody tr")).toHaveCount(100);
    await expect(sheet).toContainText("조회 기간 전체(11/30 21:00:00 ~ 11/30 22:30:00)");
    expect(asked("trace")).toEqual(chosen);
    await sheet.getByRole("button", { name: "더 보기" }).click();
    await expect(sheet.locator("tbody tr")).toHaveCount(150);
    expect(asked("trace/events")).toEqual(chosen);
    const download = page.waitForEvent("download");
    await sheet.getByRole("button", { name: "CSV" }).click();
    await download;
    expect(asked("trace/export")).toEqual(chosen);

    // Whoever opens the copied link looks at the same period, and the trace in it.
    await sheet.getByRole("button", { name: "링크 복사" }).click();
    await expect(page.getByText("링크를 복사했습니다")).toBeVisible();
    const [link] = await page.evaluate(() => (window as unknown as { copied: string[] }).copied);
    const shared = new URL(link).searchParams;
    expect({ range: shared.get("range"), start: shared.get("start"), end: shared.get("end") }).toEqual(chosen);
    expect(shared.get("path")).toBe("/rest/user/login");
    expect(api.unexpected).toEqual([]);
  });

  test("탐지를 분류해 닫으면 처리할 것에서 빠지고, 규칙에 판정 수가 붙는다", async ({ page }) => {
    const { api } = await open(page);
    const card = triageCard(page);
    // The reopened group first, then the new one; ARTEX's own is not to do.
    await expect(card.locator("[data-slot=card-title]")).toHaveText("탐지 분류2");
    const rows = card.locator("tbody tr");
    await expect(rows).toHaveCount(2);
    await expect(rows.nth(0)).toContainText("10.0.0.9");
    await expect(rows.nth(0)).toContainText("새 2");
    await expect(rows.nth(0)).toContainText("다시 탐지됨");
    await expect(rows.nth(1)).toContainText("새 탐지");
    await expect(rows.nth(1)).toContainText("/rest/products/search");

    await rows.nth(1).getByRole("button", { name: "분류" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("Scanner user agent · 10.0.0.7 · 2건");
    const save = dialog.getByRole("button", { name: "저장" });
    await expect(save).toBeDisabled(); // closing needs a verdict
    await dialog.getByLabel("판정").selectOption("false_positive");
    await dialog.getByLabel("메모").fill(" 사내 점검 스캐너 ");
    await save.click();
    await expect(page.getByText("1개 묶음을 분류했습니다")).toBeVisible();
    expect(api.calls.find((c) => c.method === "PUT")?.body).toEqual({
      groups: [{ rule: "Scanner user agent", source_ip: "10.0.0.7", reviewed_through: iso(SPIKE + 5 * MIN) }],
      status: "closed",
      verdict: "false_positive",
      note: "사내 점검 스캐너",
    });
    await expect(card.locator("[data-slot=card-title]")).toHaveText("탐지 분류1");
    await expect(rows).toHaveCount(1);

    await card.getByRole("button", { name: /^닫힘/ }).click();
    await expect(rows).toHaveCount(2);
    await expect(rows.filter({ hasText: "10.0.0.7" })).toContainText("닫힘 · 오탐");
    await expect(rows.filter({ hasText: "10.0.0.8" })).toContainText("ARTEX 진단");
    await expect(rulesCard(page)).toContainText("판정 오탐 1");
    expect(api.unexpected).toEqual([]);
  });

  test("오탐으로 닫은 규칙에서 규칙 검사에 넣을 예시를 골라 복사한다", async ({ page }) => {
    await page.addInitScript(() => {
      const copied: string[] = [];
      Object.assign(window, { copied });
      Object.defineProperty(navigator, "clipboard", {
        value: { writeText: async (text: string) => void copied.push(text) },
      });
    });
    const { api } = await open(page);
    const row = rulesCard(page).locator("ul").first().locator("li").filter({ hasText: "Scanner user agent" });
    await expect(row.getByRole("button", { name: "오탐 예시" })).toHaveCount(0); // no false positive yet
    const group = triageCard(page).locator("tbody tr").filter({ hasText: "10.0.0.7" });
    await group.getByRole("button", { name: "분류" }).click();
    await page.getByRole("dialog").getByLabel("판정").selectOption("false_positive");
    await page.getByRole("dialog").getByRole("button", { name: "저장" }).click();

    await row.getByRole("button", { name: "오탐 예시" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("출발지 1곳의 요청 3건, 서로 다른 것 2개");
    await expect(dialog).toContainText("요청이 많아 최근 1000건에서만 골랐습니다");
    expect(api.calls.find((c) => c.path.endsWith("/rule-examples"))?.query.get("rule")).toBe("Scanner user agent");
    await dialog.getByLabel(/order by price/).click(); // leave this one out
    await dialog.getByRole("button", { name: "예시 복사" }).click();
    await expect(page.getByText("예시를 복사했습니다")).toBeVisible();
    const [text] = await page.evaluate(() => (window as unknown as { copied: string[] }).copied);
    expect(JSON.parse(`[${text.trimEnd().replace(/,$/, "")}]`)).toEqual([
      { event_kind: "audit", method: "GET", path: "/robots.txt", status: 200, user_agent: "curl/8.7.1" },
    ]);
    await dialog.getByLabel(/robots\.txt/).click();
    await expect(dialog.getByRole("button", { name: "예시 복사" })).toBeDisabled();
    expect(api.unexpected).toEqual([]);
  });

  test("여러 묶음을 골라 한 번에 분류하고, 묶음의 요청을 추적한다", async ({ page }) => {
    const { api } = await open(page);
    const card = triageCard(page);
    await expect(card.locator("tbody tr")).toHaveCount(2);
    await card.getByRole("checkbox", { name: "이 페이지 모두 선택" }).click();
    await expect(card).toContainText("2개 선택함");
    await card.getByRole("button", { name: "선택한 것 분류" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog).toContainText("선택한 2개 묶음에 같은 분류를 남깁니다");
    await dialog.getByLabel("상태").selectOption("in_progress");
    await expect(dialog.getByLabel("판정")).toBeDisabled();
    await dialog.getByRole("button", { name: "저장" }).click();
    await expect(page.getByText("2개 묶음을 분류했습니다")).toBeVisible();
    const body = api.calls.find((c) => c.method === "PUT")?.body as SiemTriageRequest;
    expect(body.status).toBe("in_progress");
    expect(body.verdict).toBe("");
    expect(body.groups.map((g) => g.source_ip)).toEqual(["10.0.0.9", "10.0.0.7"]);
    await expect(card.locator("tbody tr").filter({ hasText: "검토 중" })).toHaveCount(2);

    await card.locator("tbody tr").filter({ hasText: "10.0.0.9" }).getByRole("button", { name: "추적" }).click();
    await expect.poll(() => api.calls.some((c) => c.path === "/purple/sources/1/trace")).toBe(true);
    const call = api.calls.find((c) => c.path === "/purple/sources/1/trace");
    expect(call?.query.get("rule")).toBe("Scanner user agent");
    expect(call?.query.get("source_ip")).toBe("10.0.0.9");
    expect(api.unexpected).toEqual([]);
  });

  test("탐지기가 놓쳐 지난 로그에서 다시 찾은 것을 소급 탐지로 구분한다", async ({ page }) => {
    const found = overview.detections as NonNullable<SiemOverview["detections"]>;
    const [chain, closed] = found.incidents ?? [];
    const base: SiemOverview = {
      ...overview,
      detections: {
        ...found,
        total: 5,
        timeline: found.timeline.map((b, i) => (i === 40 ? { ...b, total: 5, retro: 2 } : b)),
        rules: found.rules.map((rule) => ({ ...rule, count: 5, retro: 2 })),
        groups: found.groups.map((g) => (g.source_ip === "10.0.0.7" ? { ...g, retro: 2 } : g)),
        incidents: [
          { ...chain, retro: 2 },
          { ...closed, retro: 1, late: true },
        ],
        recent: [
          {
            time: iso(SPIKE),
            rule: "Scanner user agent",
            level: "medium",
            index: "web-audit",
            path: "/a",
            retro: true,
          },
          { time: iso(SPIKE), rule: "Scanner user agent", level: "medium", index: "web-audit", path: "/b" },
        ],
        retro: { rules: 8, count: 2, until: iso(NOW - 10 * MIN) },
      },
    };
    const { api } = await open(page, undefined, undefined, base);
    await expect(page.getByTestId("siem-retro")).toContainText("이 중 2건은 소급 탐지입니다");
    await expect(page.getByTestId("siem-retro")).toContainText("지금 규칙 8개로");
    await expect(page.getByText("소급 탐지 2건 포함")).toBeVisible();
    await expect(rulesCard(page).locator("ul").first().locator("li")).toContainText("소급 탐지 2건");
    const groups = triageCard(page).locator("tbody tr");
    await expect(groups.filter({ hasText: "10.0.0.7" })).toContainText("소급 탐지"); // both of its matches
    await expect(groups.filter({ hasText: "10.0.0.9" })).not.toContainText("소급 탐지");
    const recent = page.locator("tbody tr").filter({ hasText: "Scanner user agent" });
    await expect(recent.filter({ hasText: "/a" })).toContainText("소급 탐지");
    await expect(recent.filter({ hasText: "/b" })).not.toContainText("소급 탐지");
    const incidents = page.getByTestId("siem-incidents");
    await expect(incidents.locator("li").filter({ hasText: "10.0.0.7" }).first()).toContainText("소급 탐지 2건");
    // Nobody could take it up when it began, so no time to its close is given.
    await incidents.getByRole("button", { name: /^전체/ }).click();
    const late = incidents.locator("li").filter({ hasText: "10.0.0.9" }).first();
    await expect(late).toContainText("소급 탐지");
    await expect(late).not.toContainText("종료까지");
    expect(api.unexpected).toEqual([]);
  });

  test("탐지기가 켜져 있는데도 놓친 요청이나, 일부 또는 모든 탐지기가 꺼지거나 지워진 것을 맨 위에 알린다", async ({
    page,
  }) => {
    const found = overview.detections as NonNullable<SiemOverview["detections"]>;
    const watch = { detectors: 1, since: iso(START) };
    const show = (over: object) =>
      open(page, undefined, undefined, { ...overview, detections: { ...found, watch: { ...watch, ...over } } });
    const alert = page.getByTestId("siem-detector");

    await show({
      missed: 1204,
      missed_from: iso(SPIKE),
      missed_to: iso(SPIKE + MIN),
      missed_rules: [{ key: "SQL injection attempt", count: 1204 }],
      missed_level: "high",
    });
    await expect(alert).toContainText("탐지기가 켜져 있는데도 놓친 요청이 1,204건 있습니다");
    await expect(alert).toContainText("규칙: SQL injection attempt (1,204)");

    await show({ detectors: 0, since: undefined });
    await expect(alert).toContainText("켜진 탐지기가 없습니다");

    // One that runs and misses nothing needs no word.
    const stopped = page.getByTestId("siem-detector-stopped");
    await show({});
    await expect(page.getByTestId("siem-incidents")).toBeVisible();
    await expect(alert).toHaveCount(0);
    await expect(stopped).toHaveCount(0);

    // One turned off beside it does, but not once none is left on.
    const off = [{ id: "d2", name: "artex-practice-juice-shop-2", at: iso(SPIKE), rules: 1 }];
    await show({ stopped: off });
    await expect(stopped).toContainText("꺼진 탐지기가 1개 있습니다");
    await expect(stopped).toContainText(/artex-practice-juice-shop-2: .+부터 꺼짐, 규칙 1개/);
    await expect(alert).toHaveCount(0);
    const deleted = page.getByTestId("siem-detector-deleted");
    const gone = Array.from({ length: 7 }, (_, n) => ({
      id: `g${n}`,
      name: `web-${n}`,
      seen_at: iso(SPIKE),
      at: iso(SPIKE + MIN),
      rules: 4,
    }));
    await show({ stopped: off, deleted: gone });
    await expect(stopped).toBeVisible();
    await expect(deleted).toContainText("지워진 탐지기가 7개 있습니다");
    await expect(deleted).toContainText(/web-0: 마지막 확인 .+, 규칙 4개/);
    await expect(deleted.locator("li")).toHaveCount(6);
    await expect(deleted.locator("li").last()).toHaveText("외 2개");
    await show({ detectors: 0, since: undefined, stopped: off, deleted: gone });
    await expect(alert).toContainText("켜진 탐지기가 없습니다");
    await expect(stopped).toHaveCount(0);
    await expect(deleted).toHaveCount(0);
  });

  test("지난 로그를 다시 검사하지 못했으면 까닭을 적는다", async ({ page }) => {
    const found = overview.detections as NonNullable<SiemOverview["detections"]>;
    const retro = { rules: 0, count: 0, until: iso(NOW), note: "연결 계정에 권한이 없습니다" };
    await open(page, undefined, undefined, { ...overview, detections: { ...found, retro } });
    await expect(page.getByTestId("siem-retro")).toContainText("다시 검사하지 못해");
    await expect(page.getByTestId("siem-retro")).toContainText("연결 계정에 권한이 없습니다.");
    await expect(rulesCard(page)).not.toContainText("소급 탐지");
  });
});

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme every text of the overview is readable`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    await open(page);
    await expect(page.getByTestId("siem-attackers").locator("tbody tr")).toHaveCount(3);
    expect(await dimTexts(page)).toEqual([]);
  });
}

// What was asked for one connection must not change the view of the next, however late the
// answer is. Both have the same anomalies and the same queue; the second has another total.
test.describe("연결을 바꾼 뒤에 온 답", () => {
  const muted = (id: number, kind: SiemAnomalyMute["kind"], subject: string): SiemAnomalyMute[] => [
    { id, source_id: id, kind, subject, reason: "", created_at: iso(NOW), until: iso(NOW + 24 * 60 * MIN) },
  ];
  const blocks = (passed: number): SiemPracticeBlocks => ({
    enabled: true,
    blocks: [practiceBlock({ effect: { total: 9, blocked: 9 - passed, passed } })],
  });

  // Does something at the first connection and chooses the second. What it returns lets the
  // answer to the held request through.
  async function change(page: Page, held: RegExp, act?: () => Promise<void>, shown = true, refused?: RegExp) {
    const asked = (request: { method(): string; url(): string }) => `${request.method()} ${request.url()}`;
    const { promise: waiting, resolve: answer } = Promise.withResolvers<void>();
    const first = siemApi(muted(7, "auth_failures", "10.0.0.7"), new Map(), blocks(0), overview);
    const second = siemApi(muted(9, "attack_tool", "sqlmap/1.8"), new Map(), blocks(5), {
      ...overview,
      logs: overview.logs && { ...overview.logs, total: 2222 },
    });
    await page.clock.setFixedTime(NOW);
    const api = await fakeApi(page, (call) => {
      if (call.path === "/purple/sources") {
        return { json: { sources: [source, { ...source, id: "2", name: "둘째 연결" }] } };
      }
      if (refused?.test(call.path)) return { status: 502, json: { error: "연결하지 못했습니다" } };
      const other = call.path.startsWith("/purple/sources/2/") || call.query.get("source") === "2";
      return other ? second({ ...call, path: call.path.replace("/sources/2/", "/sources/1/") }) : first(call);
    });
    await page.route(
      (url) => url.pathname.startsWith("/api/"),
      async (route) => {
        if (held.test(asked(route.request()))) await waiting;
        await route.fallback();
      },
    );
    await page.goto("/defensive/siem/?source=1&range=24h");
    await expect(page.getByText("1,820", { exact: true }).first()).toBeVisible();
    await act?.();
    await page.getByLabel("로그 연결").selectOption("2");
    if (shown) await expect(page.getByText("2,222", { exact: true }).first()).toBeVisible();
    return {
      api,
      async answerNow() {
        const answered = page.waitForResponse((response) => held.test(asked(response.request())));
        answer();
        await (await answered).finished();
        await page.waitForTimeout(300); // what it would set off
      },
    };
  }

  const rows = (page: Page) => anomalyCard(page).locator("ul").first().locator("> li");
  async function secondMutes(page: Page) {
    await expect(rows(page).filter({ hasText: "인증 실패 반복" })).toHaveCount(1);
    await expect(rows(page).filter({ hasText: "공격 도구 User-Agent" })).toHaveCount(0);
  }

  // What is classified or ignored is saved for the connection that is chosen.
  test("새 연결의 답을 기다리는 동안 앞 연결의 탐지를 누를 수 없다", async ({ page }) => {
    const { answerNow } = await change(page, /^GET .*\/sources\/2\/overview/, undefined, false);
    await expect(page.getByText("1,820", { exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "분류", exact: true })).toHaveCount(0);
    await expect(anomalyCard(page)).toHaveCount(0);
    await answerNow();
    await expect(page.getByText("2,222", { exact: true }).first()).toBeVisible();
    await expect(triageCard(page).getByRole("button", { name: "분류", exact: true }).first()).toBeVisible();
  });

  test("새 연결의 무시 규칙을 기다리는 동안 앞 연결의 것을 보이지 않는다", async ({ page }) => {
    const { answerNow } = await change(page, /^GET .*\/sources\/2\/anomaly-mutes$/);
    await expect(rows(page).filter({ hasText: "인증 실패 반복" })).toHaveCount(1);
    await expect(anomalyCard(page).getByRole("button", { name: /무시 규칙 1개/ })).toHaveCount(0);
    await answerNow();
    await secondMutes(page);
  });

  test("새 연결에서 읽지 못하면 앞 연결을 읽은 때를 보이지 않는다", async ({ page }) => {
    const read = page.getByText(/^\d\d:\d\d:\d\d 기준$/);
    const seen = async () => expect(read).toHaveCount(1);
    await change(page, /^NONE/, seen, false, /\/sources\/2\/overview/);
    await expect(page.getByText("연결하지 못했습니다").first()).toBeVisible();
    await expect(read).toHaveCount(0);
  });

  test("앞 연결의 무시 규칙이 지금 연결의 것을 덮지 않는다", async ({ page }) => {
    const { answerNow } = await change(page, /^GET .*\/sources\/1\/anomaly-mutes$/);
    await secondMutes(page);
    await answerNow();
    await secondMutes(page);
  });

  test("앞 연결에서 누른 해제가 늦게 끝나도 지금 연결의 무시 규칙이 남는다", async ({ page }) => {
    const { answerNow } = await change(page, /^DELETE .*\/sources\/1\/anomaly-mutes\/7$/, async () => {
      await anomalyCard(page)
        .getByRole("button", { name: /무시 규칙 1개/ })
        .click();
      await anomalyCard(page).getByRole("button", { name: "해제" }).click();
    });
    await secondMutes(page);
    await answerNow();
    await secondMutes(page);
  });

  test("앞 연결의 로그로 센 차단 효과가 지금 연결의 것을 덮지 않는다", async ({ page }) => {
    const { answerNow } = await change(page, /^GET .*\/practice-blocks\?source=1$/);
    await expect(page.getByText("차단 후 통과 5건").first()).toBeVisible();
    await answerNow();
    await expect(page.getByText("차단 후 통과 5건").first()).toBeVisible();
  });

  test("지금 연결의 차단 효과를 기다리는 동안 앞 연결의 것을 보이지 않는다", async ({ page }) => {
    const first = Promise.withResolvers<void>();
    const view = Promise.withResolvers<void>();
    const second = Promise.withResolvers<void>();
    const asked = /\/practice-blocks\?source=1$/;
    const refresh = async () => {
      await page.route(asked, (route) => first.promise.then(() => route.fallback()));
      await page.route(/\/sources\/2\/overview/, (route) => view.promise.then(() => route.fallback()));
      await page.route(/\/practice-blocks\?source=2$/, (route) => second.promise.then(() => route.fallback()));
      const sent = page.waitForRequest(asked);
      await page.getByRole("button", { name: "새로고침" }).first().click();
      await sent;
    };
    await change(page, /^NONE/, refresh, false);
    const answered = page.waitForResponse(asked);
    first.resolve();
    await (await answered).finished();
    await page.waitForTimeout(300); // what it would set off
    view.resolve();
    await expect(page.getByText("2,222", { exact: true }).first()).toBeVisible();
    await expect(page.getByText(/차단 (확인|후 통과) \d+건/)).toHaveCount(0);
    second.resolve();
    await expect(page.getByText("차단 후 통과 5건").first()).toBeVisible();
  });

  test("앞 연결에서 저장한 분류가 늦게 끝나도 지금 연결의 개요가 남는다", async ({ page }) => {
    const { api, answerNow } = await change(page, /^(PUT|POST) .*\/sources\/1\/triage$/, async () => {
      await triageCard(page).getByRole("button", { name: "분류", exact: true }).first().click();
      await page.getByRole("dialog").getByRole("button", { name: "저장" }).click();
      await page.keyboard.press("Escape");
      await expect(page.getByRole("dialog")).toHaveCount(0);
    });
    const loads = () => api.calls.filter((c) => c.path === "/purple/sources/1/overview").length;
    const before = loads();
    await answerNow();
    await expect(page.getByText("2,222", { exact: true }).first()).toBeVisible();
    expect(loads()).toBe(before);
  });
});
