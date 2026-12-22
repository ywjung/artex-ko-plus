import { expect, type Page, test } from "@playwright/test";

import type { SecuritySource } from "../src/lib/security-api";
import type {
  SiemAnomalyMute,
  SiemBucket,
  SiemEvent,
  SiemOverview,
  SiemTrace,
  SiemTraceEvents,
} from "../src/lib/siem-api";
import { type ApiCall, fakeApi } from "./fake-api";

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
      },
    ],
    levels: [{ key: "medium", count: 3 }],
    tactics: [],
    techniques: [],
    sources: [{ key: "10.0.0.7", count: 3 }],
    recent: [],
  },
};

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
  const from = call.query.get("from") ?? iso(SPIKE);
  const to = call.query.get("to") ?? iso(SPIKE + 30 * MIN);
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
    actions: [],
    targets: [],
    events,
    next,
    discover: [],
    approximate: false,
    warnings: [],
  };
}

// The screen's own calls; mutes is the rule list the fake keeps.
function siemApi(mutes: SiemAnomalyMute[]) {
  return (call: ApiCall) => {
    const { method, path } = call;
    if (method === "GET" && path === "/purple/sources") return { json: { sources: [source] } };
    if (method === "GET" && path === "/purple/sources/1/overview") return { json: overview };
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

async function open(page: Page, search = "?source=1&range=24h") {
  const mutes: SiemAnomalyMute[] = [];
  await page.clock.setFixedTime(NOW);
  const api = await fakeApi(page, siemApi(mutes));
  await page.goto(`/defensive/siem/${search}`);
  return { api, mutes };
}

const anomalyCard = (page: Page) =>
  page.locator("[data-slot=card]").filter({ has: page.locator("[data-slot=card-title]", { hasText: /^이상 징후/ }) });
const rulesCard = (page: Page) =>
  page
    .locator("[data-slot=card]")
    .filter({ has: page.locator("[data-slot=card-title]", { hasText: /^탐지 규칙별$/ }) });

test.describe("SIEM 개요", () => {
  test("이상 징후를 기간을 정해 무시하고, 해제하면 다시 보인다", async ({ page }) => {
    const { api } = await open(page);
    const card = anomalyCard(page);
    await expect(card.locator("[data-slot=card-title]")).toHaveText("이상 징후3");
    const rows = card.locator("ul").first().locator("li");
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
});
