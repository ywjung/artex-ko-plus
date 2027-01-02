import { expect, type Page } from "@playwright/test";

import type { FindingDefense, PurpleOverview } from "../src/lib/purple-api";
import type { DefenseExecution, SecuritySource } from "../src/lib/security-api";
import type { DetectionGap, DetectionGaps } from "../src/lib/siem-api";
import type { Finding } from "../src/lib/types";
import { type ApiCall, type ApiReply, fakeApi, test } from "./fake-api";

// Defense validation: several findings at once from the list, and one finding with the
// connected SIEM as the default.

const source: SecuritySource = {
  id: "3",
  name: "실습 OpenSearch",
  revision: 1,
  enabled: true,
  credential_set: true,
  updated_at: "2026-12-24T00:00:00Z",
  config: {
    type: "opensearch",
    base_url: "https://siem.invalid",
    streams: [
      { kind: "audit", index: "web" },
      { kind: "alert", index: "web", findings: "artex_web" },
    ],
  } as SecuritySource["config"],
};
const splunkWithoutPassword = { ...source, id: "2", name: "비밀번호 없는 연결", credential_set: false };

const item = (id: string, over: Partial<PurpleOverview["items"][number]> = {}): PurpleOverview["items"][number] => ({
  finding_id: id,
  name: `취약점 ${id}`,
  vulnclass: "실습",
  severity: "high",
  finding_status: "pending",
  state: "unplanned",
  plan_revision: 0,
  detection: "not_tested",
  prevention: "not_tested",
  updated_at: "2026-12-24T00:00:00Z",
  execution_state: "none",
  ...over,
});

const overview = (items: PurpleOverview["items"]): PurpleOverview => ({
  stats: {
    total_findings: items.length,
    planned: 0,
    validated: 0,
    needs_revalidation: 0,
    detected: 0,
    missed: 0,
    blocked: 0,
    execution_total: 0,
    execution_detected: 0,
    execution_missed: 0,
    execution_blocked: 0,
    execution_inconclusive: 0,
  },
  items,
  total: items.length,
  page: 1,
  limit: 20,
});

const noGaps: DetectionGaps = {
  open: 3,
  alerted: 0,
  matched: 3,
  absent: 0,
  no_path: 0,
  setting: 0,
  unrecorded: [],
  rules: 8,
  gaps: [],
  warnings: [],
};

const gap = (id: string, name: string, path: string, hard: boolean): DetectionGap => ({
  finding_id: id,
  task_id: "7",
  name,
  vulnclass: "실습",
  severity: "high",
  hard,
  requests: 4,
  succeeded: 3,
  log_paths: [path],
  last: new Date(Date.now() - 86_400_000).toISOString(),
});

test("로그에 있지만 규칙에 걸리지 않는 취약점을 보여 주고 규칙 초안으로 잇는다", async ({ page }) => {
  const gaps = [
    gap("21", "리뷰 저장형 XSS", "/rest/products/1/reviews", false),
    gap("22", "장바구니 BOLA", "/rest/basket/2", true),
  ];
  let answer: ApiReply = {
    json: { ...noGaps, open: 10, alerted: 1, matched: 3, absent: 1, no_path: 1, setting: 1, unrecorded: ["23"], gaps },
  };
  await fakeApi(page, (call): ApiReply | undefined => {
    if (call.path === "/purple/overview") return { json: overview([item("21"), item("22")]) };
    if (call.path === "/purple/sources") return { json: { sources: [splunkWithoutPassword, source] } };
    if (call.path === "/purple/sources/3/detection-gaps") return answer;
    return undefined;
  });
  await page.goto("/function/purple/");

  await expect(
    page.getByText(
      "열린 취약점 10건을 규칙 8개와 비교했습니다. 지금 규칙과 일치 3건, 일치하지 않음 2건. 나머지 가운데 1건은 경보 로그에 이미 실제 경보가 있습니다.",
    ),
  ).toBeVisible();
  const review = page.getByRole("row", { name: /리뷰 저장형 XSS/ });
  await expect(review.getByText("4건 (성공 응답 3건)")).toBeVisible();
  await expect(review.getByRole("link", { name: "규칙 초안 만들기" })).toHaveAttribute("href", /id=21&tab=defense/);
  await expect(review.getByRole("link", { name: "요청 보기" })).toHaveAttribute(
    "href",
    /\/defensive\/siem\/?\?source=3&range=7d&trace=1&path=%2Frest%2Fproducts%2F1%2Freviews&from=/,
  );
  const basket = page.getByRole("row", { name: /장바구니 BOLA/ });
  await expect(basket.getByText("요청 하나로는 구분하기 어려움")).toBeVisible();
  await expect(basket.getByRole("link", { name: "방어 검증 열기" })).toBeVisible();

  // A log without the query and the body cannot show the attack, so no rule is missing.
  await expect(page.getByText(/규칙으로 판정할 수 없는 취약점 1건/)).toBeVisible();
  await expect(page.getByRole("link", { name: "#23" })).toHaveAttribute("href", /id=23&tab=defense/);

  // When the rules cannot be read, no finding may look unnoticed.
  answer = { status: 400, json: { error: "연결 계정에 규칙 정의를 읽을 권한이 없습니다" } };
  await page.getByRole("button", { name: "다시 확인" }).click();
  await expect(page.getByText(/탐지 규칙과 비교하지 못했습니다: .*권한이 없습니다/)).toBeVisible();
  await expect(review.getByText("4건 (성공 응답 3건)")).toHaveCount(0);
});

test("창 너비와 관계없이 두 표를 옆으로 밀지 않고 내용과 단추를 본다", async ({ page }) => {
  const name = "OWASP Juice Shop 회원가입 요청에서 role 필드 주입으로 관리자 계정을 만들 수 있음";
  const listed = item("21", {
    name,
    severity: "critical",
    state: "current",
    plan_revision: 3,
    detection: "missed",
    prevention: "not_blocked",
    execution_state: "current",
    execution_id: "31",
    execution_status: "running",
    basis: "run",
    result: "missed",
  });
  const gaps = [gap("22", name, `/rest/products/${"long-segment/".repeat(8)}reviews`, false)];
  await fakeApi(page, (call): ApiReply | undefined => {
    if (call.path === "/purple/overview") return { json: overview([listed]) };
    if (call.path === "/purple/sources") return { json: { sources: [source] } };
    if (call.path === "/purple/sources/3/detection-gaps") return { json: { ...noGaps, gaps } };
    return undefined;
  });
  for (const width of [390, 768, 1024, 1280]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/function/purple/");
    const row = page.getByRole("row").filter({ hasText: name });
    await expect(row).toHaveCount(2);
    for (const text of ["#31 · 진행 중", "4건 (성공 응답 3건)", "검증 열기", "규칙 초안 만들기", "심각"]) {
      const seen = row.getByText(text).filter({ visible: true }).first();
      await expect(seen, `${text} ${width}px`).toBeVisible();
      const box = await seen.boundingBox();
      expect((box?.x ?? 0) + (box?.width ?? 9999), `${text} ${width}px`).toBeLessThanOrEqual(width);
    }
    for (const link of await page.getByRole("link", { name, exact: true }).all()) {
      expect(await link.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(1);
      expect((await link.boundingBox())?.width).toBeGreaterThan(150);
    }
    const beyond = await page
      .locator("main [data-slot=table-container]")
      .evaluateAll((all) => Math.max(...all.map((e) => e.scrollWidth - e.clientWidth)));
    expect(beyond, `${width}px`).toBeLessThanOrEqual(1);
  }
});

test("주소의 조건으로 목록을 열고, 판단이 실행 결과인지 수동 기록인지 보여 준다", async ({ page }) => {
  const run = item("31", { basis: "run", result: "missed" });
  const manual = item("32", { basis: "manual", result: "missed" });
  const gaps = Array.from({ length: 12 }, (_, index) => gap(String(index + 50), `빈틈 ${index}`, "/a", false));
  const { calls } = await fakeApi(page, (call): ApiReply | undefined => {
    if (call.path === "/purple/overview") {
      const filter = call.query.get("filter");
      const items =
        filter === "missed" ? [run, manual] : filter === "manual" ? [manual] : filter === "all" ? [run] : [];
      const data = overview(items);
      return { json: { ...data, stats: { ...data.stats, total_findings: 9 } } };
    }
    if (call.path === "/purple/sources") return { json: { sources: [source] } };
    if (call.path === "/purple/sources/3/detection-gaps") return { json: { ...noGaps, gaps } };
    return undefined;
  });
  await page.goto("/function/purple/?filter=missed");

  const filter = page.getByLabel("목록에서 볼 취약점");
  await expect(filter).toHaveValue("missed");
  await expect(page.getByText("빈틈 11")).toBeAttached(); // a long table that comes later
  await expect(filter).toBeInViewport();
  await expect(page.getByText("실행 결과 · 미탐지")).toHaveCount(1);
  await expect(page.getByText("수동 기록 · 미탐지")).toHaveCount(1);
  await expect(page.getByRole("link", { name: "공방 개선에서 규칙 보완" })).toHaveAttribute("href", "/closed-loop/");
  // The unfiltered list was not asked for.
  expect(calls.filter((call) => call.path === "/purple/overview").map((call) => call.query.get("filter"))).toEqual(
    expect.not.arrayContaining(["all"]),
  );

  await filter.selectOption("manual");
  await expect(page).toHaveURL(/\?filter=manual$/);
  await expect(page.getByText("실행 결과 · 미탐지")).toHaveCount(0);
  await expect(page.getByText("수동 기록 · 미탐지")).toHaveCount(1);
  await filter.selectOption("checked");
  await expect(page.getByText("조건에 맞는 취약점이 없습니다.")).toBeVisible();

  // The same page from the sidebar asks for no filter.
  await page.getByRole("link", { name: "공격·방어 검증", exact: true }).click();
  await expect(page).toHaveURL(/\/function\/purple\/?$/);
  await expect(filter).toHaveValue("all");
  await expect(page.getByText("실행 결과 · 미탐지")).toHaveCount(1);
});

test("목록에서 여러 취약점을 골라 한 번에 방어 검증한다", async ({ page }) => {
  const items = [item("11"), item("12"), item("13")];
  let started: ApiCall | undefined;
  await fakeApi(page, (call): ApiReply | undefined => {
    if (call.path === "/purple/overview") return { json: overview(items) };
    if (call.path === "/purple/sources/3/detection-gaps") return { json: noGaps };
    if (call.path === "/purple/sources") return { json: { sources: [splunkWithoutPassword, source] } };
    if (call.path === "/purple/executions" && call.method === "POST") {
      started = call;
      for (const id of [0, 2]) {
        items[id] = item(items[id].finding_id, {
          execution_state: "current",
          execution_id: String(id + 1),
          execution_status: id ? "pending" : "running",
        });
      }
      return { status: 202, json: { started: 2, skipped: 0, missing: 0 } };
    }
    return undefined;
  });
  await page.goto("/function/purple/");

  await expect(page.getByRole("button", { name: "검증할 취약점을 고르세요" })).toBeDisabled();
  await page.getByRole("checkbox", { name: "이 페이지의 취약점 모두 선택" }).click();
  await page.getByRole("checkbox", { name: "취약점 #12 선택" }).click();
  await page.getByRole("button", { name: "선택한 2건 방어 검증" }).click();

  const dialog = page.getByRole("dialog", { name: "취약점 2건 방어 검증" });
  await expect(dialog.getByLabel("로그·경보 연결").locator("option")).toHaveText(["실습 OpenSearch"]);
  await expect(dialog.getByText("모델 비용이 듭니다")).toBeVisible();
  await dialog.getByRole("button", { name: "검증 시작" }).click();

  await expect(page.getByText("2건의 방어 검증을 시작했습니다.")).toBeVisible();
  expect(started?.body).toEqual({ ids: [11, 13], source_id: "3" });
  await expect(page.getByRole("link", { name: "#1 · 진행 중" })).toBeVisible();
  await expect(page.getByRole("button", { name: "검증할 취약점을 고르세요" })).toBeDisabled();
});

const finding = {
  id: "n9",
  finding_id: "9",
  task_id: "7",
  task_description: "실습 진단",
  vulnclass: "실습",
  name: "검색 SQL 삽입",
  severity: "high",
  summary: "요약",
  evidence: "HTTP 500",
  status: "pending",
  ts: "2026-12-23T01:00:00Z",
  traffic_count: 0,
} as Finding;

const plan = {
  revision: 1,
  hypothesis: "검색 요청이 경보를 남긴다",
  log_source: "",
  rule_format: "query",
  rule_text: "",
  remediation: "",
  updated_at: "2026-12-24T00:00:00Z",
} as FindingDefense["plan"];

const rule = {
  name: "검색 SQL",
  any: [{ all: [{ field: "path", op: "equals", value: "/rest/products/search", case_sensitive: false }] }],
};
const sigma = "title: '검색 SQL'\nlogsource:\n  category: artex_web\n";

const at = (ago: number) => new Date(Date.now() - ago).toISOString();

function execution(endedAgo: number, collection: Partial<DefenseExecution["collection"]> = {}): DefenseExecution {
  return {
    id: "5",
    finding_id: "9",
    source_id: "3",
    source_kind: "splunk",
    retest_id: 8,
    correlation_id: "00000000-0000-4000-8000-000000000005",
    source_revision: 1,
    source_snapshot: source,
    plan_snapshot: plan,
    evidence_version: 0,
    source_fingerprint: "f",
    remediation_note: "",
    created_at: at(endedAgo + 60_000),
    retest: { id: 8, finding_id: 9, status: "completed", verdict: "reproduced", finished_at: at(endedAgo) },
    assessments: [],
    assessments_truncated: false,
    state: "current",
    collection: {
      state: "waiting",
      next: at(endedAgo - 180_000),
      tries: 0,
      error: "",
      provisional: false,
      ...collection,
    },
  } as unknown as DefenseExecution;
}

async function detail(
  page: Page,
  defense: Partial<FindingDefense>,
  sources: SecuritySource[],
  runs: DefenseExecution[],
) {
  const state: FindingDefense = {
    source_fingerprint: "f",
    plan,
    suggested_hypothesis: "",
    scenario: null,
    suggested_rule_format: "sigma",
    evidence_version: 0,
    validations: [],
    state: "untested",
    schedule: null,
    ...defense,
  };
  const base = "/exploration/findings/9";
  const api = await fakeApi(page, (call): ApiReply | undefined => {
    if (call.path === base) return { json: finding };
    if (call.path === `${base}/defense` && call.method === "GET") return { json: state };
    if (call.path === `${base}/defense/executions`) return { json: { executions: runs } };
    if (call.path === `${base}/defense/scenario/generate`) return { json: state };
    if (call.path === `${base}/defense/schedule`) {
      const { every_days, source_id } = call.body as { every_days: number; source_id: string };
      const next_at = new Date(Date.now() + every_days * 86_400_000).toISOString();
      state.schedule = every_days ? { every_days, source_id, next_at, note: "" } : null;
      return { json: state };
    }
    if (call.path === "/purple/sources") return { json: { sources } };
    if (call.method === "GET") return { json: {} };
    return undefined;
  });
  await page.goto("/function/findings/detail/?id=9&tab=defense");
  return api;
}

test("쓸 수 있는 로그 연결이 있으면 기본으로 고르고, 끝난 실행은 자동 조회를 알린다", async ({ page }) => {
  await detail(page, {}, [splunkWithoutPassword, source], [execution(60_000)]);

  await expect(page.getByLabel("1. 검증 근거 연결")).toHaveValue("splunk");
  await expect(page.getByLabel("로그·경보 연결")).toHaveValue("3");
  await expect(page.getByText(/쯤 로그를 자동으로 조회합니다/)).toBeVisible();
});

test("로그 연결이 없으면 파일로 시작하고, 자동 조회가 왜 기다리거나 멈췄는지 보여 준다", async ({ page }) => {
  const retrying = execution(600_000, {
    state: "retrying",
    tries: 3,
    error: "로그를 받지 못했습니다",
    provisional: true,
  });
  await detail(page, {}, [splunkWithoutPassword], [retrying]);

  await expect(page.getByLabel("1. 검증 근거 연결")).toHaveValue("file");
  const status = page.getByRole("status").filter({ hasText: "자동 조회" });
  await expect(status).toContainText("잠정 결과입니다");
  await expect(status).toContainText(/자동 조회가 3번 실패했습니다: 로그를 받지 못했습니다\. .+쯤 다시 조회합니다/);

  Object.assign(retrying, { collection: { ...retrying.collection, state: "stopped", error: "연결이 변경됐습니다" } });
  await page.reload();
  await expect(status).toContainText("자동 조회를 멈췄습니다: 연결이 변경됐습니다");
});

test("규칙 초안은 연결된 SIEM의 형식을 먼저 고르고, 다른 형식으로 다시 만들 수 있다", async ({ page }) => {
  const scenario = {
    state: "current",
    title: "검색 SQL 삽입",
    id: "1",
    attack_steps: [{ id: "a1", description: "검색 요청", basis: "observed", evidence: "" }],
    stages: [
      {
        id: "s1",
        attack_step_id: "a1",
        title: "검색 요청",
        equipment: [],
        log_sources: ["감사 로그"],
        required_fields: ["path"],
        rule_draft: { format: "sigma", query: sigma, rationale: "근거", filter: rule },
        benign_baseline: "",
        success_criteria: "",
        limitations: [],
      },
    ],
  } as unknown as FindingDefense["scenario"];
  const { calls } = await detail(page, { scenario }, [source], []);

  const format = page.getByLabel("규칙 형식", { exact: true }).first();
  await expect(format).toHaveValue("sigma");
  await expect(page.getByRole("button", { name: "이 형식으로 다시 생성" })).toHaveCount(0);
  await format.selectOption("spl");
  await page.getByRole("button", { name: "이 형식으로 다시 생성" }).click();
  await expect
    .poll(() => calls.find((call) => call.path.endsWith("/scenario/generate"))?.query.get("format"))
    .toBe("spl");
});

test("방어 검증을 주기적으로 다시 하게 정하고 끌 수 있으며, 시작하지 못한 이유를 보여 준다", async ({ page }) => {
  const schedule = { every_days: 90, source_id: "3", next_at: at(-86_400_000), note: "재검증 모델이 없습니다" };
  const { calls } = await detail(page, { schedule }, [splunkWithoutPassword, source], []);
  const card = page.getByTestId("defense-schedule");
  await expect(card.getByLabel("주기")).toHaveValue("90");
  await expect(card).toContainText("지난번에 시작하지 못했습니다: 재검증 모델이 없습니다");
  await expect(card.getByRole("button", { name: "저장" })).toBeDisabled();
  // Only a connection that can be used is offered.
  await expect(card.getByLabel("로그 연결").locator("option")).toHaveCount(1);

  await card.getByLabel("주기").selectOption("7일마다");
  await card.getByRole("button", { name: "저장" }).click();
  await expect(card).not.toContainText("시작하지 못했습니다");
  await expect(card).toContainText("다음 실행:");
  const put = () => calls.findLast((call) => call.method === "PUT");
  expect(put()).toMatchObject({
    path: "/exploration/findings/9/defense/schedule",
    body: { every_days: 7, source_id: "3" },
  });

  await card.getByLabel("주기").selectOption("끄기");
  await card.getByRole("button", { name: "저장" }).click();
  await expect(card).not.toContainText("다음 실행:");
  expect(put()?.body).toMatchObject({ every_days: 0 });
});

test("쓰던 로그 연결을 쓸 수 없으면 다른 연결을 골라야 저장한다", async ({ page }) => {
  const schedule = { every_days: 30, source_id: "77", next_at: at(-86_400_000), note: "" };
  await detail(page, { schedule }, [source], []);
  const card = page.getByTestId("defense-schedule");
  await expect(card.getByLabel("로그 연결")).toHaveValue("");
  await card.getByLabel("주기").selectOption("7일마다");
  await expect(card.getByRole("button", { name: "저장" })).toBeDisabled();
  await card.getByLabel("로그 연결").selectOption("3");
  await expect(card.getByRole("button", { name: "저장" })).toBeEnabled();
});

test("앞서 탐지하던 것을 놓친 실행을 표시한다", async ({ page }) => {
  const run = { ...execution(3_600_000), regression: "detection" as const };
  await detail(page, {}, [source], [run]);
  await expect(page.getByText("탐지 약해짐")).toBeVisible();
});
