import { expect, type Page, test } from "@playwright/test";

import type { ActiveFindingRetest, DuplicateGroup, Finding } from "../src/lib/types";
import { type ApiCall, type ApiReply, fakeApi } from "./fake-api";

// The findings list against a fake API that keeps the state of each finding.

const NAMES = [
  "/ftp 디렉터리 목록 노출",
  "/ftp/acquisitions.md 기밀 문서 노출",
  "/rest/user/login SQL Injection",
  "상품 리뷰 저장형 XSS",
];

function backend() {
  const findings: Finding[] = NAMES.map((name, index) => ({
    id: `n${index + 1}`,
    finding_id: String(index + 1),
    task_id: "7",
    task_description: "실습 진단",
    vulnclass: "실습",
    name,
    severity: index === 1 ? "high" : "medium",
    summary: name,
    evidence: "HTTP 200",
    status: "pending",
    confidence: index === 2 ? "observed" : index === 3 ? "inferred" : "",
    ts: "2026-12-23T01:00:00Z",
    cwe: ["CWE-548", "CWE-552", "CWE-89", ""][index],
    traffic_count: 0,
  })) as Finding[];
  const retests: ActiveFindingRetest[] = [];
  let distinct = false;
  const groups = (): DuplicateGroup[] => {
    const open = findings.slice(0, 2).filter((finding) => finding.status !== "duplicate");
    if (distinct || open.length < 2) return [];
    return [
      {
        task_id: 7,
        path: "/ftp",
        keep_id: 2,
        findings: open.map((finding) => ({
          id: Number(finding.finding_id),
          name: finding.name ?? "",
          vulnclass: finding.vulnclass,
          severity: finding.severity,
          status: finding.status,
          created_at: finding.ts,
        })),
      },
    ];
  };
  const handle = (call: ApiCall): ApiReply | undefined => {
    const base = "/exploration/findings";
    if (call.method === "GET") {
      if (call.path === base) {
        const conf = call.query.get("confidence");
        const cwe = call.query.get("cwe");
        const items = findings.filter(
          (finding) =>
            (!conf || (conf === "unproven" ? finding.confidence !== "observed" : finding.confidence === conf)) &&
            (!cwe || finding.cwe === cwe),
        );
        return { json: { items, total: items.length, page: 1, page_size: 20 } };
      }
      if (call.path === `${base}/stats`)
        return {
          json: {
            total: findings.length,
            pending: findings.filter((finding) => finding.status === "pending").length,
            critical: 0,
            high: 1,
            medium: 3,
            low: 0,
            observed: 1,
            inferred: 1,
            vulnclasses: ["실습"],
            cwes: findings.flatMap(({ cwe }) => (cwe ? [{ cwe, count: 1 }] : [])),
            tasks: [{ id: 7, name: "실습 진단", description: "", count: findings.length }],
          },
        };
      if (call.path === `${base}/duplicates`) return { json: { groups: groups() } };
      if (call.path === `${base}/retests/active`) return { json: { retests } };
    }
    const id = call.path.match(/^\/exploration\/findings\/(\d+)$/)?.[1];
    if (call.method === "GET" && id) return { json: { ...findings[Number(id) - 1], report: "" } };
    if (call.method === "PATCH" && id) {
      const finding = findings[Number(id) - 1];
      Object.assign(finding, call.body);
      return { json: finding };
    }
    if (call.method === "POST" && call.path === `${base}/retests`) {
      const { ids } = call.body as { ids: number[] };
      for (const [index, finding] of ids.entries())
        retests.push({
          id: index + 1,
          finding_id: String(finding),
          conversation_id: 100 + finding,
          status: index === 0 ? "running" : "pending",
        });
      return { status: 202, json: { started: ids.length, already_running: 0, missing: 0 } };
    }
    const stopped = call.path.match(/^\/conversations\/(\d+)\/stop$/)?.[1];
    if (call.method === "POST" && stopped) {
      const index = retests.findIndex((retest) => retest.conversation_id === Number(stopped));
      const [retest] = retests.splice(index, 1);
      findings[Number(retest.finding_id) - 1].last_retest = {
        status: "stopped",
        verdict: "",
        conversation_id: retest.conversation_id,
        finished_at: "2026-12-23T02:00:00Z",
      };
      return { json: { status: "stopping" } };
    }
    if (call.method === "POST" && call.path === `${base}/duplicates/distinct`) {
      distinct = true;
      return { json: { ok: true } };
    }
    return undefined;
  };
  return { findings, retests, handle };
}

async function open(page: Page, search = "") {
  const state = backend();
  const api = await fakeApi(page, state.handle);
  await page.goto(`/function/findings/${search}`);
  await expect(page.getByText(NAMES[search ? 3 : 2]).first()).toBeVisible();
  return { ...state, ...api };
}

test("재현 여부를 취약점 행에 배지로 보여 준다", async ({ page }) => {
  await open(page);
  const reproduced = page.locator("tr").filter({ hasText: NAMES[2] });
  await expect(reproduced).toContainText("재현 확인");
  const inferred = page.locator("tr").filter({ hasText: NAMES[3] });
  await expect(inferred).toContainText("추정");
  // 표시가 없는 취약점에는 어느 배지도 달리지 않는다.
  const unmarked = page.locator("tr").filter({ hasText: NAMES[0] });
  await expect(unmarked).not.toContainText("추정");
  await expect(unmarked).not.toContainText("재현 확인");
});

test("종결한 취약점이 재현되면 목록과 상세에 알리고, 결정을 유지하면 표시가 사라진다", async ({ page }) => {
  const { findings, calls, unexpected } = await open(page);
  Object.assign(findings[0], { status: "confirmed", retest_flag: "recurred" });
  Object.assign(findings[1], { status: "risk_accepted", retest_flag: "conflict" });
  await page.reload();
  const row = (index: number) => page.locator("tr").filter({ hasText: NAMES[index] });
  await expect(row(0)).toContainText("수정 후 재현");
  await expect(row(1)).toContainText("결정 확인 필요");
  await expect(row(2)).not.toContainText("수정 후 재현");

  const alert = page.getByTestId("finding-retest-flag");
  await page.goto("/function/findings/detail/?id=1");
  await expect(alert).toContainText("상태를 확인됨으로 다시 열었습니다");
  await expect(alert.getByRole("button")).toHaveCount(0);

  await page.goto("/function/findings/detail/?id=2");
  await expect(alert).toContainText("상태는 위험 수용입니다");
  delete findings[1].retest_flag; // what the server does on any decision
  await alert.getByRole("button", { name: "지금 결정 유지" }).click();
  await expect(alert).toHaveCount(0);
  expect(calls.findLast((call) => call.method === "PATCH")).toMatchObject({
    path: "/exploration/findings/2",
    body: { status: "risk_accepted" },
  });
  expect(unexpected.filter((call) => !call.includes("/findings/"))).toEqual([]);
});

test("재현 여부 필터로 추정·재현 확인 취약점을 거를 수 있다", async ({ page }) => {
  const { calls } = await open(page);
  await page.getByRole("combobox").filter({ hasText: "재현 여부 전체" }).click();
  await page.getByRole("option", { name: "재현 확인", exact: true }).click();
  await expect(page.locator("tr").filter({ hasText: NAMES[2] })).toBeVisible();
  await expect(page.locator("tr").filter({ hasText: NAMES[3] })).toHaveCount(0);
  await expect(page.locator("tr").filter({ hasText: NAMES[0] })).toHaveCount(0);
  expect(
    calls.some((call) => call.path === "/exploration/findings" && call.query.get("confidence") === "observed"),
  ).toBe(true);
});

test("주소의 조건으로 목록을 열고, 저장해 둔 필터는 그대로 둔다", async ({ page }) => {
  await page.addInitScript(() => {
    if (!window.localStorage.getItem("artex_finding_list_preferences"))
      window.localStorage.setItem("artex_finding_list_preferences", JSON.stringify({ sort: "time", severity: "high" }));
  });
  const saved = () => page.evaluate(() => window.localStorage.getItem("artex_finding_list_preferences") ?? "");
  const { calls } = await open(page, "?status=open&confidence=unproven");
  const lists = () => calls.filter((call) => call.path === "/exploration/findings" && call.query.has("page"));
  await expect(page.getByRole("combobox", { name: "재현 여부" })).toHaveText("재현 확인 전");
  await expect(page.getByRole("combobox", { name: "상태" }).first()).toHaveText("열린 취약점");
  await expect(page.locator("tr").filter({ hasText: NAMES[3] })).toBeVisible();
  for (const { query } of lists())
    expect([query.get("status"), query.get("confidence"), query.get("severity")]).toEqual(["open", "unproven", null]);
  expect(JSON.parse(await saved())).toEqual({ sort: "time", severity: "high" });

  // From the first change on, the filters are the user's own.
  await page.getByRole("combobox", { name: "재현 여부" }).click();
  await page.getByRole("option", { name: "추정", exact: true }).click();
  await expect(page).toHaveURL(/\/function\/findings\/$/);
  await expect
    .poll(async () => JSON.parse(await saved()))
    .toMatchObject({
      status: "open",
      confidence: "inferred",
      severity: "all",
      sort: "time",
    });
});

test("링크로 연 목록에서 정렬만 바꾸면 그것만 저장하고, 사이드바로 다시 열면 저장해 둔 필터로 돌아온다", async ({
  page,
}) => {
  const key = "artex_finding_list_preferences";
  await page.addInitScript((key) => {
    if (!window.localStorage.getItem(key))
      window.localStorage.setItem(key, JSON.stringify({ confidence: "observed", view: "flat", sort: "severity" }));
  }, key);
  const { calls } = await open(page, "?status=open&confidence=unproven");
  const confidence = page.getByRole("combobox", { name: "재현 여부" });
  const row = (index: number) => page.locator("tr").filter({ hasText: NAMES[index] });
  await expect(confidence).toHaveText("재현 확인 전");

  await page.getByRole("combobox").filter({ hasText: "심각도순" }).click();
  await page.getByRole("option", { name: "시간순" }).click();
  await expect
    .poll(() => page.evaluate((key) => JSON.parse(window.localStorage.getItem(key) ?? "{}"), key))
    .toMatchObject({ confidence: "observed", status: "all", sort: "time" });
  await expect(page).toHaveURL(/\?status=open&confidence=unproven$/);

  await page.getByRole("link", { name: "취약점", exact: true }).click();
  await expect(page).toHaveURL(/\/function\/findings\/?$/);
  await expect(confidence).toHaveText("재현 확인");
  await expect(row(2)).toBeVisible();
  await expect(row(3)).toHaveCount(0);
  const last = calls.filter((call) => call.path === "/exploration/findings" && call.query.has("page")).at(-1);
  expect([last?.query.get("status"), last?.query.get("confidence"), last?.query.get("sort")]).toEqual([
    null,
    "observed",
    "time",
  ]);

  await page.goBack();
  await expect(confidence).toHaveText("재현 확인 전");
  await expect(row(3)).toBeVisible();
});

test("CWE 번호를 보여 주고, 번호로 거르고, 행에서 고친다", async ({ page }) => {
  const { calls, unexpected } = await open(page);
  const row = (index: number) => page.locator("tr").filter({ hasText: NAMES[index] });
  await expect(row(2).getByRole("link", { name: "CWE-89" })).toHaveAttribute(
    "href",
    "https://cwe.mitre.org/data/definitions/89.html",
  );
  await expect(row(3)).not.toContainText("CWE");

  const toggle = row(3).first().locator("td").nth(1); // 가운데를 누르면 상태 상자가 열린다
  await toggle.click();
  await page.getByRole("textbox", { name: "CWE 번호" }).fill("CWE-79");
  await page.getByRole("button", { name: "저장", exact: true }).click();
  await expect(row(3).first()).toContainText("CWE-79");
  expect(calls.find((call) => call.method === "PATCH")?.body).toMatchObject({ cwe: "CWE-79" });
  await toggle.click();

  await page.getByRole("combobox", { name: "CWE 번호" }).click();
  await page.getByRole("option", { name: "CWE-89 · 1건" }).click();
  await expect(row(2)).toBeVisible();
  await expect(row(0)).toHaveCount(0);
  await expect(row(3)).toHaveCount(0);
  expect(unexpected).toEqual([]);
});

test("중복 후보에서 남길 것을 고르면 나머지만 중복이 된다", async ({ page }) => {
  const { findings, calls, unexpected } = await open(page);
  await page.getByRole("button", { name: /중복 후보 1묶음 · 취약점 2건/ }).click();
  const group = page.getByRole("region", { name: /중복 후보/ });
  await expect(group.getByText("/ftp", { exact: true })).toBeVisible();
  await expect(group.getByRole("radio", { name: NAMES[1] })).toBeChecked();

  await group.getByRole("radio", { name: NAMES[0] }).click();
  await group.getByRole("button", { name: "#1만 남기고 1건을 중복으로 표시" }).click();
  await expect(page.getByRole("button", { name: /중복 후보/ })).toHaveCount(0);
  expect(findings.map((finding) => finding.status)).toEqual(["pending", "duplicate", "pending", "pending"]);
  expect(calls.filter((call) => call.method === "PATCH")).toHaveLength(1);
  await expect(page.locator("tr").filter({ hasText: NAMES[1] })).toContainText("중복");
  expect(unexpected).toEqual([]);
});

test("서로 다른 취약점이라고 하면 아무 상태도 바꾸지 않고 제안이 사라진다", async ({ page }) => {
  const { findings, calls, unexpected } = await open(page);
  await page.getByRole("button", { name: /중복 후보/ }).click();
  await page.getByRole("button", { name: "서로 다른 취약점" }).click();
  await expect(page.getByRole("button", { name: /중복 후보/ })).toHaveCount(0);
  expect(calls.find((call) => call.path.endsWith("/distinct"))?.body).toEqual({ ids: [1, 2] });
  expect(findings.every((finding) => finding.status === "pending")).toBe(true);
  expect(unexpected).toEqual([]);
});

test("고른 취약점을 차례로 재검증하고, 모두 중지하면 결과가 목록에 남는다", async ({ page }) => {
  const { calls, unexpected } = await open(page);
  const row = (index: number) => page.locator("tr").filter({ hasText: NAMES[index] });
  await row(2).getByRole("checkbox").click();
  await row(0).getByRole("checkbox").click();
  await page.getByRole("button", { name: "선택 항목 재검증" }).click();
  const dialog = page.getByRole("dialog", { name: "취약점 2건 재검증" });
  await dialog.getByRole("textbox").fill("수정 버전 v2");
  await dialog.getByRole("button", { name: "재검증 시작" }).click();

  await expect(dialog).toHaveCount(0);
  expect(calls.find((call) => call.path === "/exploration/findings/retests")?.body).toEqual({
    ids: [3, 1],
    notes: "수정 버전 v2",
  });
  await expect(page.getByText("재검증 실행 중 1건 · 대기 1건")).toBeVisible();
  await expect(row(2).getByRole("link", { name: "재검증 중" })).toBeVisible();
  await expect(row(0).getByRole("link", { name: "재검증 대기" })).toBeVisible();
  await expect(page.getByRole("button", { name: "선택 항목 재검증" })).toHaveCount(0);

  await page.getByRole("button", { name: "모두 중지" }).click();
  await expect(page.getByText(/재검증 실행 중/)).toHaveCount(0);
  // The waiting one stops first, or it would start in between.
  expect(calls.filter((call) => call.path.endsWith("/stop")).map((call) => call.path)).toEqual([
    "/conversations/101/stop",
    "/conversations/103/stop",
  ]);
  await expect(row(2).getByRole("link", { name: /재검증 중지됨/ })).toHaveAttribute("href", /\/chat\/?\?c=103/);
  expect(unexpected).toEqual([]);
});
