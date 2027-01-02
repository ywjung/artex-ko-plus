import { expect, type Page } from "@playwright/test";

import type { ActiveFindingRetest, DuplicateGroup, Finding, FindingChange } from "../src/lib/types";
import { AA_MARK, dimTexts, focusMarkContrast, LOOKS, wear } from "./contrast";
import { type ApiCall, type ApiReply, fakeApi, test } from "./fake-api";
import { under } from "./table";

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
  const changes: FindingChange[] = [];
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
            (!cwe || finding.cwe === cwe) &&
            (call.query.get("due") !== "overdue" || (finding.due_at ?? "9") < new Date().toISOString()),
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
            overdue: findings.filter(({ due_at }) => due_at && due_at < new Date().toISOString()).length,
            vulnclasses: ["실습"],
            cwes: findings.flatMap(({ cwe }) => (cwe ? [{ cwe, count: 1 }] : [])),
            tasks: [{ id: 7, name: "실습 진단", description: "", count: findings.length }],
          },
        };
      if (call.path === `${base}/duplicates`) return { json: { groups: groups() } };
      if (call.path === `${base}/retests/active`) return { json: { retests } };
      if (/\/findings\/\d+\/changes$/.test(call.path)) return { json: { changes } };
    }
    const id = call.path.match(/^\/exploration\/findings\/(\d+)$/)?.[1];
    if (call.method === "GET" && id) return { json: { report: "", ...findings[Number(id) - 1] } };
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
  return { findings, retests, changes, handle };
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

test("노트북 화면에서 취약점 이름이 잘리지 않고, 줄의 단추는 표 안에 있다", async ({ page }) => {
  const { retests } = await open(page);
  retests.push({ id: 1, finding_id: "2", conversation_id: 102, status: "running" });
  retests.push({ id: 2, finding_id: "3", conversation_id: 103, status: "pending" });
  await page.reload();
  await expect(page.getByText("재검증 중").first()).toBeVisible();
  await expect(page.getByText("재검증 대기").first()).toBeVisible();
  for (const width of [1280, 1440, 1920]) {
    await page.setViewportSize({ width, height: 800 });
    for (const name of NAMES) {
      const row = page.getByRole("button").filter({ hasText: name }).first();
      const link = row.getByRole("link", { name }).first();
      const cut = await link.evaluate((e) => [e.scrollWidth - e.clientWidth, e.scrollHeight - e.clientHeight]);
      expect(Math.max(...cut), `${name} ${width}px`).toBeLessThanOrEqual(1);
      const table = await page.getByRole("table").first().locator("xpath=..").boundingBox();
      for (const button of await row.getByRole("button").all()) {
        const box = await button.boundingBox();
        expect((box?.x ?? 0) + (box?.width ?? 9999), `${name} ${width}px`).toBeLessThanOrEqual(
          (table?.x ?? 0) + (table?.width ?? 0),
        );
      }
    }
  }
});

// The widths of a phone, a tablet, two laptops and a desktop.
for (const width of [390, 768, 1024, 1280, 1536]) {
  test(`${width}px에서 취약점 표를 옆으로 밀지 않아도 내용과 단추가 모두 보인다`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { findings } = await open(page);
    const name = "회원가입 요청에서 role 필드 주입으로 관리자 계정을 만들 수 있음";
    Object.assign(findings[0], {
      name,
      severity: "critical",
      summary: `POST /api/Users ${"가입 요청 본문에 화면에서 보내지 않는 값을 넣는다. ".repeat(6)}`,
      task_description: "OWASP Juice Shop 모의해킹 (host.docker.internal)",
      assets: [
        { id: "1", type: "endpoint", label: "POST http://host.docker.internal:3000/api/Users" },
        { id: "2", type: "endpoint", label: "http://host.docker.internal:3000/rest/user/login" },
      ],
      due_at: "2026-12-26T00:00:00Z",
      cvss_score: 9.1,
    });
    await page.reload();
    const row = page.locator("tr").filter({ hasText: name });
    const link = row.getByRole("link", { name });
    await expect(link).toBeVisible();
    const table = page.locator("[data-slot=table-container]").first();
    expect(await table.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(1);
    expect(await link.evaluate((e) => e.scrollHeight - e.clientHeight)).toBeLessThanOrEqual(1); // not cut
    expect((await link.boundingBox())?.width).toBeGreaterThan(150);
    for (const text of ["심각", "host.docker.internal:3000/api/Users", "OWASP Juice Shop"]) {
      await expect(row.getByText(text).filter({ visible: true }).first(), text).toBeVisible();
    }
    await expect(row.getByText(/12\. 23\./).filter({ visible: true })).toHaveCount(1);
    await expect(await under(table, row, /^심각도/)).toContainText("심각");
    await expect(await under(table, row, /^취약점 이름/)).toContainText(name);
    await expect(await under(table, row, /^상태/)).toContainText("처리 대기");
    const controls = await row.getByRole("button").or(row.getByRole("combobox")).or(row.getByRole("checkbox")).all();
    expect(controls.length).toBeGreaterThanOrEqual(5);
    for (const control of controls) {
      const box = await control.boundingBox();
      expect((box?.x ?? 0) + (box?.width ?? 9999)).toBeLessThanOrEqual(width);
    }
    // Opened, the row shows its evidence over the whole width and takes none of the name's.
    const wide = (await link.boundingBox())?.width ?? 0;
    await row.press("Enter");
    const evidence = page.locator("pre").filter({ hasText: "HTTP 200" });
    await expect(evidence).toBeVisible();
    const held = (await table.boundingBox())?.width ?? 0;
    expect((await evidence.boundingBox())?.width).toBeGreaterThan(held * 0.8);
    expect(Math.abs(((await link.boundingBox())?.width ?? 0) - wide)).toBeLessThanOrEqual(5);
    expect(await table.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(1);
    await expect(page.getByRole("checkbox", { name: "현재 페이지 전체 선택" }).first()).toBeVisible();
  });
}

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

test("근거에 적힌 외부 그림은 불러오지 않고 주소만 보여 준다", async ({ page }) => {
  const outside: string[] = [];
  await page.route(/evil\.example/, (route) => {
    outside.push(route.request().url());
    return route.abort();
  });
  const { findings } = await open(page);
  findings[2].report = "대상의 답: ![로고](https://evil.example/p.png?d=secret) 끝";
  await page.goto("/function/findings/detail/?id=3");
  await expect(page.getByText("[로고: https://evil.example/p.png?d=secret]")).toBeVisible();
  expect(outside).toEqual([]);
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

const inDays = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();

test("위험을 수용하려면 이유를 적어야 하고, 저장하지 못하면 적은 것이 남는다", async ({ page }) => {
  let refuse = true;
  const state = backend();
  const { calls } = await fakeApi(page, (call) =>
    refuse && call.method === "PATCH" ? { status: 400, json: { error: "만료일이 지났습니다" } } : state.handle(call),
  );
  await page.goto("/function/findings/");
  const row = page.locator("tr").filter({ hasText: NAMES[2] });
  await row.getByRole("combobox").click();
  await page.getByRole("option", { name: "위험 수용" }).click();
  const dialog = page.getByRole("dialog", { name: "위험 수용" });
  const submit = dialog.getByRole("button", { name: "위험 수용" });
  await expect(dialog).toContainText(NAMES[2]);
  await expect(submit).toBeDisabled();
  expect(calls.filter((call) => call.method === "PATCH")).toEqual([]);

  await dialog.getByLabel("수용하는 이유").fill("내부망 전용 시험 서버");
  await dialog.getByLabel("수용 기간").selectOption("날짜 직접 고르기");
  await expect(submit).toBeDisabled();
  await dialog.getByLabel("수용 기간").selectOption("30일 동안");
  await submit.click();
  await expect(page.getByText("저장하지 못했습니다: 만료일이 지났습니다")).toBeVisible();
  await expect(dialog.getByLabel("수용하는 이유")).toHaveValue("내부망 전용 시험 서버");
  await expect(row).toContainText("처리 대기");

  refuse = false;
  await submit.click();
  await expect(dialog).toHaveCount(0);
  await expect(row).toContainText("위험 수용");
  const body = calls.findLast((call) => call.method === "PATCH")?.body as Record<string, string>;
  expect(body).toMatchObject({ status: "risk_accepted", reason: "내부망 전용 시험 서버" });
  const days = (new Date(body.accepted_until).getTime() - Date.now()) / 86_400_000;
  expect(days).toBeGreaterThan(30);
  expect(days).toBeLessThan(31);
});

test("기한이 지난 취약점과 CVSS 점수를 목록에 보이고, 기한으로 거르고, 먼저 고칠 순서로 세운다", async ({ page }) => {
  const { findings, calls, unexpected } = await open(page);
  Object.assign(findings[0], {
    due_at: inDays(-3),
    cvss: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    cvss_score: 5.3,
  });
  Object.assign(findings[1], { due_at: inDays(2) });
  Object.assign(findings[2], { due_at: inDays(60) });
  await page.reload();
  const row = (index: number) => page.locator("tr").filter({ hasText: NAMES[index] });
  await expect(row(0)).toContainText("기한 3일 지남");
  await expect(row(0)).toContainText("CVSS 5.3");
  await expect(row(1)).toContainText("기한 2일 남음");
  await expect(row(2)).not.toContainText("기한");

  await page.getByRole("combobox", { name: "정렬" }).click();
  await page.getByRole("option", { name: "먼저 고칠 순서" }).click();
  await page.getByRole("combobox", { name: "조치 기한" }).click();
  await page.getByRole("option", { name: "기한 지남" }).click();
  await expect(row(0)).toBeVisible();
  await expect(row(1)).toHaveCount(0);
  const last = calls.filter((call) => call.path === "/exploration/findings" && call.query.has("page")).at(-1);
  expect([last?.query.get("due"), last?.query.get("sort")]).toEqual(["overdue", "priority"]);

  // The filter holds for the export, and SARIF is one of its formats.
  await page.getByRole("button", { name: "내보내기" }).first().click();
  await page.getByRole("radio", { name: /SARIF 2\.1\.0/ }).click();
  await page.getByRole("dialog").getByRole("button", { name: "내보내기" }).click();
  await expect.poll(() => calls.find((call) => call.path.endsWith("/export"))?.query.get("format")).toBe("sarif");
  expect(calls.find((call) => call.path.endsWith("/export"))?.query.get("due")).toBe("overdue");
  expect(unexpected.filter((call) => !call.includes("/export"))).toEqual([]);
});

test("상세에서 기한과 CVSS를 고치고, 바뀐 이력과 수용한 이유를 본다", async ({ page }) => {
  const { findings, changes, calls } = await open(page);
  Object.assign(findings[2], { due_at: inDays(-1), due_chosen: true, severity: "medium" });
  changes.push({
    id: 1,
    field: "status",
    before: "pending",
    after: "risk_accepted",
    reason: "내부망 전용",
    actor: "user",
    at: "2026-12-23T01:00:00Z",
  });
  await page.goto("/function/findings/detail/?id=3");
  const history = page.getByTestId("finding-history");
  await expect(history).toContainText("처리 대기→다음으로 변경위험 수용");
  await expect(history).toContainText("내부망 전용");
  await expect(history).toContainText("사용자");
  await expect(page.getByText("기한 1일 지남")).toBeVisible();

  await page.getByRole("button", { name: "조치 기한 변경" }).click();
  await page.getByLabel("조치 기한 변경", { exact: true }).last().fill("2030-01-31");
  await page.getByRole("button", { name: "저장", exact: true }).click();
  await expect(page.getByText("2030-01-31")).toBeVisible();
  await expect(page.getByText("기한 1일 지남")).toHaveCount(0);
  const patches = () => calls.filter((call) => call.method === "PATCH").map((call) => call.body);
  expect(patches().at(-1)).toEqual({ due_at: "2030-01-31T14:59:59.000Z" });
  await page.getByRole("button", { name: "조치 기한 변경" }).click();
  await page.getByRole("button", { name: "심각도별 기한으로" }).click();
  await expect.poll(() => patches().at(-1)).toEqual({ due_at: "" });
  // Its own save button is there until it has closed.
  await expect(page.getByRole("button", { name: "심각도별 기한으로" })).toHaveCount(0);

  await page.getByRole("button", { name: "CVSS 벡터 변경" }).click();
  findings[2].cvss_score = 9.8; // what the server makes of the vector
  await page.getByPlaceholder(/^CVSS:3\.1/).fill("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
  await page.getByRole("button", { name: "저장", exact: true }).click();
  await expect(page.getByText("9.8 · 심각")).toBeVisible();
  await expect(page.getByText("점수의 등급이 지금 심각도(중간)와 다릅니다.")).toBeVisible();

  Object.assign(findings[2], { status: "risk_accepted", accepted_reason: "내부망 전용", accepted_until: inDays(10) });
  await page.reload();
  await expect(page.getByText("내부망 전용").first()).toBeVisible();
  await expect(page.getByText(/지나면 다시 열립니다/)).toBeVisible();
  await expect(page.getByRole("button", { name: "조치 기한 변경" })).toHaveCount(0);
});

test("2쪽을 보다가 검색어를 넣으면, 기다리지 않아도 새 결과의 첫 쪽이 나온다", async ({ page }) => {
  // 45건, 그중 "특별"이 23건: 검색하면 두 쪽이 된다.
  const all = Array.from({ length: 45 }, (_, index) => {
    const number = String(index + 1).padStart(2, "0");
    return {
      id: `n${number}`,
      finding_id: String(index + 1),
      task_id: "7",
      task_description: "실습 진단",
      vulnclass: "실습",
      name: `${index % 2 === 0 ? "특별" : "보통"} 취약점 ${number}`,
      severity: "medium",
      summary: "",
      evidence: "",
      status: "pending",
      confidence: "",
      ts: "2026-12-23T01:00:00Z",
      traffic_count: 0,
    };
  });
  const { calls } = await fakeApi(page, (call) => {
    if (call.method !== "GET") return undefined;
    if (call.path === "/exploration/findings") {
      const word = call.query.get("q") ?? "";
      const found = all.filter(({ name }) => name.includes(word));
      const size = Number(call.query.get("limit") ?? 20);
      const start = (Number(call.query.get("page") ?? 1) - 1) * size;
      return { json: { items: found.slice(start, start + size), total: found.length, page: 1, page_size: size } };
    }
    if (call.path === "/exploration/findings/stats")
      return {
        json: {
          total: all.length,
          pending: all.length,
          critical: 0,
          high: 0,
          medium: all.length,
          low: 0,
          observed: 0,
          inferred: 0,
          overdue: 0,
          vulnclasses: ["실습"],
          cwes: [],
          tasks: [{ id: 7, name: "실습 진단", description: "", count: all.length }],
        },
      };
    if (call.path === "/exploration/findings/duplicates") return { json: { groups: [] } };
    if (call.path === "/exploration/findings/retests/active") return { json: { retests: [] } };
    return undefined;
  });
  await page.goto("/function/findings/");
  await expect(page.getByText("특별 취약점 01")).toBeVisible();
  await page.getByRole("button", { name: "다음 페이지" }).click();
  await expect(page.getByText("특별 취약점 21")).toBeVisible();

  await page.getByPlaceholder("취약점 내용 검색").fill("특별");
  // The list asks again every five seconds: the first page has to be there before that.
  await expect(page.getByText("특별 취약점 01")).toBeVisible({ timeout: 3000 });
  await expect(page.getByText("특별 취약점 41")).toHaveCount(0);
  const searched = calls.filter((call) => call.path === "/exploration/findings" && call.query.get("q") === "특별");
  expect(searched.map((call) => call.query.get("page"))).toContain("1");
});

for (const theme of ["light", "dark"] as const) {
  test(`in the ${theme} theme the status box of a finding shows where the keyboard is`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await open(page);

    const status = page.locator("tr").filter({ hasText: NAMES[2] }).getByRole("combobox");
    // Leave it and come back with the keyboard: only then does a control show its mark.
    await status.focus();
    await page.keyboard.press("Shift+Tab");
    await page.keyboard.press("Tab");
    await expect(status).toBeFocused();
    expect(await focusMarkContrast(status)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme the open status list shows which choice the keyboard is on`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await open(page);

    await page.locator("tr").filter({ hasText: NAMES[2] }).getByRole("combobox").focus();
    await page.keyboard.press("Enter");
    // The list opens on the status the finding has; the arrow moves on to the next.
    const choice = page.getByRole("option").and(page.locator(":focus"));
    await expect(choice).toHaveCount(1);
    const first = (await choice.textContent()) ?? "";
    await page.keyboard.press("ArrowDown");
    await expect(choice).not.toHaveText(first);
    expect(await focusMarkContrast(choice)).toBeGreaterThanOrEqual(AA_MARK);
  });
}

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme every text of the list is readable`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    await open(page);
    expect(await dimTexts(page), "the list").toEqual([]);

    await page.locator("tr").filter({ hasText: NAMES[2] }).hover();
    expect(await dimTexts(page), "with the pointer on a row").toEqual([]);
  });
}

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme every text of a finding's own page is readable`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    const { findings, handle } = backend();
    findings[1].status = "risk_accepted";
    await fakeApi(page, handle);
    await page.goto("/function/findings/detail/?id=2");
    const status = page.getByRole("combobox").filter({ hasText: "위험 수용" });
    await expect(status).toBeVisible();
    expect(await dimTexts(page), "the page").toEqual([]);

    await status.hover();
    expect(await dimTexts(page), "with the pointer on the status").toEqual([]);
  });
}
