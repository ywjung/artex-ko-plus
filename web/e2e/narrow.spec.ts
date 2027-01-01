import { expect, type Locator, type Page } from "@playwright/test";

import type { Finding } from "../src/lib/types";
import { type ApiCall, type ApiReply, fakeApi, test } from "./fake-api";

// Screens on a laptop and on a phone. The content area hides what sticks out of it
// sideways instead of scrolling, so what does not fit there cannot be read at all.

const LAPTOP = { width: 1024, height: 768 };
const PHONE = { width: 390, height: 844 };

const task = {
  id: "7",
  name: "실습 진단",
  description: "실습 진단",
  goal: "주요 취약점을 찾는다",
  status: "done",
  paused: false,
  created_at: "2026-12-21T03:30:00Z",
};

// A line with no place to break, as a request copied into the evidence has.
const LONG = `curl -s -X POST http://host.docker.internal:3000/rest/user/login -d '{"email":"${"a".repeat(180)}"}'`;

const findings: Finding[] = ["로그인 우회로 관리자 계정을 얻는다", "주문 내역을 다른 사용자가 읽는다"].map(
  (name, index) => ({
    id: `n${index + 1}`,
    finding_id: String(index + 1),
    task_id: "7",
    task_description: "실습 진단",
    vulnclass: "실습",
    name,
    severity: "high",
    summary: `${name}. ${LONG}`,
    evidence: LONG,
    status: "pending",
    confidence: "observed",
    ts: "2026-12-23T01:00:00Z",
    cwe: "CWE-89",
    traffic_count: 0,
    assets: [
      { id: "1", type: "endpoint", label: "http://host.docker.internal:3000/rest/user/login" },
      { id: "2", type: "endpoint", label: "http://host.docker.internal:3000/rest/basket" },
    ],
  }),
) as Finding[];

function handle(call: ApiCall): ApiReply | undefined {
  if (call.method !== "GET") return undefined;
  const detail = call.path.match(/^\/exploration\/findings\/(\d+)$/)?.[1];
  if (detail) return { json: { ...findings[Number(detail) - 1], report: LONG } };
  if (/^\/exploration\/findings\/\d+\/changes$/.test(call.path)) return { json: { changes: [] } };
  switch (call.path) {
    case "/health": // a version as long as a release's
      return { json: { ok: true, db: "ok", service: "artex", version: "20261225-666d2e4" } };
    case "/exploration/findings":
      return { json: findings };
    case "/exploration/findings/duplicates":
      return { json: { groups: [] } };
    case "/exploration/findings/retests/active":
      return { json: { retests: [] } };
    case "/tasks/7":
      return { json: task };
    case "/tasks":
      return { json: { tasks: [task] } };
    case "/stats":
      return { json: {} };
    case "/intercept/task/7":
      return { json: { items: [] } };
    case "/llm/profiles":
      return { json: { profiles: [] } };
    case "/tasks/7/comparison":
      return { status: 404, json: { error: "no earlier task" } };
  }
  return undefined;
}

// How far the widest thing on the screen reaches past the right edge of what holds it: the
// page, the area beside the sidebar, or the padded area inside it that hides what sticks out.
const hidden = (page: Page) =>
  page.evaluate(() => {
    const main = document.querySelector('main[data-slot="sidebar-inset"]');
    const holders = [document.documentElement, main, main?.querySelector(":scope > div.overflow-x-hidden")];
    return Math.max(...holders.map((holder) => (holder ? holder.scrollWidth - holder.clientWidth : 0)));
  });

for (const [device, viewport] of [
  ["a laptop", LAPTOP],
  ["a phone", PHONE],
] as const) {
  test(`on ${device} each finding of a task still shows its name`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await fakeApi(page, handle);
    await page.goto("/function/tasks/detail/?id=7&tab=findings");
    for (const { name } of findings) {
      const shown = page.getByText(name as string, { exact: true });
      await expect(shown).toBeVisible();
      // Visible, and wide enough to read a few words of it.
      expect((await shown.boundingBox())?.width).toBeGreaterThan(150);
    }
    expect(await hidden(page)).toBeLessThanOrEqual(1);
  });
}

test("on a phone a finding's details fit the screen, however long a line of its evidence is", async ({ page }) => {
  await page.setViewportSize(PHONE);
  await fakeApi(page, handle);
  await page.goto("/function/findings/detail/?id=1");
  await expect(page.getByRole("heading", { name: findings[0].name as string })).toBeVisible();
  await expect(page.getByText(LONG).first()).toBeVisible();
  expect(await hidden(page)).toBeLessThanOrEqual(1);
});

// Everything a person presses in a row, none of it past the right edge of the phone.
async function onScreen(row: Locator) {
  const buttons = await row.getByRole("button").or(row.getByRole("switch")).all();
  expect(buttons.length).toBeGreaterThan(0);
  for (const button of buttons) {
    const box = await button.boundingBox();
    expect((box?.x ?? 0) + (box?.width ?? 9999)).toBeLessThanOrEqual(PHONE.width);
  }
}

test("on a phone a rule of a task shows what it matches, and its buttons", async ({ page }) => {
  await page.setViewportSize(PHONE);
  const rule = { enabled: true, action: "block", kind: "fuzzy_domain", builtin: false };
  const rules = [
    { ...rule, id: 1, pattern: ".internal.example.go.kr", note: "운영 서버라 시험하지 않는다" },
    { ...rule, id: 2, pattern: ".5.9", kind: "fuzzy_ip", note: "", text_only: true },
  ];
  await fakeApi(page, (call) => (call.path === "/tasks/7/intercept-rules" ? { json: { rules } } : handle(call)));
  await page.goto("/function/tasks/detail/?id=7&tab=overview");
  for (const { pattern } of rules) {
    const shown = page.getByText(pattern, { exact: true });
    await expect(shown).toBeVisible();
    expect((await shown.boundingBox())?.width).toBeGreaterThan(150);
    await onScreen(shown.locator("xpath=ancestor::div[.//button][1]"));
  }
  expect(await hidden(page)).toBeLessThanOrEqual(1);
});

test("on a phone a rule for every task shows what it matches, its switch and its buttons", async ({ page }) => {
  await page.setViewportSize(PHONE);
  const rule = { enabled: true, builtin: false, created_at: "", updated_at: "" };
  const rules = [
    {
      ...rule,
      id: 1,
      kind: "exact_url",
      pattern: `https://shop.example/${"orders/".repeat(20)}`,
      note: "결제 시험 금지",
    },
    { ...rule, id: 2, kind: "fuzzy_domain", pattern: ".go.kr", note: "", builtin: true },
  ];
  await fakeApi(page, (call) => {
    if (call.path === "/asset-intercept/network") return { json: { on: true, frames: true } };
    return call.path === "/asset-intercept/rules" ? { json: { rules } } : handle(call);
  });
  await page.goto("/system/intercept/assets/");
  for (const { pattern, note } of rules) {
    const row = page.getByRole("row").filter({ hasText: pattern });
    const shown = row.getByText(pattern, { exact: true });
    await expect(shown).toBeVisible();
    expect(await shown.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1); // not cut
    if (note) await expect(row.getByText(note).filter({ visible: true })).toHaveCount(1);
    await onScreen(row);
  }
  expect(await hidden(page)).toBeLessThanOrEqual(1);
});

test("on a phone a rule for a new task has room for what it matches", async ({ page }) => {
  await page.setViewportSize(PHONE);
  await fakeApi(page, handle);
  await page.goto("/function/tasks/");
  await page.getByRole("button", { name: "새 작업" }).click();
  const sheet = page.getByRole("dialog", { name: "새 작업" });
  await sheet.getByRole("button", { name: /고급 설정/ }).click();
  await sheet.getByRole("button", { name: "규칙 추가" }).click();
  const pattern = sheet.getByPlaceholder(".go.kr");
  await pattern.scrollIntoViewIfNeeded();
  expect((await pattern.boundingBox())?.width).toBeGreaterThan(120);
  await onScreen(pattern.locator("xpath=.."));
});

test("on a phone nothing in the bar at the top wraps", async ({ page }) => {
  await page.setViewportSize(PHONE);
  await fakeApi(page, handle);
  await page.goto("/function/findings/detail/?id=1");
  await expect(page.getByRole("heading", { name: findings[0].name as string })).toBeVisible();
  const bar = page.locator('main[data-slot="sidebar-inset"] > header').first();
  // The version once took three lines there.
  const lines = await bar.evaluate((el) => {
    const counts: number[] = [];
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!node.textContent?.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(node);
      counts.push(new Set([...range.getClientRects()].map((rect) => Math.round(rect.top))).size);
    }
    return counts;
  });
  expect(Math.max(0, ...lines)).toBeLessThanOrEqual(1);
});
