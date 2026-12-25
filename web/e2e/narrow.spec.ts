import { expect, type Page } from "@playwright/test";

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
