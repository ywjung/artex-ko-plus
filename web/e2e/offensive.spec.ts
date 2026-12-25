import { expect } from "@playwright/test";

import { fakeApi, test } from "./fake-api";

// 진단 현황(Offensive 첫 화면).

test("취약점 수와 심각도별 수는 전체를 센 것이고, 목록 500건을 받아 세지 않는다", async ({ page }) => {
  const recent = Array.from({ length: 8 }, (_, index) => ({
    id: `n${index + 1}`,
    finding_id: String(index + 1),
    task_id: "7",
    task_description: "실습 진단",
    vulnclass: `분류 ${index + 1}`,
    name: `취약점 ${index + 1}`,
    severity: "high",
    summary: `요약 ${index + 1}`,
    evidence: "",
    status: "pending",
    ts: "2026-12-23T01:00:00Z",
    traffic_count: 0,
  }));
  const { calls } = await fakeApi(page, (call) => {
    if (call.method !== "GET") return undefined;
    if (call.path === "/exploration/findings")
      // 쪽을 묻지 않으면 서버는 가장 새 500건까지만 준다.
      return call.query.get("page")
        ? { json: { items: recent, total: 1234, page: 1, page_size: 8 } }
        : { json: Array.from({ length: 500 }, (_, index) => ({ ...recent[0], id: `o${index}`, severity: "low" })) };
    if (call.path === "/exploration/findings/stats")
      return { json: { total: 1234, pending: 900, critical: 11, high: 222, medium: 600, low: 401 } };
    if (call.path === "/tasks") return { json: { tasks: [] } };
    if (call.path === "/exploration/activity") return { json: { items: [] } };
    if (call.path === "/tokens/conversations") return { json: [] };
    if (call.path === "/traffic") return { json: { items: [], total: 0 } };
    if (call.path === "/llm/profiles") return { json: { profiles: [] } };
    // 그 밖의 숫자 카드는 비어 있어도 된다.
    return { json: {} };
  });
  await page.goto("/offensive/");
  const card = page.locator('[data-slot="card"]', { hasText: "확인된 취약점" }).first();
  await expect(card).toContainText("1234");
  await expect(card).toContainText("심각 11");
  await expect(card).toContainText("높음 222");
  await expect(card).toContainText("중간 600");
  await expect(card).toContainText("낮음 401");
  await expect(page.getByText("분류 8")).toBeVisible();
  const lists = calls.filter((call) => call.path === "/exploration/findings");
  expect(lists.every((call) => call.query.get("limit") === "8")).toBe(true);
});
