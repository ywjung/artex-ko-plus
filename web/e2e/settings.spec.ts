import { expect } from "@playwright/test";

import type { AssetInterceptRule, NotificationChannel, Settings } from "../src/lib/types";
import { AA, textContrast } from "./contrast";
import { type ApiCall, fakeApi, test } from "./fake-api";

// Settings of what is done about findings: how long they may stay open, and who is told.

test("심각도별 조치 기한을 고쳐 저장하고, 잘못 적으면 보내지 않는다", async ({ page }) => {
  const settings = {
    workers: 3,
    finding_due_days: { critical: 7, high: 30, medium: 90, low: 120 },
  } as Settings;
  const { calls } = await fakeApi(page, (call: ApiCall) => {
    if (call.path !== "/settings") return undefined;
    if (call.method !== "GET") Object.assign(settings, call.body);
    return { json: settings };
  });
  const sent = () => calls.filter((call) => call.path === "/settings" && call.method !== "GET");
  await page.goto("/system/settings/");
  const days = (severity: string) => page.locator(`#due-${severity}`);
  await expect(days("critical")).toHaveValue("7");
  await expect(days("low")).toHaveValue("120");
  const save = page.locator("[data-slot=card]").filter({ hasText: "취약점 조치 기한" }).getByRole("button");

  await days("low").fill("");
  await save.click();
  await expect(page.getByText("0부터 3650까지의 일수를 모두 적어 주세요")).toBeVisible();
  expect(sent()).toEqual([]);

  await days("low").fill("0");
  await days("critical").fill("3");
  await save.click();
  await expect(page.getByText("조치 기한을 저장했습니다")).toBeVisible();
  expect(sent().map((call) => call.body)).toEqual([
    { finding_due_days: { critical: 3, high: 30, medium: 90, low: 0 } },
  ]);
});

test("전역 프록시는 적기만 해서는 설정됨으로 보이지 않고, 저장해야 바뀐다", async ({ page }) => {
  const settings = { workers: 3, global_proxy: "" } as Settings;
  await fakeApi(page, (call: ApiCall) => {
    if (call.path !== "/settings") return undefined;
    if (call.method !== "GET") Object.assign(settings, call.body);
    return { json: settings };
  });
  await page.goto("/system/settings/");
  const card = page.locator("[data-slot=card]").filter({ has: page.locator("#global-proxy") });
  const [address, save] = [page.locator("#global-proxy"), card.getByRole("button", { name: "저장" })];

  await expect(card).toContainText("설정 안 됨");
  await address.fill("http://proxy.test:3128");
  await expect(card).toContainText("설정 안 됨");
  await save.click();
  await expect(card).toContainText("설정됨");

  await address.fill("");
  await expect(card).toContainText("설정됨");
  await save.click();
  await expect(card).toContainText("설정 안 됨");
});

test("네트워크에서 막지 못하는 차단 규칙은 만든 자리와 목록에서 알 수 있다", async ({ page }) => {
  const notApplied = "네트워크 차단에는 적용되지 않습니다";
  const saved = (id: number, pattern: string, text_only?: boolean): AssetInterceptRule => ({
    id,
    enabled: true,
    kind: "fuzzy_ip",
    pattern,
    note: "",
    builtin: false,
    text_only,
    created_at: "",
    updated_at: "",
  });
  const rules = [saved(1, "203.0.113.")];
  const { calls } = await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/asset-intercept/network") return { json: { on: true, frames: true } };
    if (call.path !== "/asset-intercept/rules") return undefined;
    if (call.method === "GET") return { json: { rules } };
    rules.push(saved(2, (call.body as AssetInterceptRule).pattern, true));
    return { json: rules[1] };
  });
  await page.goto("/system/intercept/assets/");
  await expect(page.getByRole("row").filter({ hasText: "203.0.113." })).not.toContainText(notApplied);

  await page.getByRole("button", { name: "규칙 추가" }).click();
  await page.getByRole("combobox", { name: "대조 유형" }).click();
  await page.getByRole("option", { name: "IP(부분 일치)" }).click();
  await expect(page.getByText("앞자리부터 적으세요")).toBeVisible();
  await page.getByPlaceholder("203.0.113.").fill(".5.9");
  await page.getByRole("button", { name: "저장", exact: true }).click();
  await expect(page.getByRole("row").filter({ hasText: ".5.9" })).toContainText(notApplied);
  expect(calls.filter((call) => call.method === "POST").map((call) => call.body)).toEqual([
    { enabled: true, kind: "fuzzy_ip", pattern: ".5.9", note: "" },
  ]);
});

test("저장을 두 번 눌러도 차단 규칙은 하나만 만든다", async ({ page }) => {
  const { calls } = await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/asset-intercept/network") return { json: { on: true, frames: true } };
    if (call.path !== "/asset-intercept/rules") return undefined;
    return { json: call.method === "GET" ? { rules: [] } : {} };
  });
  await page.goto("/system/intercept/assets/");
  await page.getByRole("button", { name: "규칙 추가" }).click();
  const sheet = page.getByRole("dialog", { name: "자산 차단 규칙 추가" });
  await sheet.getByPlaceholder(".go.kr").fill(".internal");
  // Saved, the sheet takes a moment to leave, here long enough to press in it again.
  await sheet.evaluate((el) => {
    el.style.animationDuration = "1s";
  });
  await sheet.getByRole("button", { name: "저장", exact: true }).click();
  await expect(page.locator("[data-slot=sheet-content][data-state=closed]")).toBeVisible();
  await page.mouse.down();
  await page.mouse.up();
  await page.keyboard.press("Enter");
  await expect(page.locator("[data-slot=sheet-content]")).toHaveCount(0);
  expect(calls.filter((call) => call.method === "POST").length).toBe(1);
});

test("차단 규칙의 긴 비고는 줄을 바꿔 모두 보이고 표를 넓히지 않는다", async ({ page }) => {
  const note = "결제 대행사가 운영하는 서버라 계약에 따라 시험하지 않습니다. 담당자와 협의한 뒤에만 풉니다. "
    .repeat(4)
    .trim();
  const rule = { id: 1, enabled: true, kind: "exact_domain", pattern: "pay.example.test", note, builtin: false };
  await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/asset-intercept/network") return { json: { on: true, frames: true } };
    return call.path === "/asset-intercept/rules" ? { json: { rules: [rule] } } : undefined;
  });
  await page.goto("/system/intercept/assets/");
  const cell = page.getByText(note);
  await expect(cell).toBeVisible();
  expect(await cell.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true);
  const table = page.locator("[data-slot=table-container]");
  expect(await table.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(1);
});

test("알림 채널이 기한 지난 취약점과 탐지 약화를 받게 하고, 목록에 그렇게 적는다", async ({ page }) => {
  const channel = {
    id: 1,
    name: "보안 담당",
    kind: "webhook",
    mode: "realtime",
    enabled: true,
    config: { url: "http://hook.test/" },
    filter: {},
    rate_per_min: 20,
  } as unknown as NotificationChannel;
  const { calls } = await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/notify/meta")
      return {
        json: {
          enabled: true,
          kinds: [{ kind: "webhook", label: "Webhook" }],
          public_base_url: "",
          digest_interval_min: "30",
          defaults: { digest_interval_min: 30 },
          stats: { channels: 1, channels_on: 1, pending: 0, failed: 0, sent_today: 0, backlog_age_ms: 0 },
        },
      };
    if (call.path === "/notify/channels") return { json: { channels: [channel] } };
    if (call.path === "/notify/channels/1") {
      Object.assign(channel, call.body);
      return { json: channel };
    }
    if (call.path.startsWith("/notify/")) return { json: {} };
    return undefined;
  });
  await page.goto("/system/notify/");
  await page.getByText("보안 담당").click();
  await page.getByRole("switch", { name: "기한 지난 취약점 수신" }).click();
  await page.getByRole("switch", { name: "탐지 약화 수신" }).click();
  await page.getByRole("button", { name: "저장", exact: true }).click();
  await expect(page.getByText("기한 지난 취약점 포함 · 탐지 약화 포함")).toBeVisible();
  expect(calls.find((call) => call.path === "/notify/channels/1")?.body).toMatchObject({
    filter: { on_finding_overdue: true, on_defense_regressed: true },
  });
});

for (const [theme, name] of [
  ["light", "밝은"],
  ["dark", "어두운"],
] as const) {
  test(`${name} 테마에서 실패한 알림 수와 발송이 멈췄다는 안내가 읽힌다`, async ({ page, context, baseURL }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await fakeApi(page, (call: ApiCall) => {
      if (call.path === "/notify/meta")
        return {
          json: {
            enabled: true,
            kinds: [{ kind: "webhook", label: "Webhook" }],
            public_base_url: "",
            digest_interval_min: "30",
            defaults: { digest_interval_min: 30 },
            stats: { channels: 1, channels_on: 1, pending: 4, failed: 3, sent_today: 0, backlog_age_ms: 10 * 60_000 },
          },
        };
      if (call.path === "/notify/channels") return { json: { channels: [] } };
      if (call.path.startsWith("/notify/")) return { json: {} };
      return undefined;
    });
    await page.goto("/system/notify/");

    const failed = page
      .locator("[data-slot=card]")
      .filter({ has: page.getByText("실패", { exact: true }) })
      .getByText("3", { exact: true });
    await expect(failed).toBeVisible();
    expect(await textContrast(failed), "실패한 알림 수").toBeGreaterThanOrEqual(AA);
    expect(await textContrast(page.getByText("발송이 멈췄을 수 있습니다")), "안내").toBeGreaterThanOrEqual(AA);
  });
}
