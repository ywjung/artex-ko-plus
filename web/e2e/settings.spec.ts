import { expect, test } from "@playwright/test";

import type { NotificationChannel, Settings } from "../src/lib/types";
import { type ApiCall, fakeApi } from "./fake-api";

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
