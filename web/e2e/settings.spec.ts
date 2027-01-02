import { expect, type Locator } from "@playwright/test";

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

test("다른 설정을 바꿔도 적어 둔 값은 그대로 남고, 저장하면 그 값이 간다", async ({ page }) => {
  const settings = {
    workers: 3,
    global_proxy: "http://old.test:3128",
    web_search_proxy: "http://old.test:8080",
    web_search_enabled: true,
    python_interpreter: "/usr/bin/python3",
    finding_due_days: { critical: 7, high: 30, medium: 90, low: 120 },
  } as Settings;
  const { calls } = await fakeApi(page, (call: ApiCall) => {
    if (call.path !== "/settings") return undefined;
    if (call.method !== "GET") Object.assign(settings, call.body);
    return { json: settings };
  });
  const sent = () =>
    calls.filter((call) => call.path === "/settings" && call.method !== "GET").map((call) => call.body);
  await page.goto("/system/settings/");
  const proxy = page.locator("#global-proxy");
  const typed: [Locator, string][] = [
    [proxy, " http://new.test:3128 "],
    [page.locator("#ws-proxy"), "http://new.test:8080"],
    [page.locator("#due-high"), "14"],
    [page.getByPlaceholder("3", { exact: true }), "9"],
    [page.getByPlaceholder(/python/i), "/opt/python/bin/python3"],
  ];
  await expect(proxy).toHaveValue("http://old.test:3128");
  for (const [field, value] of typed) await field.fill(value);

  await page.locator("#traffic-capture").click();
  await expect.poll(sent).toEqual([{ traffic_capture: true }]);
  await expect(page.locator("#traffic-capture")).toBeEnabled();
  for (const [field, value] of typed) await expect(field).toHaveValue(value);

  const card = page.locator("[data-slot=card]").filter({ has: proxy });
  await card.getByRole("button", { name: "저장" }).click();
  await expect.poll(() => sent().at(-1)).toEqual({ global_proxy: "http://new.test:3128" });
  await expect(proxy).toHaveValue("http://new.test:3128");
  for (const [field, value] of typed.slice(1)) await expect(field).toHaveValue(value);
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

const channel = (): NotificationChannel =>
  ({
    id: 1,
    name: "보안 담당",
    kind: "webhook",
    mode: "realtime",
    enabled: true,
    config: { url: "http://hook.test/" },
    filter: {},
    rate_per_min: 20,
  }) as unknown as NotificationChannel;
const notifyMeta = {
  enabled: true,
  kinds: [{ kind: "webhook", label: "Webhook" }],
  public_base_url: "",
  digest_interval_min: "30",
  defaults: { digest_interval_min: 30 },
  stats: { channels: 1, channels_on: 1, pending: 0, failed: 0, sent_today: 0, backlog_age_ms: 0 },
};

test("알림 채널은 한 번 더 묻고 지운다", async ({ page }) => {
  const channels = [channel()];
  const { calls } = await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/notify/meta") return { json: notifyMeta };
    if (call.method === "DELETE") channels.length = 0;
    return call.path.startsWith("/notify/") ? { json: { channels } } : undefined;
  });
  const deleted = () => calls.filter((call) => call.method === "DELETE").map((call) => call.path);
  const asked: string[] = [];
  let answer = false;
  page.on("dialog", (dialog) => {
    asked.push(dialog.message());
    return answer ? dialog.accept() : dialog.dismiss();
  });
  await page.goto("/system/notify/");
  const remove = page.getByRole("button", { name: "삭제", exact: true });
  await remove.click();
  await expect(page.getByText("보안 담당", { exact: true })).toBeVisible();
  expect(deleted()).toEqual([]);
  expect(asked).toEqual([expect.stringMatching(/보안 담당[\s\S]*전송 기록/)]);
  answer = true;
  await remove.click();
  await expect.poll(deleted).toEqual(["/notify/channels/1"]);
});

test("채널을 켜고 꺼도 적던 전역 설정이 남고, 저장하면 그 값이 간다", async ({ page }) => {
  const saved = channel();
  let base = "http://old.test";
  const { calls } = await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/settings") {
      base = String((call.body as Record<string, unknown> | undefined)?.notify_public_base_url ?? base);
      return { json: {} };
    }
    if (call.path === "/notify/meta") return { json: { ...notifyMeta, public_base_url: base } };
    if (call.path === "/notify/channels") return { json: { channels: [saved] } };
    if (call.path === "/notify/channels/1") {
      Object.assign(saved, call.body);
      return { json: saved };
    }
    return call.path.startsWith("/notify/") ? { json: {} } : undefined;
  });
  await page.goto("/system/notify/");
  const url = page.locator("input").filter({ visible: true }).first();
  await expect(url).toHaveValue("http://old.test");
  await url.fill("http://new.test  ");
  const on = page.getByRole("switch").nth(1);
  await on.click();
  await expect(on).not.toBeChecked();
  await expect(url).toHaveValue("http://new.test  ");
  await page.getByRole("button", { name: "전역 설정 저장" }).click();
  await expect(url).toHaveValue("http://new.test"); // as it is stored
  await expect
    .poll(() => JSON.stringify(calls.filter((call) => call.method !== "GET").map((call) => call.body)))
    .toContain("http://new.test");
});

test("전역 설정을 저장한 뒤에 온 앞선 답이 적힌 값을 되돌리지 않는다", async ({ page }) => {
  const saved = channel();
  let base = "http://old.test";
  await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/settings") {
      base = String((call.body as Record<string, unknown> | undefined)?.notify_public_base_url ?? base);
      return { json: {} };
    }
    if (call.path === "/notify/channels") return { json: { channels: [saved] } };
    return call.path.startsWith("/notify/") ? { json: saved } : undefined;
  });
  const { promise: waiting, resolve: answer } = Promise.withResolvers<void>();
  let asked = 0;
  await page.route("**/api/notify/meta", async (route) => {
    const json = { ...notifyMeta, public_base_url: base };
    if (++asked === 2) await waiting; // the one that the switch set off
    await route.fulfill({ json });
  });
  await page.goto("/system/notify/");
  const url = page.locator("input").filter({ visible: true }).first();
  await expect(url).toHaveValue("http://old.test");
  await url.fill("http://new.test");
  await page.getByRole("switch").nth(1).click();
  await expect.poll(() => asked).toBe(2);
  await page.getByRole("button", { name: "전역 설정 저장" }).click();
  await expect.poll(() => asked).toBe(3);
  answer();
  await page.waitForTimeout(300);
  await expect(url).toHaveValue("http://new.test");
});

test("이름이 긴 채널도 켜고 끄는 단추와 지우는 단추가 카드 안에 있다", async ({ page }) => {
  const channels = ["보안팀 슬랙", "운영 보안팀 슬랙 #security-alerts"].map((name, i) => ({
    ...channel(),
    id: i + 1,
    name,
  }));
  await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/notify/meta") return { json: notifyMeta };
    return call.path.startsWith("/notify/") ? { json: { channels } } : undefined;
  });
  await page.goto("/system/notify/");
  for (const width of [360, 768, 1024, 1280, 1440]) {
    await page.setViewportSize({ width, height: 900 });
    for (const { name } of channels) {
      const card = page.locator("[data-slot=card]").filter({ has: page.getByText(name, { exact: true }) });
      await expect(card.getByText(name, { exact: true })).toHaveAttribute("title", name); // it may be cut
      const { x = 0, width: room = 0 } = (await card.boundingBox()) ?? {};
      for (const button of [card.getByRole("switch"), card.getByRole("button", { name: "삭제", exact: true })]) {
        const box = await button.boundingBox();
        expect((box?.x ?? 0) + (box?.width ?? 9999), `${name} ${width}px`).toBeLessThanOrEqual(x + room);
      }
    }
  }
});

test("알림 채널이 기한 지난 취약점과 탐지 약화를 받게 하고, 목록에 그렇게 적는다", async ({ page }) => {
  const saved = channel();
  const { calls } = await fakeApi(page, (call: ApiCall) => {
    if (call.path === "/notify/meta") return { json: notifyMeta };
    if (call.path === "/notify/channels") return { json: { channels: [saved] } };
    if (call.path === "/notify/channels/1") {
      Object.assign(saved, call.body);
      return { json: saved };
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
