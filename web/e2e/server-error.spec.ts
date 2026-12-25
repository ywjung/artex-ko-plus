import { expect, type Page } from "@playwright/test";

import type { JudgeConfig, NotificationMeta, Settings, SkillItem, Task } from "../src/lib/types";
import { type ApiCall, type ApiReply, fakeApi, test } from "./fake-api";
import { readdirSync } from "node:fs";
import { join } from "node:path";

// What a screen shows while the server does not answer. An empty list or "없음" is not true
// then, and a form that did not get its values must not be saved over the real ones.

test.describe.configure({ mode: "parallel" });

const down: ApiReply = { status: 500, json: { error: "database is down" } };
const notice = (page: Page) => page.getByText("서버에서 정보를 불러오지 못했습니다");

// The app shell asks for these on every screen.
const ofTheShell = (call: ApiCall) => ["/health", "/intercept/pending", "/update/check"].includes(call.path);

const query: Record<string, string> = {
  "/function/findings/detail/": "?id=1",
  "/function/tasks/detail/": "?id=1",
  "/system/agents/detail/": "?key=worker",
};
const screens = readdirSync(join(__dirname, "../src/app/(main)"), { recursive: true, encoding: "utf8" })
  .filter((file) => file.endsWith("/page.tsx"))
  .map((file) => `/${file.replace("page.tsx", "")}`)
  .sort();

for (const screen of screens) {
  test(`${screen} 은 서버 오류를 알린다`, async ({ page }) => {
    const { calls } = await fakeApi(page, (call) => (ofTheShell(call) ? undefined : down));
    await page.goto(screen + (query[screen] ?? ""));
    if (screen === "/help/") {
      await expect(page.getByRole("heading").first()).toBeVisible();
      expect(calls.filter((call) => !ofTheShell(call))).toEqual([]); // nothing to miss
      await expect(notice(page)).toBeHidden();
      return;
    }
    await expect(notice(page)).toBeVisible();
    const reason = screen === "/system/logs/" ? "실시간 로그 연결이 끊겼습니다" : "database is down";
    await expect(page.getByText(`이유: ${reason}`)).toBeVisible();
  });
}

test("서버가 다시 답하면 알림이 사라지고, 다른 화면으로 옮기면 그 화면의 일만 알린다", async ({ page }) => {
  let reply: ApiReply | undefined = down;
  const task = { id: 1, name: "점검 작업", goal: "점검", status: "done", created_at: 1 } as unknown as Task;
  await fakeApi(page, (call) => {
    if (call.path === "/tasks") return reply ?? { json: { tasks: [task], active: "" } };
    return undefined;
  });
  await page.clock.install();
  await page.goto("/function/tasks/");
  await expect(notice(page)).toBeVisible();
  reply = undefined;
  await page.clock.fastForward(10_000); // the list asks again by itself
  await expect(page.getByText("점검 작업").first()).toBeVisible();
  await expect(notice(page)).toBeHidden();

  reply = down;
  await page.clock.fastForward(10_000);
  await expect(notice(page)).toBeVisible();
  await page.getByRole("link", { name: "도움말" }).first().click();
  await expect(page).toHaveURL(/\/help/);
  await expect(notice(page)).toBeHidden();
});

test("서버에 닿지 못하면 한국어로 알린다", async ({ page }) => {
  await fakeApi(page, () => undefined);
  await page.route("**/api/**", (route) => route.abort("connectionrefused"));
  await page.goto("/dashboard/");
  await expect(notice(page)).toBeVisible();
  await expect(page.getByText("이유: 서버에 연결하지 못했습니다")).toBeVisible();
  await expect(page.getByText("Failed to fetch")).toBeHidden();
});

for (const [screen, gone] of [
  ["/function/tasks/detail/?id=7", "작업 7 을(를) 찾을 수 없습니다"],
  ["/function/findings/detail/?id=7", "취약점 7을(를) 찾을 수 없습니다"],
  ["/system/agents/detail/?key=ghost", "ghost"],
]) {
  test(`${screen} 은 없다는 답을 받았을 때만 없다고 한다`, async ({ page }) => {
    let reply: ApiReply = down;
    await fakeApi(page, (call) => (ofTheShell(call) ? undefined : reply));
    await page.goto(screen);
    await expect(page.getByText("서버 오류로 불러오지 못했습니다.")).toBeVisible();
    await expect(page.getByText("찾을 수 없습니다")).toBeHidden();

    reply = { status: 404, json: { error: "not found" } };
    await page.reload();
    await expect(page.getByText(gone).first()).toBeVisible();
    await expect(page.getByText("서버 오류로 불러오지 못했습니다.")).toBeHidden();
    await expect(notice(page)).toBeHidden();
  });
}

test("설정을 불러오지 못하면 빈 값을 저장할 수 없고, 저장에 실패하면 알린다", async ({ page }) => {
  const settings = { workers: 3, traffic_capture: false } as Settings;
  let reply = down;
  const { calls } = await fakeApi(page, (call) => (call.path === "/settings" ? reply : undefined));
  await page.goto("/system/settings/");
  await expect(notice(page)).toBeVisible();
  for (const control of ["#due-critical", "#traffic-capture"]) await expect(page.locator(control)).toBeDisabled();
  const card = page.locator("[data-slot=card]").filter({ hasText: "취약점 조치 기한" });
  await expect(card.getByRole("button")).toBeDisabled();

  reply = { json: settings };
  await notice(page).locator("xpath=ancestor::li").getByRole("button", { name: "새로 고침" }).click();
  await expect(page.locator("#traffic-capture")).toBeEnabled();
  reply = down;
  await page.locator("#traffic-capture").click();
  await expect(page.getByText("database is down")).toBeVisible();
  await expect(page.locator("#traffic-capture")).not.toBeChecked();
  expect(calls.filter((call) => call.method !== "GET").map((call) => call.body)).toEqual([{ traffic_capture: true }]);
});

test("지금 값을 불러오지 못한 양식은 열리지 않아 기본값으로 덮어쓸 수 없다", async ({ page }) => {
  const judge: JudgeConfig = {
    enabled: false,
    profile_id: 0,
    prompt: "",
    timeout_seconds: 15,
    fail_action: "deny",
    ask_timeout_seconds: 300,
    ask_timeout_action: "deny",
  };
  const answers: Record<string, unknown> = {
    "/notify/meta": {
      kinds: [],
      enabled: true,
      public_base_url: "",
      digest_interval_min: "30",
      defaults: { digest_interval_min: 30 },
      stats: { channels: 0, channels_on: 0, pending: 0, failed: 0, sent_today: 0, backlog_age_ms: 0 },
    } satisfies NotificationMeta,
    "/intercept/judge": judge,
    "/llm/retry-policy": {},
  };
  let answering = false;
  const { calls } = await fakeApi(page, (call) =>
    ofTheShell(call) ? undefined : answering && answers[call.path] ? { json: answers[call.path] } : down,
  );
  const open = async (screen: string, tab?: string) => {
    await page.goto(screen);
    if (tab) await page.getByRole("tab", { name: tab }).click();
  };
  const save = (name: string) => page.getByRole("button", { name, exact: true });

  await open("/system/notify/");
  await expect(save("전역 설정 저장")).toBeDisabled();
  await expect(page.locator("#n-base")).toBeDisabled();
  await open("/system/intercept/", "모델 설정");
  await expect(save("설정 저장")).toBeDisabled();
  await open("/system/llm/", "재시도와 백오프");
  await expect(page.getByText("재시도 정책 읽기 실패: database is down")).toBeVisible();
  await expect(save("저장")).toBeHidden();

  answering = true;
  await open("/system/notify/");
  await expect(save("전역 설정 저장")).toBeEnabled();
  await open("/system/llm/", "재시도와 백오프");
  await expect(save("저장")).toBeEnabled();
  expect(calls.filter((call) => call.method !== "GET")).toEqual([]);
});

test("읽지 못한 스킬 파일 자리에 앞서 연 파일을 보여 주지 않는다", async ({ page }) => {
  const skill: SkillItem = { name: "scan", files: ["SKILL.md", "notes.md"], calls: 0, tasks: 0, usage_agents: [] };
  await fakeApi(page, (call) => {
    if (call.path === "/skills") return { json: { skills: [skill] } };
    if (call.path === "/skills/scan/files/SKILL.md") return { json: { content: "첫 파일" } };
    if (call.path === "/skills/scan/files/notes.md") return down;
    return undefined;
  });
  await page.goto("/system/skills/");
  await page.getByText("scan").first().click();
  await page.getByText("SKILL.md").first().click();
  await expect(page.locator("textarea")).toHaveValue("첫 파일");
  await page.getByText("notes.md").first().click();
  await expect(page.locator("textarea")).toBeHidden();
  await expect(page.getByRole("button", { name: "저장" })).toBeDisabled();
});
