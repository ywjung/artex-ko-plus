import { expect } from "@playwright/test";

import type { AssetInterceptRule, InterceptRule } from "../src/lib/types";
import { dimTexts, LOOKS, wear } from "./contrast";
import { type ApiCall, fakeApi, test } from "./fake-api";

// Every text of a screen can be read in every colour scheme a user can choose. The screens that have
// tests of their own check it there; these are the ones that have none.

const at = "2026-12-24T03:31:00Z";
const exchange = {
  id: "x1",
  ts: at,
  host: "www.target.test",
  method: "POST",
  url: "https://www.target.test/login",
  status: 200,
  content_type: "application/json",
  resp_len: 1200,
};
const rule = (id: number, action: InterceptRule["action"], enabled: boolean): InterceptRule => ({
  id,
  name: `규칙 ${id}`,
  enabled,
  priority: id,
  match_target: "tool_input",
  match_type: "string",
  pattern: "rm -rf",
  action,
  message: "",
  timeout_enabled: false,
  timeout_seconds: 0,
  timeout_action: "deny",
  created_at: at,
  updated_at: at,
});
const blocked = (id: number, kind: AssetInterceptRule["kind"], enabled: boolean): AssetInterceptRule => ({
  id,
  enabled,
  kind,
  pattern: `blocked${id}.test`,
  note: "건드리지 않음",
  builtin: id === 1,
  created_at: at,
  updated_at: at,
});
const waiting = {
  id: 1,
  agent_name: "worker",
  tool_name: "bash",
  tool_input: { command: "curl -s http://target.test/" },
  status: "pending",
  reason: "확인이 필요합니다",
  created_at: at,
  conv_title: "",
  conv_agent_key: "",
  rule_name: "규칙 1",
};
const answers: Record<string, unknown> = {
  "/traffic": { enabled: true, count: 1, total: 1, page: 0, size: 50, exchanges: [exchange] },
  "/traffic/hosts": { hosts: [{ host: exchange.host, count: 1 }] },
  "/traffic/exchange": {
    req: 'POST /login HTTP/1.1\r\nHost: www.target.test\r\n\r\n{"user":"kim","tries":3,"remember":true}',
    resp: 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"ok":false,"left":[1,null]}',
  },
  "/intercept/rules": { rules: [rule(1, "allow", true), rule(2, "deny", false), rule(3, "ask", false)] },
  "/intercept/tool-config": { enabled_tools: ["bash"] },
  "/intercept/history": { items: [waiting], total: 1 },
  "/asset-intercept/network": { on: false, frames: false, reason: "nftables 가 설치되어 있지 않습니다" },
  "/asset-intercept/rules": {
    rules: [
      blocked(1, "exact_domain", true),
      blocked(2, "exact_ip", false),
      blocked(3, "fuzzy_url", false),
      blocked(4, "cidr", false),
      { ...blocked(5, "fuzzy_ip", true), text_only: true },
      { ...blocked(6, "fuzzy_ip", false), text_only: true },
    ],
  },
  "/sync/scopesentry/status": {
    exists: true,
    configured: true,
    enabled: true,
    reachable: true,
    url: "http://scope.example.test",
    tools: ["asset"],
  },
  "/sync/scopesentry/projects": {
    projects: [{ id: "a", name: "프로젝트 하나", AssetCount: 12, tag: "실습" }],
    tag: {},
  },
  "/sync/scopesentry/tasks": { tasks: [] },
};
const answer = (call: ApiCall) =>
  call.method === "GET" && call.path in answers ? { json: answers[call.path] } : undefined;

for (const look of LOOKS) {
  const wearing = `with the ${look.preset} colours in the ${look.theme} theme`;

  test(`${wearing} every text of a recorded request and its response is readable`, async ({ page, baseURL }) => {
    await wear(page, baseURL, look);
    const { unexpected } = await fakeApi(page, answer);
    await page.goto("/function/traffic/");
    await page.getByRole("row").filter({ hasText: exchange.url }).click();
    const packet = page.getByRole("dialog").getByRole("textbox");

    await expect(packet).toContainText('"remember":true');
    expect(await dimTexts(page), "the request").toEqual([]);

    await page.getByRole("tab", { name: "응답" }).click();
    await expect(packet).toContainText('"ok":false');
    expect(await dimTexts(page), "the response").toEqual([]);
    expect(unexpected).toEqual([]);
  });

  test(`${wearing} a rule that is switched off can still be read`, async ({ page, baseURL }) => {
    await wear(page, baseURL, look);
    const { unexpected } = await fakeApi(page, answer);
    await page.goto("/system/intercept/");
    await expect(page.getByRole("row").filter({ hasText: "규칙 3" })).toBeVisible();
    expect(await dimTexts(page), "commands").toEqual([]);

    await page.goto("/system/intercept/assets/");
    await expect(page.getByTestId("network-state")).toContainText("까닭: nftables 가 설치되어 있지 않습니다");
    await expect(page.getByRole("row").filter({ hasText: "blocked4.test" })).toBeVisible();
    expect(await dimTexts(page), "assets").toEqual([]);
    expect(unexpected).toEqual([]);
  });

  test(`${wearing} the number of waiting approvals in the menu is readable`, async ({ page, baseURL }) => {
    await wear(page, baseURL, look);
    const { unexpected } = await fakeApi(page, (call) =>
      call.path === "/intercept/pending" ? { json: { pending: [waiting] } } : answer(call),
    );
    // The menu entry of the screen that is open is the chosen one.
    await page.goto("/system/intercept/approvals/");
    const entry = page.getByRole("listitem").filter({ has: page.getByRole("link", { name: "승인 기록" }) });
    await expect(entry.last()).toContainText("1");
    expect(await dimTexts(page), "chosen").toEqual([]);

    await page.goto("/system/intercept/");
    await expect(entry.last()).toContainText("1");
    expect(await dimTexts(page), "not chosen").toEqual([]);
    await page.getByRole("link", { name: "승인 기록" }).hover();
    expect(await dimTexts(page), "under the pointer").toEqual([]);
    expect(unexpected).toEqual([]);
  });

  test(`${wearing} every text of the asset sync screen is readable`, async ({ page, baseURL }) => {
    await wear(page, baseURL, look);
    const { unexpected } = await fakeApi(page, answer);
    await page.goto("/function/sync/");
    await expect(page.getByText("연결됨", { exact: true })).toBeVisible();
    await expect(page.getByText("프로젝트 하나")).toBeVisible();
    expect(await dimTexts(page)).toEqual([]);
    expect(unexpected).toEqual([]);
  });
}

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme every text of the overview is readable, also a model not used yet`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    const profiles = [
      { id: "1", name: "쓴 모델", format: "openai", model: "model-1", is_default: true },
      { id: "2", name: "쓰지 않은 모델", format: "openai", model: "model-2", is_default: false },
    ];
    const used = {
      llm_profile_id: 1,
      input_tokens: 1000,
      output_tokens: 200,
      cache_read_tokens: 50,
      cache_write_tokens: 5,
    };
    await fakeApi(page, (call) => {
      if (call.method !== "GET") return undefined;
      if (call.path === "/llm/profiles") return { json: { profiles } };
      if (call.path === "/tokens/conversations") return { json: [{ ...used, created_at: new Date().toISOString() }] };
      if (call.path === "/tasks") return { json: { tasks: [] } };
      if (call.path === "/exploration/findings") return { json: { items: [], total: 0, page: 1, page_size: 8 } };
      if (call.path === "/traffic") return { json: { items: [], total: 0 } };
      if (call.path === "/exploration/activity") return { json: { items: [] } };
      // The other cards may stay empty.
      return { json: {} };
    });
    await page.goto("/offensive/");
    await expect(page.getByRole("button", { name: "쓰지 않은 모델" })).toBeVisible();
    expect(await dimTexts(page)).toEqual([]);
  });
}

// Old addresses that lead on to another screen. What they show in the meantime is there for as long as
// the next screen takes to arrive, so here it never does.
for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme an old address can be read while the next screen loads`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    await fakeApi(page, () => undefined);
    for (const [from, to] of [
      ["/defensive/", "/defensive/hunting/"],
      ["/offensive/assessments/", "/function/tasks/"],
      ["/offensive/diagnostics/", "/function/tasks/"],
    ]) {
      await page.route(`**${to}**`, () => undefined);
      await page.goto(from);
      await expect(page.getByRole("main").getByRole("link", { name: "직접 이동" })).toHaveAttribute("href", to);
      expect(new URL(page.url()).pathname).toBe(from);
      expect(await dimTexts(page), from).toEqual([]);
    }
  });
}
