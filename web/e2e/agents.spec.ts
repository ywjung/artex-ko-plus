import { expect } from "@playwright/test";

import type { AgentDetail } from "../src/lib/types";
import { fakeApi, test } from "./fake-api";

// One agent's settings: its prompt, how it wraps up, and what it may use.

test("saving one part of an agent keeps what was typed in the others", async ({ page }) => {
  const detail: AgentDetail = {
    agent: {
      key: "planner",
      name: "계획 담당",
      description: "",
      builtin: true,
      max_turns: 30,
      run_seconds: 600,
    } as AgentDetail["agent"],
    prompt: "저장된 프롬프트",
    variables: [],
    versions: [],
    visibility: { mcp: [], skill: [] },
    wrapup_prompt: "",
    wrapup_default: "기본 마무리",
    wrapup_max_turns: 0,
    wrapup_max_turns_default: 5,
  };
  const { calls } = await fakeApi(page, (call) => {
    if (call.method === "GET" && call.path === "/agents/planner") return { json: detail };
    if (call.method === "PUT" && call.path === "/agents/planner/wrapup") {
      detail.wrapup_prompt = (call.body as { prompt: string }).prompt;
      return { json: { ok: true } };
    }
    if (call.method === "GET" && ["/mcp/servers", "/skills", "/tools"].includes(call.path)) return { json: [] };
    return undefined;
  });
  await page.goto("/system/agents/detail/?key=planner");

  const prompt = page.getByPlaceholder(/프롬프트/).first();
  await expect(prompt).toHaveValue("저장된 프롬프트");
  await prompt.fill("아직 저장하지 않은 프롬프트");

  await page.getByRole("tab", { name: "마무리 프롬프트" }).click();
  await page.getByPlaceholder("기본 마무리").fill("새 마무리");
  await page.getByRole("button", { name: "저장", exact: true }).first().click();
  await expect(page.getByText("마무리 설정을 저장했습니다")).toBeVisible();
  expect(calls.some((call) => call.method !== "GET" && call.path.endsWith("/wrapup"))).toBe(true);
  // The saved part shows what the server now holds.
  await expect(page.getByPlaceholder("기본 마무리")).toHaveValue("새 마무리");

  await page.getByRole("tab", { name: "설정과 프롬프트" }).click();
  await expect(page.getByPlaceholder(/프롬프트/).first()).toHaveValue("아직 저장하지 않은 프롬프트");
});
