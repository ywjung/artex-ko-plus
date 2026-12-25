import { expect, type Page } from "@playwright/test";

import type { LLMPoolMember, LLMPoolStatus, LLMProfile } from "../src/lib/types";
import { dimTexts, LOOKS, wear } from "./contrast";
import { type ApiHandler, fakeApi, test } from "./fake-api";

// LLM settings: which profile is in use, editing one, and the failover pool.

const profile = (over: Partial<LLMProfile> & Pick<LLMProfile, "id" | "name">): LLMProfile => ({
  format: "openai",
  model: `model-${over.id}`,
  base_url: "https://llm.example.test/v1",
  api_key_hint: "sk-…abcd",
  rate_per_second: 0,
  rate_per_minute: 0,
  is_default: false,
  ...over,
});

const member = (p: LLMProfile, over: Partial<LLMPoolMember> = {}): LLMPoolMember => ({
  profile_id: p.id,
  name: p.name,
  model: p.model,
  format: p.format,
  priority: 0,
  active: p.is_default,
  excluded: false,
  state: "ok",
  fails: 0,
  trips: 0,
  cooldown_secs: 0,
  ...over,
});

const seed = () => [
  profile({ id: "1", name: "기본 모델", is_default: true }),
  profile({ id: "2", name: "예비 모델" }),
  profile({ id: "3", name: "키 없는 모델", api_key_hint: undefined }),
];

async function open(page: Page, profiles: LLMProfile[], pool: LLMPoolStatus, handle: ApiHandler = () => undefined) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const api = await fakeApi(page, (call) => {
    const reply = handle(call);
    if (reply) return reply;
    if (call.method !== "GET") return undefined;
    if (call.path === "/llm/profiles") return { json: { profiles } };
    if (call.path === "/llm/pool") return { json: pool };
    return undefined;
  });
  await page.goto("/system/llm/");
  // A card is a button that holds its own buttons; its name starts with the profile's.
  const card = (name: string) => page.getByRole("button", { name: new RegExp(`^${name} `) });
  const sent = (method: string, path: string) =>
    api.calls.filter((call) => call.method === method && call.path === path).map((call) => call.body);
  return { ...api, errors, card, sent };
}

test("another profile is made active, and the active one cannot be deleted", async ({ page }) => {
  let profiles = seed();
  const pool: LLMPoolStatus = { enabled: false, bind_fallback: false, chain: profiles.map((p) => member(p)) };
  const { errors, unexpected, calls, card, sent } = await open(page, profiles, pool, (call) => {
    if (call.method === "GET" && call.path === "/llm/profiles") return { json: { profiles } };
    if (call.method === "POST" && call.path === "/llm/profiles/active") {
      profiles = profiles.map((p) => ({ ...p, is_default: p.id === "2" }));
      return { json: { ok: true } };
    }
    if (call.method === "DELETE" && call.path === "/llm/profiles/1") {
      profiles = profiles.filter((p) => p.id !== "1");
      return { json: { deleted: 1 } };
    }
    return undefined;
  });

  await expect(card("기본 모델")).toContainText("정상");
  await expect(card("키 없는 모델")).toContainText("Key 미설정");
  await expect(card("기본 모델").getByRole("button", { name: "활성됨" })).toBeDisabled();

  await card("예비 모델").getByRole("button", { name: "활성으로 설정" }).click();
  await expect(page.getByText("활성화함: 예비 모델")).toBeVisible();
  await expect(card("예비 모델").getByRole("button", { name: "활성됨" })).toBeDisabled();
  expect(sent("POST", "/llm/profiles/active")).toEqual([{ id: 2 }]);

  await card("예비 모델").getByRole("button", { name: "설정 삭제" }).click();
  await expect(page.getByText("현재 활성 설정은 삭제할 수 없습니다")).toBeVisible();
  expect(calls.filter((call) => call.method === "DELETE")).toEqual([]);

  // Deleting asks first, by name: the profile's key goes with it.
  const asked: string[] = [];
  page.once("dialog", (dialog) => {
    asked.push(dialog.message());
    void dialog.dismiss();
  });
  await card("기본 모델").getByRole("button", { name: "설정 삭제" }).click();
  expect(asked).toEqual(["LLM 설정 「기본 모델」을(를) 삭제할까요? 저장해 둔 API Key도 함께 지워집니다."]);
  expect(calls.filter((call) => call.method === "DELETE")).toEqual([]);
  page.once("dialog", (dialog) => void dialog.accept());
  await card("기본 모델").getByRole("button", { name: "설정 삭제" }).click();
  await expect(page.getByText("삭제함: 기본 모델")).toBeVisible();
  await expect(card("기본 모델")).toHaveCount(0);

  // The buttons on a card do not open its editor.
  await expect(page.getByRole("dialog")).toHaveCount(0);
  expect(errors).toEqual([]);
  expect(unexpected).toEqual([]);
});

test("the keyboard works the buttons on a card, not the card under them", async ({ page }) => {
  let profiles = seed();
  const pool: LLMPoolStatus = { enabled: false, bind_fallback: false, chain: profiles.map((p) => member(p)) };
  const { card, sent } = await open(page, profiles, pool, (call) => {
    if (call.method === "GET" && call.path === "/llm/profiles") return { json: { profiles } };
    if (call.method === "POST" && call.path === "/llm/profiles/active") {
      profiles = profiles.map((p) => ({ ...p, is_default: p.id === "2" }));
      return { json: { ok: true } };
    }
    return undefined;
  });
  await card("예비 모델").getByRole("button", { name: "활성으로 설정" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByText("활성화함: 예비 모델")).toBeVisible();
  expect(sent("POST", "/llm/profiles/active")).toEqual([{ id: 2 }]);
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // On the card itself, Enter still opens its editor.
  await card("키 없는 모델").focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("dialog")).toBeVisible();
});

test("a profile is tested and saved without retyping its key", async ({ page, baseURL }) => {
  await wear(page, baseURL, { preset: "default", theme: "dark" });
  const profiles = seed();
  const pool: LLMPoolStatus = { enabled: false, bind_fallback: false, chain: profiles.map((p) => member(p)) };
  const results = [
    { ok: false, error: "모델 model-2b 를 찾을 수 없습니다" },
    { ok: true, latency_ms: 420, model: "model-2b", reply: "pong" },
  ];
  const { errors, unexpected, card, sent } = await open(page, profiles, pool, (call) => {
    if (call.method !== "POST") return undefined;
    if (call.path === "/llm/test") return { json: results.shift() };
    if (call.path === "/llm/profiles") {
      profiles[1] = { ...profiles[1], model: "model-2b" };
      return { json: { id: 2 } };
    }
    return undefined;
  });

  await card("예비 모델").click();
  const sheet = page.getByRole("dialog", { name: "편집: 예비 모델" });
  // The stored key never comes back; only its hint is shown.
  await expect(sheet.getByLabel("API Key")).toHaveValue("");
  await expect(sheet.getByLabel("API Key")).toHaveAttribute("placeholder", "설정됨(sk-…abcd), 비우면 그대로 유지");
  await sheet.getByLabel("모델", { exact: true }).fill("model-2b");

  await sheet.getByRole("button", { name: "연결 테스트" }).click();
  await expect(sheet.getByRole("alert")).toHaveText("연결 실패: 모델 model-2b 를 찾을 수 없습니다");
  await sheet.getByRole("button", { name: "연결 테스트" }).click();
  await expect(page.getByText("연결 성공 · 420ms · model-2b")).toBeVisible();
  await expect(page.getByText("응답: pong")).toBeVisible();
  // The message is laid over the dark screen too, whatever the system's own theme is.
  expect(await dimTexts(page)).toEqual([]);
  await expect(sheet.getByRole("alert")).toHaveCount(0);

  await sheet.getByRole("button", { name: "저장", exact: true }).click();
  await expect(sheet).toHaveCount(0);
  await expect(card("예비 모델")).toContainText("model-2b");
  expect(sent("POST", "/llm/profiles")).toEqual([
    expect.objectContaining({
      id: 2,
      name: "예비 모델",
      format: "openai",
      model: "model-2b",
      base_url: "https://llm.example.test/v1",
      api_key: "",
      streaming: true,
    }),
  ]);
  expect(errors).toEqual([]);
  expect(unexpected).toEqual([]);
});

test("a new profile needs a name and a model", async ({ page }) => {
  const profiles: LLMProfile[] = [];
  const pool: LLMPoolStatus = { enabled: false, bind_fallback: false, chain: [] };
  const { sent } = await open(page, profiles, pool, (call) => {
    if (call.method !== "POST" || call.path !== "/llm/profiles") return undefined;
    profiles.push(profile({ id: "7", name: "로컬 모델", format: "ollama", model: "qwen4", api_key_hint: undefined }));
    return { json: { id: 7 } };
  });
  await expect(page.getByText("아직 모델 설정이 없습니다.")).toBeVisible();

  await page.getByRole("button", { name: "새로 만들기" }).click();
  const sheet = page.getByRole("dialog", { name: "모델 설정 새로 만들기" });
  const create = sheet.getByRole("button", { name: "새로 만들기", exact: true });
  await sheet.getByLabel("이름", { exact: true }).fill("로컬 모델");
  await create.click();
  await expect(page.getByText("이름과 모델을 입력하세요")).toBeVisible();
  expect(sent("POST", "/llm/profiles")).toEqual([]);

  // Ollama fills in its own address and takes no key.
  await sheet.getByRole("combobox").filter({ hasText: "Anthropic" }).click();
  await page.getByRole("option", { name: "Ollama (로컬)" }).click();
  await expect(sheet.getByLabel("API Key")).toHaveCount(0);
  await sheet.getByLabel("모델", { exact: true }).fill("qwen4");
  await create.click();
  await expect(page.getByText("새로 만들었습니다: 로컬 모델")).toBeVisible();
  await expect(page.getByRole("button", { name: /^로컬 모델 / })).toContainText("정상");
  expect(sent("POST", "/llm/profiles")).toEqual([
    expect.objectContaining({
      name: "로컬 모델",
      format: "ollama",
      model: "qwen4",
      base_url: "http://host.docker.internal:11434/v1",
      api_key: "",
      context_window_k: 32,
    }),
  ]);
});

test("the failover pool is switched on and a tripped profile recovered", async ({ page }) => {
  const profiles = seed().slice(0, 2);
  const tripped = member(profiles[1], {
    state: "tripped",
    fails: 5,
    trips: 1,
    cooldown_secs: 90,
    last_error: "HTTP 503",
  });
  const pool: LLMPoolStatus = { enabled: false, bind_fallback: false, chain: [member(profiles[0]), tripped] };
  const { errors, unexpected, card, sent } = await open(page, profiles, pool, (call) => {
    if (call.method === "PUT" && call.path === "/settings") {
      pool.enabled = (call.body as { llm_pool_enabled: boolean }).llm_pool_enabled;
      return { json: {} };
    }
    if (call.method === "POST" && call.path === "/llm/pool/reset") {
      pool.chain = profiles.map((p) => member(p));
      return { json: pool };
    }
    return undefined;
  });
  await expect(card("예비 모델")).toContainText("서킷 차단됨");
  await expect(card("예비 모델").getByTitle("HTTP 503")).toBeVisible();

  await page.getByRole("button", { name: "순환 설정" }).click();
  const sheet = page.getByRole("dialog", { name: "LLM 순환 · 장애 전환" });
  await sheet.getByRole("switch", { name: "LLM 순환 스위치" }).click();
  await expect(page.getByText("LLM 순환을 켰습니다")).toBeVisible();
  expect(sent("PUT", "/settings")).toEqual([{ llm_pool_enabled: true }]);

  await expect(sheet.getByText("HTTP 503")).toBeVisible();
  await sheet.getByRole("button", { name: "즉시 복구" }).click();
  await expect(page.getByText("해당 설정을 복구했습니다")).toBeVisible();
  await expect(sheet.getByText("HTTP 503")).toHaveCount(0);
  expect(sent("POST", "/llm/pool/reset")).toEqual([{ id: 2 }]);

  expect(errors).toEqual([]);
  expect(unexpected).toEqual([]);
});

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme a profile left out of the failover pool can still be read`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    const profiles = seed().slice(0, 2);
    const chain = [member(profiles[0]), member(profiles[1], { excluded: true })];
    const { unexpected } = await open(page, profiles, { enabled: true, bind_fallback: false, chain });
    await page.getByRole("button", { name: "순환 설정" }).click();
    const sheet = page.getByRole("dialog", { name: "LLM 순환 · 장애 전환" });
    await expect(sheet.getByText("예비 모델")).toBeVisible();
    expect(await dimTexts(page)).toEqual([]);
    expect(unexpected).toEqual([]);
  });
}
