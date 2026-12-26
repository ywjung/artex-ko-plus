import { expect, type Page } from "@playwright/test";

import { type ApiHandler, fakeApi, SIGNED_IN, test } from "./fake-api";

// Signing in, being refused, and being sent to the right screen without a login.

const TOKEN = "header.payload.signature";
const remembered = (page: Page) => page.evaluate((key) => window.localStorage.getItem(key), SIGNED_IN.key);
// Everything a script on the page could take a login from.
const readable = (page: Page) =>
  page.evaluate(() => JSON.stringify([document.cookie, { ...localStorage }, { ...sessionStorage }]));

// Answers what the screens behind the login ask for, so nothing sends the
// browser back to /login on its own.
const signedOut = (page: Page, handle: ApiHandler) =>
  fakeApi(page, (call) => handle(call) ?? (call.path.startsWith("/auth/") ? undefined : { json: {} }), {
    signedIn: false,
  });

// The terms can be accepted only once they were scrolled to the end.
async function agree(page: Page) {
  await page.getByRole("button", { name: "《사용 시 유의사항》" }).click();
  const terms = page.getByRole("dialog", { name: "ARTEX 사용 시 유의사항 및 면책 고지" });
  const accept = terms.getByRole("button", { name: "모든 조항을 읽고 동의합니다" });
  await expect(accept).toBeDisabled();
  await expect(terms.getByText("조항을 끝까지 스크롤한 뒤 확인해 주세요")).toBeVisible();
  await terms.getByRole("heading", { level: 4 }).first().hover();
  await page.mouse.wheel(0, 10_000);
  await accept.click();
  await expect(terms).toHaveCount(0);
}

test("signing in needs the terms, then opens the dashboard without keeping the token", async ({ page }) => {
  const { calls } = await signedOut(page, (call) => {
    if (call.path === "/auth/status") return { json: { initialized: true } };
    if (call.path === "/auth/login") return { json: { token: TOKEN } };
    return undefined;
  });
  await page.goto("/login/");

  const submit = page.getByRole("button", { name: "로그인", exact: true });
  await expect(page.getByLabel("사용자 이름")).toHaveValue("ARTEX");
  await page.getByLabel("비밀번호").fill("correct horse");
  await expect(submit).toBeDisabled();
  await agree(page);
  await expect(page.getByRole("checkbox")).toBeChecked();
  await submit.click();

  await expect(page).toHaveURL(/\/dashboard\/?$/);
  expect(calls.filter((call) => call.path === "/auth/login").map((call) => call.body)).toEqual([
    { username: "ARTEX", password: "correct horse" },
  ]);
  // The server left the login in a cookie that no script can read. The page remembers only
  // that there is one, and neither sends the token itself nor puts it into an address.
  expect(await remembered(page)).toBe("ARTEX");
  await expect.poll(() => calls.filter((call) => !call.path.startsWith("/auth/")).length).toBeGreaterThan(0);
  expect(await readable(page)).not.toContain(TOKEN);
  expect(calls.filter((call) => call.authorization || call.query.has("token"))).toEqual([]);
});

test("a refused login says why and keeps the form", async ({ page }) => {
  const locked = "로그인 실패가 이어져 잠시 막았습니다. 1분 뒤에 다시 시도해 주세요";
  const replies = [
    { status: 401, json: { error: "사용자 이름 또는 비밀번호가 올바르지 않습니다" } },
    { status: 429, json: { error: locked } },
    { status: 500, json: { error: "저장된 비밀번호를 읽지 못했습니다" } },
  ];
  await signedOut(page, (call) => {
    if (call.path === "/auth/status") return { json: { initialized: true } };
    if (call.path === "/auth/login") return replies.shift();
    return undefined;
  });
  await page.goto("/login/");
  await page.getByLabel("비밀번호").fill("wrong");
  await page.getByRole("checkbox").click();

  const submit = page.getByRole("button", { name: "로그인", exact: true });
  await submit.click();
  await expect(page.getByText("사용자 이름 또는 비밀번호가 올바르지 않습니다")).toBeVisible();
  await expect(page.getByLabel("비밀번호")).toHaveValue("wrong");
  // Too many failures: the server's own text, with the time left.
  await submit.click();
  await expect(page.getByText(locked)).toBeVisible();
  // A failure of the server is not a wrong password.
  await submit.click();
  await expect(page.getByText("저장된 비밀번호를 읽지 못했습니다")).toBeVisible();

  await expect(page).toHaveURL(/\/login\/?$/);
  expect(await remembered(page)).toBeNull();
});

test("a new installation is sent to choose a password", async ({ page }) => {
  await signedOut(page, (call) => (call.path === "/auth/status" ? { json: { initialized: false } } : undefined));
  await page.goto("/login/");
  await expect(page).toHaveURL(/\/setup\/?$/);
  await expect(page.getByRole("heading", { name: "관리자 비밀번호 정하기" })).toBeVisible();
});

test("the login page says when the server does not answer", async ({ page }) => {
  await signedOut(page, (call) => (call.path === "/auth/status" ? { status: 502 } : undefined));
  await page.goto("/login/");
  await expect(page.getByText("백엔드 서비스에 연결할 수 없습니다")).toBeVisible();
});

test("without a login, or with an expired one, a screen goes to the login page", async ({ page }) => {
  const { calls } = await signedOut(page, (call) => {
    if (call.path === "/auth/status") return { json: { initialized: true } };
    return { status: 401, json: { error: "unauthorized" } };
  });
  await page.goto("/function/tasks/");
  await expect(page).toHaveURL(/\/login\/?$/);
  // Nothing behind the login was asked for.
  expect(calls.map((call) => call.path).filter((path) => !path.startsWith("/auth/"))).toEqual([]);

  // Until it is ready, the login page itself goes to the dashboard when it finds a login.
  await expect(page.getByRole("button", { name: "로그인", exact: true })).toBeVisible();
  await page.evaluate(({ key, name }) => window.localStorage.setItem(key, name), SIGNED_IN);
  // The page leaves for the login screen while it is still loading.
  await page.goto("/function/tasks/", { waitUntil: "commit" });
  await expect(page).toHaveURL(/\/login\/?$/);
  await expect(page.getByRole("button", { name: "로그인", exact: true })).toBeVisible();
  expect(calls.some((call) => call.path === "/tasks")).toBe(true);
  expect(await remembered(page)).toBeNull();
});

test("a login kept by an earlier version is removed from where scripts can read it", async ({ page }) => {
  await signedOut(page, (call) => (call.path === "/auth/status" ? { json: { initialized: true } } : undefined));
  await page.goto("/login/");
  await page.evaluate((token) => {
    window.localStorage.setItem("artex_token", token);
    // biome-ignore lint/suspicious/noDocumentCookie: this is how the earlier version left it
    document.cookie = `artex_token=${token}; path=/`;
  }, TOKEN);
  await page.goto("/function/tasks/", { waitUntil: "commit" });
  await expect(page).toHaveURL(/\/login\/?$/);
  await expect(page.getByRole("button", { name: "로그인", exact: true })).toBeVisible();
  expect(await readable(page)).not.toContain(TOKEN);
});

test("signing out asks the server to drop the login, and stays when it cannot", async ({ page }) => {
  let down = true;
  const { calls } = await fakeApi(page, (call) => {
    if (call.path === "/auth/logout") return down ? { status: 502 } : { json: { ok: true } };
    if (call.path === "/auth/status") return { json: { initialized: true } };
    return { json: {} };
  });
  await page.goto("/system/audit/");
  const signOut = async () => {
    await page.getByRole("button", { name: "계정 메뉴" }).click();
    await page.getByRole("menuitem", { name: "로그아웃", exact: true }).click();
  };
  await signOut();
  await expect(page.getByText(/로그아웃하지 못했습니다/)).toBeVisible();
  await expect(page).toHaveURL(/\/system\/audit\/?$/);
  down = false;
  await signOut();
  await expect(page).toHaveURL(/\/login\/?$/);
  expect(calls.filter((call) => call.path === "/auth/logout").map((call) => call.method)).toEqual(["POST", "POST"]);
});
