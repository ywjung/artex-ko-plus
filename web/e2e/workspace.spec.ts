import { expect, type Page } from "@playwright/test";

import { type ApiHandler, fakeApi, test } from "./fake-api";

// Files go up and down outside the common request function. When that fails, the server says
// why, and a login that ended leads to the login screen, as everywhere else.

const LISTING = {
  path: "",
  entries: [
    { name: "report.md", path: "report.md", dir: false, size: 12, mtime: 1_798_000_000_000 },
    { name: "capture.pcap", path: "capture.pcap", dir: false, size: 12, mtime: 1_798_000_000_000 },
  ],
};
const file = (path: string) =>
  path.endsWith(".md")
    ? { path, size: 12, binary: false, too_large: false, content: "# report" }
    : { path, size: 12, binary: true, too_large: false, content: "" };

async function open(page: Page, handle: ApiHandler) {
  await fakeApi(page, (call) => {
    if (call.path === "/workspace/list") return { json: LISTING };
    if (call.path === "/workspace/read") return { json: file(call.query.get("path") ?? "") };
    return handle(call);
  });
  await page.goto("/function/workspace/");
  await expect(page.getByText("report.md")).toBeVisible();
}

const upload = (page: Page) =>
  page
    .locator("input[type=file]")
    .setInputFiles({ name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("x") });

test("an upload that is refused says why", async ({ page }) => {
  await open(page, (call) =>
    call.path === "/workspace/upload"
      ? { status: 400, json: { error: "대상 디렉터리가 존재하지 않습니다" } }
      : undefined,
  );
  await upload(page);
  await expect(page.getByText("업로드 실패: 대상 디렉터리가 존재하지 않습니다")).toBeVisible();
});

test("a download that fails says why, wherever its button is", async ({ page }) => {
  await open(page, (call) =>
    call.path === "/workspace/download" ? { status: 404, json: { error: "파일이 존재하지 않습니다" } } : undefined,
  );
  const why = page.getByText("다운로드 실패: 파일이 존재하지 않습니다");
  await page
    .getByRole("row", { name: /report\.md/ })
    .getByRole("button", { name: "다운로드" })
    .click();
  await expect(why).toHaveCount(1);
  for (const [n, name] of ["report.md", "capture.pcap"].entries()) {
    await page.getByRole("button", { name, exact: true }).click();
    await page
      .getByRole("dialog")
      .getByRole("button", { name: /다운로드/ })
      .click();
    await expect(why).toHaveCount(n + 2);
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
  }
});

test("an upload that reaches no server says so in Korean", async ({ page }) => {
  await open(page, () => undefined);
  await page.route("**/api/workspace/upload*", (route) => route.abort());
  await upload(page);
  await expect(page.getByText(/업로드 실패: 서버에 연결하지 못했습니다/)).toBeVisible();
});

test("an upload after the login ended leads to the login screen", async ({ page }) => {
  await open(page, (call) => {
    if (call.path === "/workspace/upload") return { status: 401, json: { error: "unauthorized" } };
    return call.path === "/auth/status" ? { json: { initialized: true } } : undefined;
  });
  await upload(page);
  await expect(page).toHaveURL(/\/login\/?$/);
});
