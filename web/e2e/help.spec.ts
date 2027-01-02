import { expect } from "@playwright/test";

import { fakeApi, test } from "./fake-api";

// The help screen reads the guides copied into the build, so these run on the real ones.

test("a goal on the first help screen opens the section that explains it, with its picture", async ({ page }) => {
  await fakeApi(page, () => undefined);
  await page.goto("/help/");
  // Cards show a picture of their guide.
  const start = page.getByRole("link", { name: /^처음 시작하기/ });
  await expect(start.locator("img")).toHaveJSProperty("complete", true);
  expect(await start.locator("img").evaluate((image: HTMLImageElement) => image.naturalWidth)).toBeGreaterThan(0);

  await page.getByRole("link", { name: "첫 진단을 해 보고 싶어요" }).click();
  await expect(page).toHaveURL(/\/help\/\?doc=getting-started#/);
  await expect(page.getByRole("heading", { name: "4. 첫 작업 만들기" })).toBeInViewport();

  // A picture opens larger.
  await page.getByRole("img", { name: /^새 작업 입력창/ }).click();
  await expect(page.getByRole("dialog").getByRole("img", { name: /^새 작업 입력창/ })).toBeVisible();
});

test("the first help screen draws the work as numbered steps, and a step opens its section", async ({ page }) => {
  await fakeApi(page, () => undefined);
  await page.goto("/help/");
  const steps = page.getByRole("list", { name: "한눈에 보는 사용 흐름" }).getByRole("listitem");
  await expect(steps).toHaveCount(7);
  await expect(steps.first()).toContainText("설치");
  await expect(steps.last()).toContainText("규칙 개선");

  // On a phone the steps stack and nothing runs off the side.
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(steps.last()).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);

  await steps
    .nth(5)
    .getByRole("link", { name: /방어 검증/ })
    .click();
  await expect(page).toHaveURL(/\/help\/\?doc=finding-defense-investigation#/);
  await expect(page.getByRole("heading", { name: "2. 방어 검증" })).toBeInViewport();
});

test("the first help screen offers a follow-along guide for each kind of work", async ({ page }) => {
  await fakeApi(page, () => undefined);
  await page.goto("/help/");
  const cases = page.getByRole("list", { name: "CASE별 따라하기" }).getByRole("link");
  await expect(cases).toHaveCount(5);
  await expect(cases.nth(0)).toContainText("모의해킹");
  await expect(cases.nth(1)).toContainText("방어");

  await cases.nth(1).click();
  await expect(page).toHaveURL(/\/help\/\?doc=scenarios#/);
  await expect(page.getByRole("heading", { level: 2, name: /^CASE 2\. 방어/ })).toBeInViewport();

  // A command of a step is copied whole, so it may not run off the side of a phone.
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0);
});

test("a section stays at the top while the pictures above it are still arriving", async ({ page }) => {
  await fakeApi(page, () => undefined);
  await page.setViewportSize({ width: 871, height: 875 });
  // As over a slow line: later than the page itself settles.
  await page.route("**/help-docs/**/*.jpg", async (route) => {
    await new Promise((resolve) => setTimeout(resolve, 1500));
    await route.continue();
  });
  await page.goto("/help/");
  await page.getByRole("link", { name: /^CASE 2/ }).click();
  const section = page.getByRole("heading", { level: 2, name: /^CASE 2\. 방어/ });
  const top = async () => Math.round((await section.boundingBox())?.y ?? -1);
  const above = page.locator('img[src*="read-finding.jpg"]').first();
  await expect.poll(() => above.evaluate((img: HTMLImageElement) => img.naturalWidth)).toBeGreaterThan(0);
  await expect.poll(top).toBeLessThan(40);
  expect(await top()).toBeGreaterThanOrEqual(0);

  // Once the reader moves the page, it stays where the reader put it.
  await page.mouse.move(400, 400);
  await page.mouse.wheel(0, 300);
  await expect.poll(top).toBeLessThan(-200);
  await page.setViewportSize({ width: 860, height: 875 });
  await page.waitForTimeout(300);
  expect(await top()).toBeLessThan(-200);
});

test("a guide's link to another guide stays in the help screen", async ({ page }) => {
  await fakeApi(page, () => undefined);
  await page.goto("/help/?doc=getting-started");
  await page.getByRole("article").getByRole("link", { name: "결과 읽고 분석하기" }).click();
  await expect(page).toHaveURL(/doc=reading-results/);
  await expect(page.getByRole("heading", { level: 1, name: "결과 읽고 분석하기" })).toBeVisible();
  await expect(page.getByRole("article").locator("svg[id^='help-diagram-']").first()).toBeVisible();
  // Two lines in one box keep their distance: the label is measured in the font it is drawn in.
  const gap = await page
    .getByRole("article")
    .locator("svg[id^='help-diagram-'] g.node text:has(tspan + tspan)")
    .first()
    .evaluate((label) => {
      const [first, second] = [...label.querySelectorAll("tspan")].map((line) => Number(line.getAttribute("y")));
      return (second - first) / Number.parseFloat(getComputedStyle(label).fontSize);
    });
  expect(gap).toBeGreaterThan(1);
});
