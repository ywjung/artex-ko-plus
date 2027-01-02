import { expect, type Page } from "@playwright/test";

import { fakeApi, test } from "./fake-api";

// The address without a path, which is what is typed or bookmarked.

const look = (page: Page) =>
  page.evaluate(() => {
    const root = document.documentElement;
    return {
      dark: root.classList.contains("dark"),
      theme: root.dataset.themeMode,
      content: root.dataset.contentLayout,
      navbar: root.dataset.navbarStyle,
      sidebar: root.dataset.sidebarVariant,
    };
  });

for (const theme of ["dark", "system"]) {
  test(`the start address opens the dashboard in the look that was chosen (${theme})`, async ({ page, baseURL }) => {
    await fakeApi(page, () => ({ json: {} }));
    await page.emulateMedia({ colorScheme: "dark" });
    const chosen = {
      theme_mode: theme,
      content_layout: "centered",
      navbar_style: "scroll",
      sidebar_variant: "inset",
    };
    await page
      .context()
      .addCookies(Object.entries(chosen).map(([name, value]) => ({ name, value, url: baseURL as string })));

    await page.goto("/");
    await expect(page).toHaveURL(/\/dashboard\/?$/);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    expect(await look(page)).toEqual({
      dark: true,
      theme,
      content: "centered",
      navbar: "scroll",
      sidebar: "inset",
    });
  });
}

test("going back from the dashboard skips the start address", async ({ page }) => {
  await fakeApi(page, () => ({ json: {} }));
  await page.goto("/help/");
  await page.goto("/");
  await expect(page).toHaveURL(/\/dashboard\/?$/);
  await page.goBack();
  await expect(page).toHaveURL(/\/help\/?$/);
});
