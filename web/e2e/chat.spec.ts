import { expect } from "@playwright/test";

import { AA_MARK, dimTexts, focusMarkContrast, LOOKS, wear } from "./contrast";
import { fakeApi, test } from "./fake-api";

// The chat screen against a fake API.

for (const theme of ["light", "dark"] as const) {
  test(`in the ${theme} theme the list that "@" opens shows which entry the keyboard is on`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await fakeApi(page, (call) => {
      if (call.method !== "GET") return undefined;
      if (call.path === "/agents") return { json: { agents: [{ id: "1", key: "auto", name: "자동", enabled: true }] } };
      if (call.path === "/conversations") return { json: { conversations: [] } };
      if (call.path === "/llm/profiles") return { json: { profiles: [] } };
      return undefined;
    });
    await page.goto("/chat/");

    // The focus stays in the text box; the list names the entry the arrows are on.
    const box = page.locator("textarea");
    await expect(box).toBeEnabled();
    await box.click();
    await page.keyboard.type("@");
    const entry = page.getByRole("option", { selected: true });
    await expect(entry).toHaveCount(1);
    const first = (await entry.textContent()) ?? "";
    await page.keyboard.press("ArrowDown");
    await expect(entry).not.toHaveText(first);
    expect(await focusMarkContrast(entry)).toBeGreaterThanOrEqual(AA_MARK);
  });
}

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme the chosen entry of the list that "@" opens is readable`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    await fakeApi(page, (call) => {
      if (call.method !== "GET") return undefined;
      if (call.path === "/agents") return { json: { agents: [{ id: "1", key: "auto", name: "자동", enabled: true }] } };
      if (call.path === "/conversations") return { json: { conversations: [] } };
      if (call.path === "/llm/profiles") return { json: { profiles: [] } };
      return undefined;
    });
    await page.goto("/chat/");
    const box = page.locator("textarea");
    await expect(box).toBeEnabled();
    await box.click();
    await page.keyboard.type("@");
    await expect(page.getByRole("option", { selected: true })).toHaveCount(1);
    expect(await dimTexts(page)).toEqual([]);
  });
}
