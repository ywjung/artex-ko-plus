import { expect, type Locator } from "@playwright/test";

import { fakeApi, test } from "./fake-api";

// The list of recorded model calls against a fake API.

const colours = (button: Locator) =>
  button.evaluate((el) => {
    const { color, backgroundColor } = getComputedStyle(el);
    return { color, backgroundColor };
  });

test("the button that confirms deleting a task's records is red like the one that asks", async ({ page }) => {
  await fakeApi(page, (call) => {
    if (call.method !== "GET") return undefined;
    if (call.path === "/llm/records/tasks") return { json: { tasks: [{ task_id: "7", count: 2 }] } };
    if (call.path === "/llm/records") return { json: { records: [], total: 0 } };
    return undefined;
  });
  await page.goto("/function/llm-records/");

  const ask = page.getByRole("button", { name: "작업 대화 삭제" });
  await expect(ask).toBeDisabled();
  await page.getByRole("combobox").filter({ hasText: "작업" }).click();
  await page.getByRole("option", { name: "#7" }).click();
  await expect(ask).toBeEnabled();
  // Read before the pointer is on it: a button under the pointer is filled more.
  const red = await colours(ask);

  await ask.click();
  const confirm = page.getByRole("alertdialog").getByRole("button", { name: "삭제", exact: true });
  await expect(confirm).toBeVisible();
  expect(await colours(confirm)).toEqual(red);
});
