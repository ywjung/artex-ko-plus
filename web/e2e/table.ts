import { expect, type Locator } from "@playwright/test";

// The cells of a row under the heads of those names, as a screen reader pairs them: by their
// place. A head that is out of sight still counts; one that is not displayed does not.
export async function under(table: Locator, row: Locator, head: RegExp) {
  const heads = table.getByRole("columnheader");
  const names = await heads.evaluateAll((all) =>
    all.map((e) => e.textContent?.trim() || e.querySelector("button")?.getAttribute("aria-label") || ""),
  );
  const shown = await heads.evaluateAll((all) => all.map((e) => e.getClientRects().length > 0));
  const seen = names.filter((_, i) => shown[i]);
  const at = seen.findIndex((name) => head.test(name));
  expect(at, `${head} among ${seen.join(", ")}`).toBeGreaterThanOrEqual(0);
  return row.getByRole("cell").nth(at);
}
