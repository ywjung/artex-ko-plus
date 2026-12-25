import { expect } from "@playwright/test";

import type { CommandRecord } from "../src/lib/types";
import { AA, textContrast } from "./contrast";
import { fakeApi, test } from "./fake-api";

// The list of tool runs against a fake API.

const run = (id: number, command: string, is_error: boolean): CommandRecord => ({
  id,
  exploration_id: 7,
  worker: "work#1",
  tool: "bash",
  command: JSON.stringify({ command }),
  output: is_error ? "curl: (7) Failed to connect" : "HTTP/1.1 200 OK",
  is_error,
  created_at: "2026-12-21T03:31:00Z",
});
const commands = [run(2, "curl -s http://target.test/login", false), run(1, "curl -s http://target.test/admin", true)];

for (const theme of ["light", "dark"] as const) {
  test(`in the ${theme} theme the result of a tool run is readable`, async ({ page, context, baseURL }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    const { unexpected } = await fakeApi(page, (call) => {
      if (call.path === "/commands") return { json: { commands, total: commands.length } };
      return undefined;
    });
    await page.goto("/function/commands/");

    const result = (command: string, label: string) =>
      page.getByRole("row").filter({ hasText: command }).getByText(label, { exact: true });
    await expect(result("/login", "성공")).toBeVisible();
    expect(await textContrast(result("/login", "성공")), "성공").toBeGreaterThanOrEqual(AA);
    expect(await textContrast(result("/admin", "실패")), "실패").toBeGreaterThanOrEqual(AA);
    expect(unexpected).toEqual([]);
  });
}
