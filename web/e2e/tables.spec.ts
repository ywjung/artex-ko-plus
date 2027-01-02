import { expect, type Page } from "@playwright/test";

import type { AccessEvent, CommandRecord, TrafficExchange } from "../src/lib/types";
import { fakeApi, test } from "./fake-api";
import { under } from "./table";

// The logs of the common tools, at the widths of a phone, a tablet and two laptops: what a
// row says is seen without moving the table sideways.
const WIDTHS = [390, 768, 1024, 1280];

const URL = `http://host.docker.internal:3000/rest/products/search?q=${"%27%20OR%201%3D1".repeat(12)}`;

const command: CommandRecord = {
  id: 1,
  exploration_id: 1284,
  worker: "verifier#12",
  tool: "browser_navigate",
  command: JSON.stringify({ url: URL }),
  output: "",
  is_error: true,
  created_at: "2026-12-21T03:31:00Z",
};

const exchange: TrafficExchange = {
  id: "9",
  ts: "2026-12-21T03:31:00Z",
  host: "host.docker.internal:3000",
  method: "OPTIONS",
  url: URL,
  status: 500,
  content_type: "application/json; charset=utf-8",
  resp_len: 1_234_567,
};

const event: AccessEvent = {
  id: 1,
  at: "2026-12-21T12:31:00Z",
  addr: "fd7a:115c:a1e0:ab12:4843:cd96:6265:7374",
  via: "remote",
  action: "api",
  detail: `POST /api/exploration/findings/${"a1".repeat(40)}`,
  status: 403,
};

const screens: {
  url: string;
  reply: Record<string, unknown>;
  shows: string[];
  sorts?: RegExp[];
  cells?: [RegExp, string][];
}[] = [
  {
    url: "/function/commands/",
    reply: { "/commands": { commands: [command], total: 1 } },
    shows: ["browser_navigate", "#1284", "verifier#12", "실패"],
  },
  {
    url: "/function/traffic/",
    reply: {
      "/traffic": { enabled: true, count: 1, total: 1, page: 0, size: 50, exchanges: [exchange] },
      "/traffic/hosts": { hosts: [{ host: exchange.host, count: 1 }] },
    },
    shows: ["OPTIONS", "500", "1.2 MB"],
    sorts: [/시간/, /상태/, /크기|길이/],
    cells: [
      [/메서드/, "OPTIONS"],
      [/URL/, URL],
      [/상태/, "500"],
      [/길이/, "1.2 MB"],
    ],
  },
  {
    url: "/system/audit/",
    reply: { "/access-log": { events: [event], more: false, keep: 5000 } },
    shows: [event.addr, "403"],
  },
];

async function beyond(page: Page) {
  return page
    .locator("main [data-slot=table-container]")
    .evaluateAll((all) => Math.max(...all.map((e) => e.scrollWidth - e.clientWidth)));
}

for (const { url, reply, shows, sorts, cells } of screens) {
  test(`${url} shows a whole row at every width`, async ({ page }) => {
    await fakeApi(page, (call) => (call.path in reply ? { json: reply[call.path] } : undefined));
    for (const width of WIDTHS) {
      await page.setViewportSize({ width, height: 900 });
      await page.goto(url);
      const row = page.getByRole("row").nth(1);
      await expect(row).toBeVisible();
      for (const text of shows) {
        const seen = row.getByText(text).filter({ visible: true }).first();
        await expect(seen, `${text} at ${width}px`).toBeVisible();
        const box = await seen.boundingBox();
        expect((box?.x ?? 0) + (box?.width ?? 9999), `${text} at ${width}px`).toBeLessThanOrEqual(width);
      }
      expect(await beyond(page), `${width}px`).toBeLessThanOrEqual(1);
      if (url === "/system/audit/" && width > 390) {
        // What was done is the longest: it has most of the row.
        const [done, all] = [
          await (await under(page.locator("main table"), row, /한 일/)).boundingBox(),
          await row.boundingBox(),
        ];
        expect((done?.width ?? 0) / (all?.width ?? 1), `${width}px`).toBeGreaterThan(0.45);
      }
      for (const name of sorts ?? []) {
        const sort = page.getByRole("columnheader", { name }).getByRole("button").first();
        await expect(sort, `${name} at ${width}px`).toBeInViewport({ ratio: 1 });
      }
      const table = page.locator("main [data-slot=table-container]").first();
      for (const [head, text] of cells ?? []) {
        await expect(await under(table, row, head), `${head} at ${width}px`).toContainText(text);
      }
    }
  });
}

// The table scrolls on its own; the page around it does not have to.
for (const [width, height] of [
  [1280, 800],
  [1440, 900],
]) {
  test(`the traffic of a ${width}×${height} window fits it`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    const exchanges = Array.from({ length: 50 }, (_, i) => ({ ...exchange, id: String(i + 1) }));
    await fakeApi(page, (call) => {
      if (call.path === "/traffic") {
        return { json: { enabled: true, count: 50, total: 50, page: 0, size: 50, exchanges } };
      }
      return call.path === "/traffic/hosts" ? { json: { hosts: [] } } : undefined;
    });
    await page.goto("/function/traffic/");
    const last = page.getByRole("row").last();
    await expect(last).toBeAttached();
    const over = await page.evaluate(() => document.documentElement.scrollHeight - window.innerHeight);
    expect(over).toBeLessThanOrEqual(0);
    await last.scrollIntoViewIfNeeded();
    await expect(last).toBeInViewport({ ratio: 0.9 });
  });
}

test("the heads of a long list stay while it is scrolled", async ({ page }) => {
  const many = <T extends { id: unknown }>(one: T, id: (i: number) => unknown) =>
    Array.from({ length: 50 }, (_, i) => ({ ...one, id: id(i + 1) }));
  await page.setViewportSize({ width: 1280, height: 800 });
  await fakeApi(page, (call) => {
    if (call.path === "/commands") return { json: { commands: many(command, Number), total: 50 } };
    if (call.path === "/traffic/hosts") return { json: { hosts: [] } };
    if (call.path !== "/traffic") return undefined;
    return { json: { enabled: true, count: 50, total: 50, page: 0, size: 50, exchanges: many(exchange, String) } };
  });
  for (const [url, head] of [
    ["/function/traffic/", /메서드/],
    ["/function/commands/", /입력|명령/],
  ] as const) {
    await page.goto(url);
    await expect(page.getByRole("row")).toHaveCount(51);
    const last = page.getByRole("row").last();
    await last.scrollIntoViewIfNeeded();
    await expect(last).toBeInViewport();
    await expect(page.getByRole("columnheader", { name: head }), url).toBeInViewport({ ratio: 1 });
  }
});
