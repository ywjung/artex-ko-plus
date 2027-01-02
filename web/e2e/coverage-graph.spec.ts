import { expect, type Page } from "@playwright/test";

import type { CoverageGraphData } from "../src/lib/types";
import { AA, LOOKS, wear } from "./contrast";
import { fakeApi, test } from "./fake-api";

// The graph of a task's assets against a fake API. G6 draws it on a canvas, where the colours of
// the page do not reach: what it is given is all it knows of the theme.

const graph: CoverageGraphData = {
  nodes: [
    { key: "c", kind: "company", label: "실습 회사", tested: false, in_scope: true },
    { key: "d", kind: "root_domain", label: "shop.example", tested: true, in_scope: true },
    { key: "s", kind: "subdomain", label: "api.shop.example", tested: false, in_scope: true },
    { key: "o", kind: "subdomain", label: "other.example", tested: false, in_scope: false },
  ],
  edges: [
    { src: "c", dst: "d" },
    { src: "d", dst: "s" },
    { src: "d", dst: "o" },
  ],
};

const task = {
  id: "7",
  name: "실습 진단",
  description: "실습 진단",
  goal: "주요 취약점을 찾는다",
  status: "done",
  paused: false,
  created_at: "2026-12-21T03:30:00Z",
};

type Written = { ink: string; x: number; y: number };
type Inked = typeof window & { inks: Record<string, Written> };

async function open(page: Page) {
  // The colour each text was last written in, and where.
  await page.addInitScript(() => {
    const inks: Record<string, Written> = {};
    Object.assign(window, { inks });
    const write = CanvasRenderingContext2D.prototype.fillText;
    CanvasRenderingContext2D.prototype.fillText = function (...args) {
      const { x, y } = this.getTransform().transformPoint({ x: args[1], y: args[2] });
      inks[args[0]] = { ink: String(this.fillStyle), x, y };
      return write.apply(this, args);
    };
  });
  const api = await fakeApi(page, (call) => {
    if (call.path === "/tasks/7/coverage-graph") return { json: graph };
    if (call.path === "/tasks/7") return { json: task };
    if (call.path === "/stats") return { json: {} };
    if (call.path === "/intercept/task/7") return { json: { items: [] } };
    if (call.path === "/llm/profiles") return { json: { profiles: [] } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=coverage");
  const names = graph.nodes.map((node) => node.label);
  await expect
    .poll(() => page.evaluate(() => Object.keys((window as Inked).inks)))
    .toEqual(expect.arrayContaining(names));
  return api;
}

// What is drawn, as it is seen: how bright the ground is, how much of the picture is near white, and
// how well the faintest name can be read on the ground. Brightness goes from 0 to 1.
async function seen(page: Page) {
  const box = await page.getByTestId("coverage-canvas").boundingBox();
  if (!box) throw new Error("no graph");
  // Beside the legend.
  const clip = { x: box.x + 360, y: box.y + 2, width: box.width - 362, height: box.height - 4 };
  const shot = (await page.screenshot({ clip })).toString("base64");
  return page.evaluate(
    async ([png, names]) => {
      const canvas = document.createElement("canvas");
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      if (!ctx) throw new Error("no 2d canvas");
      const luminance = (at: ArrayLike<number>, i = 0) => {
        const [r, g, b] = [at[i], at[i + 1], at[i + 2]].map((v) => {
          const c = v / 255;
          return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
        });
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
      };
      const inks = names.map((name) => {
        ctx.fillStyle = (window as Inked).inks[name].ink;
        ctx.fillRect(0, 0, 1, 1);
        return luminance(ctx.getImageData(0, 0, 1, 1).data);
      });
      const image = await createImageBitmap(new Blob([Uint8Array.from(atob(png), (c) => c.charCodeAt(0))]));
      canvas.width = image.width;
      canvas.height = image.height;
      ctx.drawImage(image, 0, 0);
      const { data } = ctx.getImageData(0, 0, image.width, image.height);
      const ground = luminance(data, data.length - 4);
      let white = 0;
      for (let i = 0; i < data.length; i += 4) if (luminance(data, i) > 0.8) white++;
      const contrast = inks.map((ink) => (Math.max(ink, ground) + 0.05) / (Math.min(ink, ground) + 0.05));
      return { ground, white: white / (data.length / 4), contrast: Math.min(...contrast) };
    },
    [shot, graph.nodes.map((node) => node.label)] as const,
  );
}

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme the graph of the assets wears them`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    const { unexpected } = await open(page);
    const drawn = () => seen(page);
    if (look.theme === "dark") {
      await expect.poll(async () => (await drawn()).ground).toBeLessThan(0.05);
      await expect.poll(async () => (await drawn()).white).toBeLessThan(0.02); // only the icons
    } else await expect.poll(async () => (await drawn()).ground).toBeGreaterThan(0.7);
    await expect.poll(async () => (await drawn()).contrast).toBeGreaterThanOrEqual(AA);
    expect(unexpected).toEqual([]);
  });
}

test("the graph of the assets changes with the theme, and its nodes stay where they are", async ({ page, baseURL }) => {
  // This screen has no theme button: on it the theme changes when the computer's does.
  await page.emulateMedia({ colorScheme: "light" });
  await page.context().addCookies([{ name: "theme_mode", value: "system", url: baseURL }]);
  const { calls } = await open(page);
  await expect.poll(async () => (await seen(page)).ground).toBeGreaterThan(0.7);
  const asked = () => calls.filter((call) => call.path === "/tasks/7/coverage-graph").length;
  const places = () =>
    page.evaluate(() =>
      Object.entries((window as Inked).inks).map(([name, { x, y }]) => `${name} ${Math.round(x)} ${Math.round(y)}`),
    );
  // The nodes drift apart before they come to rest.
  let rest = await places();
  await expect(async () => {
    const last = rest;
    await page.waitForTimeout(1000);
    rest = await places();
    expect(rest).toEqual(last);
  }).toPass();
  const before = asked();
  await page.emulateMedia({ colorScheme: "dark" });
  await expect.poll(async () => (await seen(page)).ground).toBeLessThan(0.05);
  await expect.poll(async () => (await seen(page)).white).toBeLessThan(0.02);
  await expect.poll(async () => (await seen(page)).contrast).toBeGreaterThanOrEqual(AA);
  expect(asked()).toBe(before);
  expect(await places()).toEqual(rest);
});
