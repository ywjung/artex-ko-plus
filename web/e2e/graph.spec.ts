import { expect, type Page } from "@playwright/test";

import type { Edge, TaskNode } from "../src/lib/types";
import { AA, dimTexts, LOOKS, textContrast, wear } from "./contrast";
import { fakeApi, test } from "./fake-api";

// A task's graph tab against a fake API. React Flow draws the graph, so this is
// what tells whether a new version of it still does so the way the app needs.

const node = (over: Pick<TaskNode, "id" | "type" | "state"> & Partial<TaskNode>, payload: object): TaskNode => ({
  priority: 0,
  origin: "planner",
  ts: "2026-12-21T03:30:00Z",
  payload: JSON.stringify(payload),
  ...over,
});

// A card in each of six columns, so that the canvas is only just wide enough. The line
// from the origin to its goal passes the cards between them. The digest stands for 11
// and 12, which are therefore not drawn.
const nodes: TaskNode[] = [
  node({ id: "1", type: "fact", state: "origin", origin: "system" }, { summary: "대상은 실습 서버다" }),
  node({ id: "2", type: "goal", state: "open", priority: 9, origin: "goals" }, { text: "로그인 기능을 점검한다" }),
  node({ id: "5", type: "intent", state: "done", priority: 8 }, { summary: "로그인 요청을 바꿔 본다" }),
  node({ id: "7", type: "intent", state: "running", priority: 6 }, { summary: "오류가 난 자리를 더 본다" }),
  node({ id: "8", type: "fact", state: "confirmed", origin: "work#1" }, { summary: "오류 응답이 돌아온다" }),
  node(
    { id: "9", type: "finding", state: "confirmed", origin: "work#2" },
    { name: "로그인 우회", summary: "비밀번호 없이 들어간다" },
  ),
  node(
    { id: "10", type: "digest", state: "active" },
    { body: "화면을 모두 훑었다", member_ids: { facts: [11], intents: [12] } },
  ),
  node({ id: "11", type: "fact", state: "confirmed", origin: "work#1" }, { summary: "화면은 12개다" }),
  node({ id: "12", type: "intent", state: "done" }, { summary: "화면을 훑는다" }),
];
const edges: Edge[] = [
  { src: "1", dst: "2", rel: "spawns" },
  { src: "1", dst: "5", rel: "derived_from" },
  { src: "1", dst: "12", rel: "derived_from" },
  { src: "12", dst: "11", rel: "yields" },
  { src: "10", dst: "11", rel: "covers" },
  { src: "10", dst: "12", rel: "covers" },
  { src: "5", dst: "8", rel: "yields" },
  { src: "8", dst: "7", rel: "derived_from" },
  { src: "7", dst: "9", rel: "yields" },
  { src: "9", dst: "2", rel: "proves" },
];

const task = {
  id: "7",
  name: "실습 진단",
  description: "실습 진단",
  goal: "주요 취약점을 찾는다",
  status: "running",
  paused: false,
  created_at: "2026-12-21T03:30:00Z",
};

async function open(page: Page, more: { nodes: TaskNode[]; edges: Edge[] } = { nodes: [], edges: [] }) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const graph = { nodes: [...nodes, ...more.nodes], edges: [...edges, ...more.edges] };
  const api = await fakeApi(page, (call) => {
    if (call.path === "/exploration/graph") return { json: graph };
    if (call.path === "/tasks/7") return { json: task };
    if (call.path === "/stats") return { json: {} };
    if (call.path === "/intercept/task/7") return { json: { items: [] } };
    if (call.path === "/llm/profiles") return { json: { profiles: [] } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=graph");
  const canvas = page.getByTestId("rf__wrapper");
  const card = (id: string) => page.getByTestId(`rf__node-${id}`);
  await expect(card("9")).toBeInViewport();
  return { ...api, errors, graph, canvas, card };
}

test("the whole graph is in view, with room around it", async ({ page }) => {
  const { errors, unexpected, canvas } = await open(page);

  // 7 cards: the digest's two are folded into it, with the line that came to them.
  await expect(canvas.locator(".react-flow__node")).toHaveCount(7);
  const lines = ["파생", "의도 체인", "의도 체인", "산출", "의도 체인", "산출", "증명"];
  await expect(canvas.locator(".react-flow__edge-text")).toHaveText(lines);

  const room = () =>
    canvas.evaluate((el) => {
      const outer = el.getBoundingClientRect();
      const cards = [...el.querySelectorAll(".react-flow__node")].map((card) => card.getBoundingClientRect());
      return {
        left: Math.min(...cards.map((c) => c.left)) - outer.left,
        right: outer.right - Math.max(...cards.map((c) => c.right)),
        top: Math.min(...cards.map((c) => c.top)) - outer.top,
        bottom: outer.bottom - Math.max(...cards.map((c) => c.bottom)),
      };
    });
  await expect(async () => {
    for (const [side, pixels] of Object.entries(await room())) expect(pixels, side).toBeGreaterThan(40);
  }).toPass({ timeout: 5000 });

  expect(errors).toEqual([]);
  expect(unexpected).toEqual([]);
});

for (const [screen, width, height] of [
  ["a desktop", 1440, 900],
  ["a phone", 390, 844],
] as const) {
  test(`on ${screen} nothing that lies over the graph covers a card`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    // Enough intents for a column that is as high as the canvas.
    const ids = Array.from({ length: 12 }, (_, i) => String(20 + i));
    const { canvas } = await open(page, {
      nodes: ids.map((id) => node({ id, type: "intent", state: "done" }, { summary: `화면 ${id}을 살핀다` })),
      edges: ids.map((id) => ({ src: "1", dst: id, rel: "derived_from" })),
    });
    await expect(canvas.locator(".react-flow__node")).toHaveCount(19);
    // The legend, the small map and the zoom buttons, and the cards under each of them.
    const covered = () =>
      canvas.evaluate((el) => {
        const cards = [...el.querySelectorAll(".react-flow__node")];
        return [...el.querySelectorAll(".react-flow__panel")]
          .map((panel) => [panel, panel.getBoundingClientRect()] as const)
          .filter(([, over]) => over.width > 0 && over.height > 0)
          .flatMap(([panel, over]) =>
            cards
              .filter((card) => {
                const under = card.getBoundingClientRect();
                return (
                  under.left < over.right &&
                  under.right > over.left &&
                  under.top < over.bottom &&
                  under.bottom > over.top
                );
              })
              .map((card) => `${panel.className} ${card.getAttribute("data-id")}`),
          );
      });
    await expect.poll(covered).toEqual([]);
  });
}

for (const theme of ["light", "dark"] as const) {
  test(`in the app's ${theme} theme the graph's colours are the app's, not the system's`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await page.emulateMedia({ colorScheme: "light" });
    const { canvas } = await open(page);
    const colours = () =>
      canvas.evaluate((el) =>
        [el, ...el.querySelectorAll("*")].map((part) => {
          const { color, backgroundColor, fill, stroke } = getComputedStyle(part);
          return `${part.getAttribute("class")}: ${[color, backgroundColor, fill, stroke].join(" ")}`;
        }),
      );

    const before = await colours();
    await page.emulateMedia({ colorScheme: "dark" });
    expect(await colours()).toEqual(before);
    // The library's own background would cover the colour the app gives the canvas.
    await expect(page.getByTestId("rf__background")).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
  });
}

for (const theme of ["light", "dark"] as const) {
  test(`in the ${theme} theme the small print at the foot of a card is readable`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    const { card } = await open(page);

    // A card without a state shows its kind there instead, after the same word in its heading.
    const kind = card("8").getByText("사실", { exact: true }).last();
    await expect(kind).toBeVisible();
    expect(await textContrast(kind), "the kind").toBeGreaterThanOrEqual(AA);
    expect(await textContrast(card("8").getByText("#8", { exact: true })), "the number").toBeGreaterThanOrEqual(AA);
  });
}

test("a click on a card opens its details, and from a digest those of the cards it stands for", async ({ page }) => {
  const { errors, card } = await open(page);
  const details = page.getByRole("dialog");

  await card("9").click();
  await expect(details.getByRole("heading", { name: "취약점" })).toBeVisible();
  await expect(details).toContainText("비밀번호 없이 들어간다");
  await page.keyboard.press("Escape");
  await expect(details).toBeHidden();

  // What the card says is readable on its own, not only inside the raw data.
  await card("5").click();
  await expect(details.getByText("로그인 요청을 바꿔 본다", { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(details).toBeHidden();

  await card("10").click();
  await expect(details).toContainText("압축된 노드 (2)");
  await details.getByRole("button", { name: "화면은 12개다" }).click();
  await expect(details.getByRole("heading", { name: "사실" })).toBeVisible();

  expect(errors).toEqual([]);
});

test("the lines of a card that was clicked still pass under the other cards", async ({ page }) => {
  const { canvas, card } = await open(page);
  const details = page.getByRole("dialog");
  await card("1").click();
  await expect(details).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(details).toBeHidden();

  // The cards of which some spot shows something else. Spots near the edges are left
  // out: the corners are round.
  const covered = () =>
    canvas.evaluate((el) =>
      [...el.querySelectorAll(".react-flow__node")]
        .filter((card) => {
          const { left, top, width, height } = card.getBoundingClientRect();
          const steps = Array.from({ length: 21 }, (_, i) => 0.1 + i * 0.04);
          return steps.some((x) =>
            steps.some((y) => !card.contains(document.elementFromPoint(left + x * width, top + y * height))),
          );
        })
        .map((card) => card.getAttribute("data-id")),
    );
  await expect.poll(covered).toEqual([]);
});

test("a card that was moved stays where it was put when the graph grows", async ({ page }) => {
  await page.clock.install();
  const { graph, card } = await open(page);
  const middle = async (id: string) => {
    const box = await card(id).boundingBox();
    if (!box) throw new Error(`card ${id} is not drawn`);
    return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
  };

  const from = await middle("7");
  const lowered = async () => (await middle("7")).y - from.y;
  await page.mouse.move(from.x, from.y);
  await page.mouse.down();
  await page.mouse.move(from.x, from.y + 60, { steps: 6 });
  await page.mouse.up();
  await expect.poll(lowered).toBeGreaterThan(40);
  await expect(page.getByRole("dialog")).toBeHidden();

  // The tab asks for the graph again every 20 seconds.
  graph.nodes = [...nodes, node({ id: "13", type: "fact", state: "confirmed" }, { summary: "새로 알게 된 것" })];
  graph.edges = [...edges, { src: "7", dst: "13", rel: "yields" }];
  await page.clock.fastForward(20_000);
  await expect(card("13")).toBeVisible();
  expect(await lowered()).toBeGreaterThan(40);
});

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme every text of the graph is readable`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    const { canvas } = await open(page);
    // What a line stands for is written on it, in the line's own colour.
    await expect(canvas.locator(".react-flow__edge-text")).toHaveCount(7);
    expect(await dimTexts(page)).toEqual([]);
  });
}
