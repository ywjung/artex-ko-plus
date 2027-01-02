import { expect, type Locator, type Page } from "@playwright/test";

import ko from "../messages/ko.json" with { type: "json" };
import { sidebarItems } from "../src/navigation/sidebar/sidebar-items";
import { type ApiCall, type ApiReply, fakeApi, test } from "./fake-api";

// Using the screens with the keyboard, on a small screen, with several tabs open, and when one of
// them breaks. That every control has a name is checked at the end of every test (fake-api.ts).

const PHONE = { width: 390, height: 844 };
const TABLET = { width: 768, height: 1024 };
const LAPTOP = { width: 1024, height: 768 };

const at = "2026-12-24T03:31:00Z";
const exchange = {
  id: "x1",
  ts: at,
  host: "www.target.test",
  method: "GET",
  url: `https://www.target.test/basket?list=${"1,".repeat(120)}`,
  status: 200,
  content_type: "text/html",
  resp_len: 1200,
};
const record = {
  id: 1,
  ts: at,
  model: "model-1",
  profile_name: "기본 모델",
  session_id: "s1",
  task_id: "7",
  worker: "work#1",
  latency_ms: 1200,
  input_tokens: 100,
  output_tokens: 20,
  cache_read: 5,
  cache_write: 1,
  status: "ok",
  error: "",
};
const command = {
  id: 1,
  exploration_id: 7,
  worker: "work#1",
  tool: "bash",
  command: `{"command":"curl -s http://target.test/${"a".repeat(200)}"}`,
  output: "HTTP/1.1 200 OK",
  is_error: false,
  created_at: at,
};
const rule = {
  id: 1,
  name: "지우는 명령",
  enabled: true,
  priority: 10,
  match_target: "tool_input",
  match_type: "regex",
  pattern: `rm -rf (/etc|${"/var/lib/".repeat(12)})`,
  action: "deny",
  message: "",
  timeout_enabled: false,
  timeout_seconds: 0,
  timeout_action: "deny",
  created_at: at,
  updated_at: at,
};
const servers = [
  { id: 1, name: "브라우저", transport: "stdio", command: "npx", args: [], env: {}, enabled: true, tools: ["open"] },
  { id: 2, name: "원격", transport: "http", args: [], env: {}, url: "https://mcp.test", enabled: false, tools: [] },
];
const agents = ["플래너", "워커", "자동 점검"].map((name, index) => ({
  id: String(index + 1),
  key: `agent${index}`,
  name,
  role: "custom",
  builtin: false,
  enabled: true,
}));
const skills = ["scan", "idle"].map((name) => ({
  name,
  description: "대상을 훑어본다",
  files: ["SKILL.md"],
  calls: 4,
  tasks: 2,
  usage_agents: [],
  last_used: at,
}));

const task = {
  id: "7",
  name: "실습 대상을 처음부터 다시 진단",
  description: "일부러 취약하게 만든 쇼핑몰을 진단한다",
  goal: "http://host.docker.internal:3000 의 취약점을 찾는다",
  status: "done",
  created_at: at,
  created_unix: 1_766_546_000,
  goals_total: 5,
  goals_met: 5,
  findings: { critical: 1, high: 3, medium: 2, low: 0 },
};

const answers: Record<string, unknown> = {
  "/tasks": { active: "", tasks: [task] },
  "/task-categories": { categories: [] },
  "/task-templates": { templates: [] },
  "/traffic": { enabled: true, proxy: "127.0.0.1:8788", count: 1, total: 1, page: 0, size: 50, exchanges: [exchange] },
  "/traffic/exchange": { req: "GET / HTTP/1.1\r\n\r\n", resp: "HTTP/1.1 200 OK\r\n\r\n" },
  "/traffic/hosts": { hosts: [{ host: "www.target.test", count: 1 }] },
  "/intercept/rules": { rules: [rule] },
  "/llm/records": { records: [record], total: 1 },
  "/llm/records/tasks": { tasks: [{ task_id: "7", count: 1 }] },
  "/llm/records/1": { ...record, request_body: "{}", response_body: "" },
  "/commands": { commands: [command], total: 1 },
  "/mcp": { servers },
  "/mcp/1/tools": { tools: [] },
  "/mcp/2/tools": { tools: [] },
  "/agents": { agents },
  "/visibility/mcp/1": { agents: [] },
  "/visibility/mcp/2": { agents: [] },
  "/skills": { skills },
  "/skills/missing": { missing: [] },
  "/skills/scan/files": { files: ["SKILL.md"] },
  "/skills/scan/files/SKILL.md": { file: "SKILL.md", content: "# 훑기" },
  "/skills/scan/usage": { calls: [] },
  "/access-log": {
    more: false,
    keep: 1000,
    events: [
      { id: 1, at, addr: "203.0.113.5", via: "remote", action: "auth.login.fail", detail: "", status: 401 },
      { id: 2, at, addr: "", via: "local", action: "api", detail: "PUT /settings", status: 204 },
    ],
  },
  "/sync/scopesentry/status": {
    exists: true,
    configured: true,
    enabled: true,
    reachable: true,
    url: "http://s.test",
    tools: [],
  },
  "/sync/scopesentry/projects": { projects: [{ id: "a", name: "프로젝트 하나", AssetCount: 12 }], tag: {} },
  "/sync/scopesentry/tasks": { tasks: [] },
};

function handle(call: ApiCall): ApiReply | undefined {
  if (call.method === "GET" && call.path in answers) return { json: answers[call.path] };
  return undefined;
}

// What the menu calls each screen.
const nav = ko.nav.item as Record<string, string>;
const area = ko.Aegis.nav as Record<string, string>;
const screens = sidebarItems
  .flatMap((group) => group.items)
  .flatMap((item) => (item.subItems ? item.subItems : [item]))
  .map(({ id, url }) => ({ url: `${url}/`, name: area[id] ?? nav[id] }));

for (const { url, name } of screens) {
  test(`the browser tab of ${url} says which screen it is`, async ({ page }) => {
    await fakeApi(page, handle);
    await page.goto(url);
    await expect(page.locator("h1")).toHaveCount(1);
    await expect(page).toHaveTitle(`${name} · AegisLoop`);
  });
}

test("going to another screen renames the browser tab", async ({ page }) => {
  await fakeApi(page, handle);
  await page.goto("/system/mcp/");
  await expect(page).toHaveTitle("MCP · AegisLoop");
  await page.getByRole("link", { name: nav.skills, exact: true }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(nav.skills);
  await expect(page).toHaveTitle(`${nav.skills} · AegisLoop`);
});

test("the browser tab of a finding says which finding it is", async ({ page }) => {
  const finding = {
    id: "1",
    finding_id: "1",
    task_id: "7",
    name: "로그인 우회",
    severity: "high",
    status: "pending",
    ts: at,
  };
  await fakeApi(page, (call) => {
    if (call.path === "/exploration/findings/1") return { json: finding };
    if (call.path === "/exploration/findings/1/changes") return { json: { changes: [] } };
    return undefined;
  });
  await page.goto("/function/findings/detail/?id=1");
  await expect(page).toHaveTitle("로그인 우회 · AegisLoop");
});

test("the first key stop skips the menu", async ({ page }) => {
  await fakeApi(page, handle);
  await page.goto("/system/mcp/");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await page.keyboard.press("Tab");
  const skip = page.getByRole("button", { name: "본문으로 건너뛰기" });
  await expect(skip).toBeFocused();
  await expect(skip).toBeInViewport();
  await page.keyboard.press("Enter");
  // The next stop is in the content, past the menu and the bar at the top.
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => document.activeElement?.closest("header, [data-slot=sidebar]") === null)).toBe(true);
  expect(await page.evaluate(() => document.activeElement?.closest("main") !== null)).toBe(true);
});

for (const [platform, key] of [
  ["MacIntel", "⌘"],
  ["Win32", "Ctrl"],
  ["Linux x86_64", "Ctrl"],
]) {
  test(`on ${platform} the search names the ${key} key`, async ({ page }) => {
    await page.addInitScript((value) => {
      Object.defineProperty(navigator, "platform", { get: () => value });
    }, platform);
    await fakeApi(page, handle);
    await page.goto("/system/mcp/");
    await expect(page.locator("header kbd")).toHaveText(`${key}J`);
    await page.keyboard.press(key === "Ctrl" ? "Control+j" : "Meta+j");
    await expect(page.getByRole("dialog", { name: "검색" })).toBeVisible();
  });
}

test("text that is cut short is shown whole when the mouse rests on it", async ({ page }) => {
  await fakeApi(page, handle);
  await page.goto("/system/intercept/");
  const pattern = page.getByRole("main").getByText(rule.pattern, { exact: true });
  await pattern.hover();
  await expect(pattern).toHaveAttribute("title", rule.pattern);
  // Text that is there in full says nothing twice.
  const name = page.getByRole("main").getByText(rule.name, { exact: true });
  await name.hover();
  await expect(name).not.toHaveAttribute("title");
});

// What opens when a row or a card is clicked.
const opened: { url: string; press: string; shows: (page: Page) => Locator }[] = [
  { url: "/function/traffic/", press: exchange.url, shows: (page) => page.getByRole("dialog") },
  { url: "/function/commands/", press: "curl -s http://target.test/", shows: (page) => page.getByRole("dialog") },
  { url: "/function/llm-records/", press: "12. 24.", shows: (page) => page.getByText("#1", { exact: true }) },
  { url: "/system/mcp/", press: "브라우저", shows: (page) => page.getByRole("dialog") },
];
for (const { url, press, shows } of opened) {
  test(`on ${url} what the mouse opens the keyboard opens too`, async ({ page }) => {
    await fakeApi(page, handle);
    await page.goto(url);
    const button = page.getByRole("main").getByRole("button", { name: press });
    await expect(button).toBeVisible();
    await expect(shows(page)).toHaveCount(0);
    await button.focus();
    await page.keyboard.press("Enter");
    await expect(shows(page)).toBeVisible();
  });
}

for (const { url, press } of opened.slice(0, 2)) {
  test(`on ${url} there is room for what a row is about, on every screen`, async ({ page }) => {
    await fakeApi(page, handle);
    for (const viewport of [LAPTOP, TABLET, PHONE]) {
      await page.setViewportSize(viewport);
      await page.goto(url);
      const button = page.getByRole("main").getByRole("button", { name: press });
      expect((await button.boundingBox())?.width).toBeGreaterThan(200);
    }
  });
}

test("the list of commands says what each tool was given, on one line", async ({ page }) => {
  const command = { exploration_id: 7, worker: "work#1", output: "", is_error: false, created_at: at };
  const commands = [
    { ...command, id: 1, tool: "Write", command: '{"file_path":"notes/login.md","content":"메모"}' },
    { ...command, id: 2, tool: "bash", command: JSON.stringify({ command: "cd /tmp\n  curl -s http://target.test/" }) },
  ];
  await fakeApi(page, (call) => (call.path === "/commands" ? { json: { commands, total: 2 } } : handle(call)));
  await page.goto("/function/commands/");
  const inputs = page.getByRole("main").getByRole("row").getByRole("button");
  await expect(inputs).toHaveText([/"file_path": "notes\/login\.md"/, "cd /tmp curl -s http://target.test/"]);
});

test("the list of tasks shows how many findings each has without scrolling sideways", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await fakeApi(page, handle);
  await page.goto("/function/tasks/");
  const findings = await page.getByRole("columnheader", { name: /^취약점/ }).boundingBox();
  const actions = await page.getByRole("columnheader", { name: "동작" }).boundingBox();
  expect((findings?.x ?? 0) + (findings?.width ?? 0)).toBeLessThanOrEqual(actions?.x ?? 0);
});

test("on a phone the buttons of a task do not cover its name", async ({ page }) => {
  await page.setViewportSize(PHONE);
  await fakeApi(page, handle);
  await page.goto("/function/tasks/");
  const row = page
    .getByRole("row")
    .filter({ has: page.getByRole("link", { name: "작업 상세 보기" }) })
    .first();
  const name = await row.getByRole("link").first().boundingBox();
  const actions = await row.getByRole("link", { name: "작업 상세 보기" }).boundingBox();
  const beside = (name?.x ?? 0) + (name?.width ?? 9999) <= (actions?.x ?? 0);
  const above = (name?.y ?? 0) + (name?.height ?? 9999) <= (actions?.y ?? 0);
  expect(beside || above).toBe(true);
});

// The windows in which something in the settings is edited.
const tool = {
  key: "add_company_scope",
  system: true,
  description: "회사의 범위를 더한다",
  schema: { properties: { domains: { type: "array", description: "더할 도메인" } }, required: ["domains"] },
  agents: ["agent0"],
  enabled: true,
};
const agentDetail = {
  agent: { ...agents[0], description: "", max_turns: 30, run_seconds: 600 },
  prompt: "프롬프트",
  variables: [],
  versions: [],
  visibility: { mcp: [], skill: [] },
  wrapup_prompt: "",
  wrapup_default: "기본 마무리",
  wrapup_max_turns: 0,
  wrapup_max_turns_default: 5,
};
const editors: { url: string; name: string; open: (main: Locator) => Promise<void> }[] = [
  { url: "/system/tools/", name: "a tool", open: (main) => main.getByText(tool.key).click() },
  {
    url: "/system/tools/",
    name: "a new tool",
    open: async (main) => {
      await main.getByRole("tab", { name: "사용자 정의 도구" }).click();
      await main.getByRole("button", { name: "사용자 정의 도구 만들기" }).click();
    },
  },
  { url: "/system/agents/", name: "an agent", open: (main) => main.getByText(agents[0].name).first().click() },
  { url: "/system/llm/", name: "a model", open: (main) => main.getByRole("button", { name: "새로 만들기" }).click() },
  { url: "/system/mcp/", name: "a server", open: (main) => main.getByRole("button", { name: "MCP 추가" }).click() },
  {
    url: "/system/intercept/",
    name: "a rule",
    open: (main) => main.getByRole("button", { name: "규칙 추가" }).click(),
  },
];
for (const { url, name, open } of editors) {
  test(`the window for ${name} fits a phone and has room on a tablet`, async ({ page }) => {
    await fakeApi(page, (call) => {
      if (call.path === "/tools") return { json: { tools: [tool] } };
      if (call.path === "/agents/agent0") return { json: agentDetail };
      if (call.path === "/llm/profiles") return { json: { profiles: [] } };
      return handle(call);
    });
    for (const [viewport, least] of [
      [PHONE, 290],
      [TABLET, 380],
    ] as const) {
      await page.setViewportSize(viewport);
      await page.goto(url);
      await open(page.getByRole("main"));
      const window = page.getByRole("dialog");
      await expect(window).toBeVisible();
      await window.evaluate((el) => Promise.all(el.getAnimations().map((animation) => animation.finished)));
      const [left, right] = await window.evaluate((el) => {
        const boxes = [el, ...el.querySelectorAll("*")].map((part) => part.getBoundingClientRect());
        const shown = boxes.filter((box) => box.width > 1);
        return [Math.min(...shown.map((box) => box.left)), Math.max(...shown.map((box) => box.right))];
      });
      expect((await window.boundingBox())?.width).toBeGreaterThan(least);
      expect(left).toBeGreaterThanOrEqual(0);
      expect(right).toBeLessThanOrEqual(viewport.width);
    }
  });
}

test("the message box of a new chat has room beside the choice of agent", async ({ page }) => {
  await fakeApi(page, handle);
  for (const viewport of [LAPTOP, TABLET, PHONE]) {
    await page.setViewportSize(viewport);
    await page.goto("/chat/");
    const message = page.getByRole("main").getByRole("textbox").last();
    const [box, area] = [await message.boundingBox(), await page.getByRole("main").boundingBox()];
    expect(box?.width).toBeGreaterThan(160);
    const picker = await page.getByRole("combobox", { name: "에이전트 선택…" }).boundingBox();
    expect((picker?.x ?? 0) + (picker?.width ?? 0)).toBeLessThanOrEqual((area?.x ?? 0) + (area?.width ?? 0));
  }
});

test("the buttons beside a skill can be reached with the keyboard", async ({ page }) => {
  await fakeApi(page, handle);
  await page.goto("/system/skills/");
  const skill = page.getByRole("treeitem", { name: "scan" });
  await skill.focus();
  await page.keyboard.press("Tab");
  const button = skill.getByRole("button").first();
  await expect(button).toBeFocused();
  await expect(button).toBeVisible();
});

test("a screen that breaks says so in Korean and keeps the menu", async ({ page }) => {
  await fakeApi(page, (call) => (call.path === "/mcp" ? { json: { servers: [null] } } : handle(call)));
  await page.goto("/system/mcp/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("화면을 표시하지 못했습니다");
  await expect(page.getByRole("link", { name: nav.skills, exact: true })).toBeVisible();
  await expect(page).toHaveTitle("MCP · AegisLoop");
  // Loading the page again is what helps when the app was updated while the tab was open.
  await page.unrouteAll();
  await fakeApi(page, handle);
  await page.getByRole("button", { name: "새로 고침" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("MCP");
});

// How many lines the text of an element takes.
const lines = (text: Locator) =>
  text.evaluate((element) => {
    // Only its text: a dot or an icon beside it starts higher or lower.
    const texts = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    const tops = new Set<number>();
    for (let node = texts.nextNode(); node; node = texts.nextNode()) {
      const range = document.createRange();
      range.selectNodeContents(node);
      for (const box of range.getClientRects()) tops.add(Math.round(box.top));
    }
    return tops.size;
  });

for (const [device, viewport] of [
  ["a phone", PHONE],
  ["a tablet", TABLET],
] as const) {
  test(`on ${device} the list of skills is above a chosen skill, both over the whole width`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await fakeApi(page, handle);
    await page.goto("/system/skills/");
    const skill = page.getByRole("treeitem", { name: "scan" });
    await skill.click();
    const area = await page.getByRole("main").boundingBox();
    expect((await skill.boundingBox())?.width).toBeGreaterThan((area?.width ?? 0) - 40);
    // Its description reads as text, not as a column of single letters.
    const description = page.getByRole("main").getByText("대상을 훑어본다", { exact: true });
    await expect(description).toBeInViewport();
    expect(await lines(description)).toBe(1);
  });
}

test("on a phone the access history shows what was done and how it ended", async ({ page }) => {
  await page.setViewportSize(PHONE);
  await fakeApi(page, handle);
  await page.goto("/system/audit/");
  for (const text of ["로그인 실패", "PUT /settings"]) {
    const shown = page.getByRole("main").getByText(text, { exact: true });
    await expect(shown).toBeInViewport({ ratio: 1 });
    expect(await lines(shown)).toBe(1);
  }
});

test("on a phone short labels stay on one line", async ({ page }) => {
  await page.setViewportSize(PHONE);
  await fakeApi(page, handle);
  await page.goto("/function/traffic/");
  expect(await lines(page.getByText("녹화 중", { exact: true }))).toBe(1);
  expect(await lines(page.getByText("총 1건", { exact: true }))).toBe(1);
  await page.goto("/function/sync/");
  expect(await lines(page.getByText("0개 선택됨", { exact: true }))).toBe(1);
  // Wide enough to see what is typed into it.
  expect((await page.getByPlaceholder("프로젝트 이름 검색").boundingBox())?.width).toBeGreaterThan(200);
});

for (const [device, viewport] of [
  ["a tablet", TABLET],
  ["a laptop", LAPTOP],
] as const) {
  test(`on ${device} the buttons of an MCP server stay on its card`, async ({ page }) => {
    await page.setViewportSize(viewport);
    await fakeApi(page, handle);
    await page.goto("/system/mcp/");
    const remove = page.getByRole("button", { name: "삭제" }).first();
    await expect(remove).toBeVisible();
    const card = remove.locator("xpath=ancestor::*[@data-slot='card'][1]");
    const [button, box] = [await remove.boundingBox(), await card.boundingBox()];
    if (!button || !box) throw new Error("not shown");
    expect(button.x + button.width).toBeLessThan(box.x + box.width);
  });
}

test("the number of rows on a page is shown whole", async ({ page }) => {
  await fakeApi(page, handle);
  await page.goto("/function/llm-records/");
  const value = page.getByRole("combobox").filter({ hasText: "건/페이지" }).locator("[data-slot=select-value]");
  await expect(value).toBeVisible();
  expect(await value.evaluate((element) => element.scrollWidth - element.clientWidth)).toBeLessThanOrEqual(0);
});
