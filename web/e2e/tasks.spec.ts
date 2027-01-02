import { expect, type Page } from "@playwright/test";

import type { Task, TaskAccount, TaskAccountInput, TaskArchive } from "../src/lib/types";
import { AA, AA_LARGE, AA_MARK, dimTexts, focusMarkContrast, LOOKS, textContrast, wear } from "./contrast";
import { type ApiHandler, fakeApi, test } from "./fake-api";
import { typeThenEnter } from "./ime";
import { under } from "./table";

// The task list: finding a task, pausing and resuming, creating and deleting.

const task = (over: Partial<Task> & Pick<Task, "id" | "status">): Task => ({
  description: `설명 ${over.id}`,
  goal: `목표 ${over.id}`,
  created_at: "2026-12-23T00:00:00Z",
  created_unix: 1_766_448_000,
  ...over,
});

const seed = (): Task[] => [
  task({ id: "12", status: "paused", name: "결제 점검", category_id: 3, category_name: "결제" }),
  task({
    id: "9",
    status: "running",
    name: "로그인 점검",
    in_flight: 2,
    goals_total: 4,
    goals_met: 1,
    findings: { critical: 1, high: 2, medium: 0, low: 0 },
  }),
  task({ id: "3", status: "done", description: "juice-shop 진단" }),
];

async function open(page: Page, tasks: Task[], handle: ApiHandler = () => undefined) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const api = await fakeApi(page, (call) => {
    const reply = handle(call);
    if (reply) return reply;
    if (call.method !== "GET") return undefined;
    if (call.path === "/tasks") return { json: { tasks, active: "" } };
    if (call.path === "/task-categories") {
      return { json: { categories: [{ id: 3, name: "결제", task_count: 1, created_at: "", updated_at: "" }] } };
    }
    if (call.path === "/task-templates") return { json: { templates: [] } };
    if (call.path === "/companies") return { json: [] };
    if (call.path === "/llm/profiles") return { json: { profiles: [] } };
    return undefined;
  });
  await page.goto("/function/tasks/");
  const row = (id: string) =>
    page.getByRole("row").filter({ has: page.getByRole("checkbox", { name: `작업 ${id} 선택` }) });
  const sent = (method: string, path: string) =>
    api.calls.filter((call) => call.method === method && call.path === path).map((call) => call.body);
  return { ...api, errors, row, sent };
}

test("the list shows every task and narrows by text, state and category", async ({ page }) => {
  const { errors, unexpected, row } = await open(page, seed());
  const ids = page.getByRole("row").locator("code");

  await expect(ids).toHaveText(["12", "9", "3"]);
  await expect(row("9")).toContainText("실행 중");
  await expect(row("9")).toContainText("1/4");
  await expect(row("9").getByTitle("심각 / 높음 / 중간 / 낮음")).toHaveText("1/2/0/0");
  await expect(row("9").getByRole("link", { name: "작업 상세 보기" })).toHaveAttribute(
    "href",
    /\/function\/tasks\/detail\/?\?id=9$/,
  );

  const search = page.getByPlaceholder("설명 / 목표 / ID 검색");
  await search.fill("juice");
  await expect(ids).toHaveText(["3"]);
  await expect(page.getByText("1/3건")).toBeVisible();
  await search.fill("없는 작업");
  await expect(page.getByText("일치하는 작업이 없습니다.")).toBeVisible();
  await page.getByRole("button", { name: "검색어 지우기" }).click();

  const filter = page.getByRole("combobox");
  await filter.filter({ hasText: "전체 분류" }).click();
  await page.getByRole("option", { name: "결제" }).click();
  await expect(ids).toHaveText(["12"]);
  await filter.filter({ hasText: "결제" }).click();
  await page.getByRole("option", { name: "전체 분류" }).click();
  await filter.filter({ hasText: "전체 상태" }).click();
  await page.getByRole("option", { name: "완료" }).click();
  await expect(ids).toHaveText(["3"]);

  // The chosen state is still there after a reload.
  await page.reload();
  await expect(ids).toHaveText(["3"]);

  expect(errors).toEqual([]);
  expect(unexpected).toEqual([]);
});

// The widths of a phone, a tablet, two laptops and a desktop.
for (const width of [390, 768, 1024, 1280, 1536, 1920]) {
  test(`at ${width}px a task shows its name, its numbers and its buttons without scrolling`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const name = "OWASP Juice Shop 모의해킹 (host.docker.internal) 수정 뒤 재비교";
    const tasks = [
      task({
        id: "1284",
        status: "running",
        name,
        description: `OWASP Juice Shop 모의해킹 ${"host.docker.internal ".repeat(6)}`,
        goal: `http://host.docker.internal:3000 ${"의 주요 취약점을 찾는다 ".repeat(6)}`,
        in_flight: 12,
        goals_total: 24,
        goals_met: 11,
        findings: { critical: 12, high: 26, medium: 33, low: 11 },
        tokens: { input_tokens: 1_234_567, cache_read_tokens: 98_765_432, output_tokens: 234_567 } as Task["tokens"],
      }),
      ...seed(),
    ];
    const { row } = await open(page, tasks);
    const shown = row("1284").getByRole("link", { name, exact: true }).first();
    await expect(shown).toBeVisible();
    const cut = await shown.evaluate((e) => [e.scrollWidth - e.clientWidth, e.scrollHeight - e.clientHeight]);
    expect(Math.max(...cut)).toBeLessThanOrEqual(1);
    const table = page.locator("[data-slot=table-container]").first();
    expect(await table.evaluate((e) => e.scrollWidth - e.clientWidth)).toBeLessThanOrEqual(1);
    // Nothing lies over the numbers: what is seen at their right end is their own.
    for (const number of ["11/24", "12/26/33/11"]) {
      const on = await row("1284").evaluate((tr, text) => {
        const walker = document.createTreeWalker(tr, NodeFilter.SHOW_ELEMENT);
        let found: Element | undefined;
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
          if ((node as Element).textContent?.trim().endsWith(text) && (node as Element).getClientRects().length) {
            found = node as Element;
          }
        }
        if (!found) return "missing";
        found.scrollIntoView({ block: "center" });
        const range = document.createRange();
        range.selectNodeContents(found);
        const box = range.getBoundingClientRect();
        const top = document.elementFromPoint(box.right - 2, box.top + box.height / 2);
        return top && (found.contains(top) || top.contains(found)) ? "seen" : "covered";
      }, number);
      expect(on, number).toBe("seen");
    }
    for (const text of ["1.2M", "235k", "실행 중 워커 12"]) {
      await expect(row("1284").getByText(text).filter({ visible: true }).first(), text).toBeVisible();
    }
    const buttons = await row("1284").getByRole("button").or(row("1284").getByRole("checkbox")).all();
    expect(buttons.length).toBeGreaterThanOrEqual(5);
    for (const button of buttons) {
      const box = await button.boundingBox();
      expect((box?.x ?? 0) + (box?.width ?? 9999)).toBeLessThanOrEqual(width);
    }
    // Each value is under the head that names it, seen or not.
    const cells: [RegExp, string | RegExp][] = [
      [/^이름/, name],
      [/^상태/, "실행 중"],
      [/^목표/, "11/24"],
      [/^취약점/, "12/26/33/11"],
      [/^실행 시간/, /\d+[dhms]/],
    ];
    for (const [head, text] of cells)
      await expect(await under(table, row("1284"), head), `${head}`).toContainText(text);
    await expect(await under(table, row("9"), /^상태/)).toContainText("실행 중");
    await expect(await under(table, row("9"), /^실행 시간/)).toContainText(/\d+[dhms]/);
  });
}

for (const width of [390, 1024, 1280, 1440, 1536]) {
  test(`at ${width}px the list of tasks can be sorted by everything it can be sorted by`, async ({ page }) => {
    await page.setViewportSize({ width, height: 844 });
    const tasks = seed();
    tasks.forEach((each, i) => {
      each.created_unix = 1_766_400_000 + [2, 3, 1][i] * 3600;
    });
    await open(page, tasks);
    const ids = page.getByRole("row").locator("code");
    await expect(ids).toHaveText(["12", "9", "3"]);
    await page.getByRole("button", { name: /^ID/ }).click();
    await expect(ids).toHaveText(["3", "9", "12"]);
    for (const name of [/^상태/, /^생성/, /^실행 시간/]) {
      const sort = page.getByRole("button", { name }).filter({ visible: true });
      await expect(sort).toHaveCount(1);
      await expect(sort).toBeInViewport({ ratio: 1 });
    }
    const byTime = tasks.toSorted((a, b) => (b.created_unix ?? 0) - (a.created_unix ?? 0)).map((each) => each.id);
    const created = page.getByRole("button", { name: /^생성/ }).filter({ visible: true });
    await created.click();
    await expect(ids).toHaveText(byTime);
    await created.click();
    await expect(ids).toHaveText(byTime.toReversed());
  });
}

test("on a laptop the button for a new task stands in the line of the others", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await open(page, seed());
  const middle = async (name: string) => {
    const box = await page.getByRole("button", { name }).boundingBox();
    return (box?.y ?? 0) + (box?.height ?? 0) / 2;
  };
  expect(Math.abs((await middle("새 작업")) - (await middle("분류 관리")))).toBeLessThan(4);
});

test("tasks are paused and resumed, one by one and together", async ({ page }) => {
  const tasks = seed();
  const set = (id: string, status: Task["status"]) => {
    const found = tasks.find((t) => t.id === id);
    if (found) found.status = status;
  };
  const { row, sent } = await open(page, tasks, (call) => {
    if (call.method !== "POST") return undefined;
    if (call.path === "/tasks/9/control") {
      set("9", "paused");
      return { json: { id: "9", paused: true, queued: false, status: "paused" } };
    }
    if (call.path === "/tasks/12/control") return { status: 409, json: { error: "이미 끝난 작업입니다" } };
    if (call.path === "/tasks/control/batch") {
      set("9", "running");
      return {
        json: {
          items: [
            { id: "9", ok: true, status: "running" },
            { id: "12", ok: false, error: "LLM 설정이 없습니다" },
          ],
        },
      };
    }
    return undefined;
  });

  await row("9").getByRole("button", { name: "작업 일시정지" }).click();
  await expect(page.getByText("작업 #9을(를) 일시정지했습니다")).toBeVisible();
  await expect(row("9")).toContainText("일시정지");
  await expect(row("9").getByRole("button", { name: "작업 재개" })).toBeEnabled();
  expect(sent("POST", "/tasks/9/control")).toEqual([{ action: "pause" }]);

  // A refusal shows the server's reason and leaves the task as it was.
  await row("12").getByRole("button", { name: "작업 재개" }).click();
  await expect(page.getByText("재개 실패: 이미 끝난 작업입니다")).toBeVisible();
  await expect(row("12")).toContainText("일시정지");
  // A finished task can be neither paused nor resumed.
  await expect(row("3").getByTitle("이 상태에서는 일시정지하거나 재개할 수 없습니다")).toBeDisabled();

  await page.getByRole("checkbox", { name: "이 페이지 작업 전체 선택" }).click();
  await expect(page.getByText("3건 선택됨")).toBeVisible();
  await page.getByRole("button", { name: "재개 2", exact: true }).click();
  await expect(page.getByText("작업 1건을 재개했습니다")).toBeVisible();
  await expect(page.getByText("작업 1건 처리 실패: #12 (LLM 설정이 없습니다)")).toBeVisible();
  await expect(row("9")).toContainText("실행 중");
  const [batch] = sent("POST", "/tasks/control/batch") as { task_ids: string[]; action: string }[];
  expect(batch.action).toBe("resume");
  expect([...batch.task_ids].sort()).toEqual(["12", "9"]);
});

test("a task is created from a description and a goal", async ({ page }) => {
  const tasks: Task[] = [];
  const refusals = ["대상 주소가 차단되어 있습니다"];
  const { errors, unexpected, row, sent } = await open(page, tasks, (call) => {
    if (call.method !== "POST" || call.path !== "/tasks") return undefined;
    const refusal = refusals.shift();
    if (refusal) return { status: 400, json: { error: refusal } };
    const created = task({ id: "13", status: "queued", name: "새 진단", description: "http://shop.test 진단" });
    tasks.push(created);
    return { status: 201, json: created };
  });
  await expect(page.getByText("작업이 없습니다. 오른쪽 위 「새 작업」을 눌러 시작하세요.")).toBeVisible();

  await page.getByRole("button", { name: "새 작업" }).click();
  const sheet = page.getByRole("dialog", { name: "새 작업" });
  const create = sheet.getByRole("button", { name: "생성", exact: true });
  await sheet.getByLabel("이름(선택)").fill("새 진단");
  await create.click();
  await expect(page.getByText("설명과 목표를 입력하세요")).toBeVisible();
  expect(sent("POST", "/tasks")).toEqual([]);

  await sheet.getByLabel("설명", { exact: true }).fill("  http://shop.test 진단  ");
  await sheet.getByLabel("목표", { exact: true }).fill("관리자 화면 접근");
  await sheet.getByRole("button", { name: /고급 설정/ }).click();
  await sheet.getByLabel("작업 타임아웃(분, 선택)").fill("30");

  // A refusal keeps what was typed.
  await create.click();
  await expect(page.getByText("생성 실패: 대상 주소가 차단되어 있습니다")).toBeVisible();
  await expect(sheet.getByLabel("목표", { exact: true })).toHaveValue("관리자 화면 접근");

  await create.click();
  await expect(page.getByText("작업을 만들었습니다")).toBeVisible();
  await expect(sheet).toHaveCount(0);
  await expect(row("13")).toContainText("대기 중");
  expect(sent("POST", "/tasks").at(-1)).toMatchObject({
    name: "새 진단",
    description: "http://shop.test 진단",
    goal: "관리자 화면 접근",
    timeout_seconds: 1800,
    plan_heartbeat_seconds: 600,
    coverage_enabled: true,
    cover_tests: true,
    llm_profile_ids: [],
    intercept_rules: [],
  });
  expect(errors).toEqual([]);
  expect(unexpected).toEqual([]);
});

test("deleting asks first and removes related data only when told to", async ({ page }) => {
  const tasks = seed();
  const { row, sent } = await open(page, tasks, (call) => {
    if (call.method !== "DELETE" || call.path !== "/tasks/3") return undefined;
    tasks.splice(2, 1);
    return {
      json: {
        deleted: "3",
        assets_deleted: 0,
        assets_detached: 0,
        traffic_deleted: 0,
        files_deleted: true,
        findings_deleted: 0,
        llm_records_deleted: 0,
      },
    };
  });
  const dialog = page.getByRole("alertdialog", { name: "작업 #3을(를) 삭제할까요?" });

  await row("3").getByRole("button", { name: "작업 삭제" }).click();
  await dialog.getByLabel("전체 삭제").click();
  await dialog.getByRole("button", { name: "취소" }).click();
  await expect(dialog).toHaveCount(0);
  expect(sent("DELETE", "/tasks/3")).toEqual([]);

  // Opened again, nothing is selected.
  await row("3").getByRole("button", { name: "작업 삭제" }).click();
  await expect(dialog.getByRole("checkbox", { checked: true })).toHaveCount(0);
  await dialog.getByLabel("작업 파일").click();
  await dialog.getByRole("button", { name: "삭제", exact: true }).click();
  await expect(page.getByText("작업을 삭제했습니다 (작업 파일 삭제)")).toBeVisible();
  await expect(row("3")).toHaveCount(0);
  expect(sent("DELETE", "/tasks/3")).toEqual([
    {
      delete_assets: false,
      delete_traffic: false,
      delete_files: true,
      delete_findings: false,
      delete_llm_records: false,
    },
  ]);
});

test("a new task takes the accounts it signs in with", async ({ page }) => {
  const { errors, unexpected, sent } = await open(page, [], (call) =>
    call.method === "POST" && call.path === "/tasks"
      ? { status: 201, json: task({ id: "13", status: "queued" }) }
      : undefined,
  );
  await page.getByRole("button", { name: "새 작업" }).click();
  const sheet = page.getByRole("dialog", { name: "새 작업" });
  await sheet.getByLabel("설명", { exact: true }).fill("http://shop.test 진단");
  await sheet.getByLabel("목표", { exact: true }).fill("권한 시험");

  const form = page.getByRole("dialog", { name: /시험 계정 (추가|수정)/ });
  const add = async (label: string, username: string, password: string) => {
    await sheet.getByRole("button", { name: "계정 추가" }).click();
    await expect(form.getByRole("button", { name: "저장" })).toBeDisabled();
    await form.getByLabel("이름", { exact: true }).fill(label);
    await form.getByLabel("아이디").fill(username);
    await form.getByLabel("비밀번호", { exact: true }).fill(password);
    await form.getByRole("button", { name: "저장" }).click();
    await expect(form).toHaveCount(0);
  };
  await add("사용자 A", "alice", " pw a ");
  await add("사용자 B", "bob", "pw b");
  await add("관리자", "root", "pw c");
  await sheet.getByRole("button", { name: "관리자 삭제" }).click();

  // Edited, an account keeps the password that is not written again.
  await sheet.getByRole("button", { name: "사용자 A 수정" }).click();
  await expect(form.getByLabel("비밀번호", { exact: true })).toHaveValue("");
  await form.getByLabel("로그인 주소(선택)").fill("http://shop.test/login");
  await form.getByRole("button", { name: "저장" }).click();
  await expect(sheet.getByRole("list", { name: "시험 계정" }).getByRole("listitem")).toHaveCount(2);
  await expect(sheet).not.toContainText("pw a");

  await sheet.getByRole("button", { name: "생성", exact: true }).click();
  await expect(page.getByText("작업을 만들었습니다")).toBeVisible();
  expect((sent("POST", "/tasks")[0] as { accounts: TaskAccountInput[] }).accounts).toEqual([
    { label: "사용자 A", username: "alice", login_url: "http://shop.test/login", note: "", password: " pw a " },
    { label: "사용자 B", username: "bob", login_url: "", note: "", password: "pw b" },
  ]);

  // The next task starts without them.
  await page.getByRole("button", { name: "새 작업" }).click();
  await expect(sheet.getByRole("list", { name: "시험 계정" })).toHaveCount(0);
  expect(errors).toEqual([]);
  expect(unexpected).toEqual([]);
});

test("the accounts of a task are added, changed and deleted without showing a secret", async ({ page }) => {
  const saved = (id: number, over: Partial<TaskAccount>): TaskAccount => ({
    id,
    label: "",
    login_url: "",
    username: "",
    note: "",
    has_password: true,
    has_totp: false,
    unreadable: false,
    password_unhidden: false,
    created_at: "",
    updated_at: "",
    ...over,
  });
  let accounts = [
    saved(4, { label: "사용자 A", username: "alice", has_totp: true, password_unhidden: true }),
    saved(5, { label: "옛 계정", username: "old", unreadable: true }),
  ];
  const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
  const { calls } = await fakeApi(page, (call) => {
    if (call.path === "/tasks/7/accounts" && call.method === "GET") return { json: { accounts } };
    if (call.path === "/tasks/7/accounts") {
      const input = call.body as TaskAccountInput;
      if (input.totp === "123456") return { status: 400, json: { error: "2단계 인증 키가 아닙니다" } };
      accounts = [...accounts, saved(6, { label: input.label, username: input.username, has_totp: true })];
      return { status: 201, json: accounts[2] };
    }
    if (call.path === "/tasks/7/accounts/4") return { json: accounts[0] };
    if (call.path === "/tasks/7/accounts/5") {
      accounts = accounts.filter((a) => a.id !== 5);
      return { json: { ok: true } };
    }
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    return undefined;
  });
  const bodies = (method: string, path: string) =>
    calls.filter((call) => call.method === method && call.path === path).map((call) => call.body);
  await page.goto("/function/tasks/detail/?id=7&tab=overview");

  const list = page.getByRole("list", { name: "시험 계정" });
  await expect(list.getByRole("listitem").filter({ hasText: "사용자 A" })).toContainText("일회용 코드");
  await expect(list.getByRole("listitem").filter({ hasText: "옛 계정" })).toContainText("다시 입력 필요");
  // A password that cannot be masked says so, saved or being typed.
  await expect(list.getByText("가리지 못합니다")).toHaveCount(1);
  await expect(list.getByRole("listitem").filter({ hasText: "사용자 A" })).toContainText("가리지 못합니다");

  const form = page.getByRole("dialog");
  await page.getByRole("button", { name: "계정 추가" }).click();
  await form.getByLabel("이름", { exact: true }).fill("관리자");
  await form.getByLabel("아이디").fill("root");
  await expect(form.getByText("가리지 못합니다")).toHaveCount(0);
  await form.getByLabel("비밀번호", { exact: true }).fill("longer-1");
  await expect(form.getByText("가리지 못합니다")).toHaveCount(0);
  await form.getByLabel("비밀번호", { exact: true }).fill("pw");
  await expect(form.getByText("가리지 못합니다")).toBeVisible();
  await form.getByLabel("2단계 인증 키", { exact: true }).fill("123456");
  await form.getByRole("button", { name: "저장" }).click();
  // A refusal keeps what was typed.
  await expect(form.getByRole("alert")).toHaveText("2단계 인증 키가 아닙니다");
  await expect(form.getByLabel("비밀번호", { exact: true })).toHaveValue("pw");
  await form.getByLabel("2단계 인증 키", { exact: true }).fill("GEZDGNBVGY3TQOJQ");
  await form.getByRole("button", { name: "저장" }).click();
  await expect(list.getByRole("listitem").filter({ hasText: "관리자" })).toBeVisible();

  // The password is left out, so it stays; the key is cleared.
  await page.getByRole("button", { name: "사용자 A 수정" }).click();
  await form.getByLabel("저장된 2단계 인증 키 지우기").click();
  await form.getByRole("button", { name: "저장" }).click();
  await expect(form).toHaveCount(0);
  expect(bodies("PATCH", "/tasks/7/accounts/4")).toEqual([
    { label: "사용자 A", username: "alice", login_url: "", note: "", totp: "" },
  ]);

  await page.getByRole("button", { name: "옛 계정 삭제" }).click();
  const confirm = page.getByRole("alertdialog");
  await confirm.getByRole("button", { name: "취소" }).click();
  expect(bodies("DELETE", "/tasks/7/accounts/5")).toHaveLength(0);
  await page.getByRole("button", { name: "옛 계정 삭제" }).click();
  await confirm.getByRole("button", { name: "삭제", exact: true }).click();
  await expect(list.getByRole("listitem")).toHaveCount(2);
});

test("the kind of a new rule for the agents is a named choice", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
  await fakeApi(page, (call) => {
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=overview");

  // A screen reader says what the choice is for, not only "금지".
  const kind = page.getByRole("combobox", { name: "제약 종류" });
  await expect(kind).toHaveValue("deny");
  await kind.selectOption("allow");
  await expect(kind).toHaveValue("allow");
});

test("a rule of a task that the network cannot apply says so", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
  const rule = { enabled: true, action: "block", kind: "fuzzy_ip", note: "", builtin: false };
  const rules = [
    { ...rule, id: 1, pattern: "203.0.113." },
    { ...rule, id: 2, pattern: ".5.9", text_only: true },
  ];
  await fakeApi(page, (call) => {
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    if (call.path === "/tasks/7/intercept-rules") return { json: { rules } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=overview");
  await expect(page.getByText("203.0.113.", { exact: true })).toBeVisible();
  await expect(page.getByText("네트워크 차단에는 적용되지 않습니다")).toHaveCount(1);
});

test("a task opens again on the tab it was left on", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
  await fakeApi(page, (call) => {
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    return undefined;
  });
  await page.goto("/function/tasks/");
  await page.getByRole("link", { name: "진단", exact: true }).first().click();
  await expect(page).toHaveURL(/\/function\/tasks\/detail\/\?id=7/);
  const tab = (name: string) => page.getByRole("tab", { name, exact: true });
  await expect(tab("세션")).toHaveAttribute("aria-selected", "true");

  await tab("취약점").click();
  await expect(tab("취약점")).toHaveAttribute("aria-selected", "true");
  await tab("개요").click();
  await expect(tab("개요")).toHaveAttribute("aria-selected", "true");
  await page.reload();
  await expect(tab("개요")).toHaveAttribute("aria-selected", "true");
  // Leaving the task still takes one step back, however many tabs were opened.
  await page.goBack();
  await expect(page).toHaveURL(/\/function\/tasks\/$/);
});

test("an investigation that stopped is listed by what it was to do", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "paused", paused: true, created_at: "" };
  const intent = (id: string, state: string, payload: string) => ({ id, type: "intent", state, payload, ts: "" });
  const nodes = [
    intent("21", "blocked", JSON.stringify({ tests: ["injection"], summary: "검색 입력에 SQL 삽입을 시험한다" })),
    intent("22", "exhausted", JSON.stringify({ tests: [], summary: "관리자 화면의 권한 검사를 시험한다" })),
    intent("23", "exhausted", "옛 형식의 조사 방향"),
    intent("24", "running", JSON.stringify({ tests: [], summary: "로그인 시도 제한을 시험한다" })),
  ];
  await fakeApi(page, (call) => {
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    if (call.path === "/exploration/intents") return { json: nodes };
    if (call.path === "/exploration/findings") return { json: [] };
    if (call.path === "/stats") return { json: {} };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=overview");
  const summaries = [
    "검색 입력에 SQL 삽입을 시험한다",
    "관리자 화면의 권한 검사를 시험한다",
    "옛 형식의 조사 방향",
    "로그인 시도 제한을 시험한다",
  ];
  for (const text of summaries) await expect(page.getByText(text, { exact: true })).toBeVisible();
  await expect(page.getByText('"tests"')).toHaveCount(0);
});

test("a worker of a task says in words how it ended", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
  const intent = (id: string, state: string, summary: string) => ({
    id,
    type: "intent",
    state,
    payload: JSON.stringify({ tests: [], summary }),
    ts: "2026-12-23T00:00:00Z",
  });
  const nodes = [
    intent("21", "blocked", "검색 입력을 시험한다"),
    intent("22", "exhausted", "관리자 화면을 시험한다"),
    intent("23", "open", "로그인을 시험한다"),
  ];
  await fakeApi(page, (call) => {
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    if (call.path === "/exploration/intents") return { json: { items: nodes, has_more: false } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7");
  const worker = (title: string) => page.getByRole("button", { name: new RegExp(title) });
  await expect(worker("검색 입력을 시험한다")).toHaveAccessibleName(/실행 오류/);
  await expect(worker("관리자 화면을 시험한다")).toHaveAccessibleName(/예산 소진/);
  await expect(worker("로그인을 시험한다")).toHaveAccessibleName(/대기 중/);

  // Once it is open, the state is there to read.
  await worker("관리자 화면을 시험한다").click();
  await expect(page.getByText("예산 소진", { exact: true }).last()).toBeVisible();
});

test("goals, limits and rules of a task are deleted only after asking", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
  const rule = { id: 3, enabled: true, action: "block", kind: "fuzzy_domain", pattern: ".internal", note: "" };
  const { calls } = await fakeApi(page, (call) => {
    if (call.method === "DELETE") return { json: {} };
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    if (call.path === "/tasks/7/goals")
      return { json: { goals: [{ id: 1, text: "관리자 화면 접근", state: "open" }] } };
    if (call.path === "/tasks/7/constraints") {
      return { json: { constraints: [{ id: 2, text: "운영 서버를 시험하지 않는다", kind: "deny" }] } };
    }
    if (call.path === "/tasks/7/intercept-rules") return { json: { rules: [rule] } };
    if (call.path === "/tasks/7/scope") {
      return {
        json: { scope: [{ id: 5, task_id: 7, kind: "subdomain", domain: "shop.example.test", source: "agent" }] },
      };
    }
    return undefined;
  });
  const deleted = () => calls.filter((call) => call.method === "DELETE").map((call) => call.path);
  const asked: string[] = [];
  let answer = false;
  page.on("dialog", (dialog) => {
    asked.push(dialog.message());
    return answer ? dialog.accept() : dialog.dismiss();
  });
  await page.goto("/function/tasks/detail/?id=7&tab=overview");
  const rows = ["관리자 화면 접근", "운영 서버를 시험하지 않는다", ".internal", "shop.example.test"];
  const remove = (text: string) =>
    page
      .getByText(text, { exact: true })
      .locator("xpath=ancestor::div[.//button][1]")
      .getByRole("button", { name: "삭제", exact: true })
      .click();

  for (const text of rows) await remove(text);
  expect(deleted()).toEqual([]);
  for (const text of rows) await expect(page.getByText(text, { exact: true })).toBeVisible();
  expect(asked.length).toBe(4);
  rows.forEach((text, i) => {
    expect(asked[i]).toContain(text);
  });

  answer = true;
  for (const text of rows) await remove(text);
  await expect
    .poll(deleted)
    .toEqual(["/tasks/7/goals/1", "/tasks/7/constraints/2", "/tasks/7/intercept-rules/3", "/tasks/7/scope/5"]);
});

// Requests go out to the target again. That is more than adding a line.
test("a goal sets a task that has stopped going again only after asking", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
  const { calls } = await fakeApi(page, (call) => {
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    if (call.path === "/tasks/7/goals") {
      return { json: { goals: [{ id: 1, text: "관리자 화면 접근", state: "met" }] } };
    }
    return undefined;
  });
  const saved = () =>
    calls
      .filter((call) => call.method !== "GET" && call.path.startsWith("/tasks/7/goals"))
      .map((call) => (call.body as { text: string }).text);
  const asked: string[] = [];
  let answer = false;
  page.on("dialog", (dialog) => {
    asked.push(dialog.message());
    return answer ? dialog.accept() : dialog.dismiss();
  });
  const add = page.getByPlaceholder(/목표 추가, 예/);
  const change = page.getByLabel("목표 내용");
  for (const [status, paused] of [
    ["done", false],
    ["timeout", false],
    ["running", true],
    ["running", false],
  ] as const) {
    const stopped = status !== "running" || paused;
    Object.assign(detail, { status, paused });
    calls.length = 0;
    asked.length = 0;
    await page.goto("/function/tasks/detail/?id=7&tab=overview");
    await add.fill("결제 조작");
    if (stopped) {
      answer = false;
      await add.press("Enter");
      await expect.poll(() => asked.length).toBe(1);
      expect(asked[0]).toContain("다시 진행");
      await expect(add).toHaveValue("결제 조작");
      expect(saved()).toEqual([]);
    }
    answer = true;
    await add.press("Enter");
    await expect.poll(saved).toEqual(["결제 조작"]);
    await page
      .getByText("관리자 화면 접근", { exact: true })
      .locator("xpath=ancestor::div[.//button][1]")
      .getByRole("button", { name: "수정", exact: true })
      .click();
    await change.fill("관리자 화면 조작");
    await change.press("Enter");
    await expect.poll(saved).toEqual(["결제 조작", "관리자 화면 조작"]);
    expect(asked.length).toBe(stopped ? 3 : 0);
  }
});

test("Enter that finishes a Korean letter adds a goal or a limit once", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "running", paused: false, created_at: "" };
  const { calls } = await fakeApi(page, (call) => {
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    if (call.path === "/tasks/7/goals") return { json: { goals: [] } };
    if (call.path === "/tasks/7/constraints") return { json: { constraints: [] } };
    return undefined;
  });
  const added = () =>
    calls.filter((call) => call.method === "POST").map((call) => [call.path, (call.body as { text: string }).text]);
  await page.goto("/function/tasks/detail/?id=7&tab=overview");
  await page.getByPlaceholder(/목표 추가, 예/).click();
  await typeThenEnter(page, "관리자 화면 접근");
  await expect.poll(added).toEqual([["/tasks/7/goals", "관리자 화면 접근"]]);
  await page.getByPlaceholder(/동작 제약 한 건/).click();
  await typeThenEnter(page, "운영 서버 제외");
  await expect.poll(() => added().length).toBe(2);
  await page.waitForTimeout(300); // a second one would follow at once
  expect(added().slice(1)).toEqual([["/tasks/7/constraints", "운영 서버 제외"]]);
});

test("the scope that the agents find shows on the open overview", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "running", paused: false, created_at: "" };
  const scope: unknown[] = [];
  await fakeApi(page, (call) => {
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    if (call.path === "/tasks/7/scope") return { json: { scope } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=overview");
  await expect(page.getByText("테스트 범위가 없습니다")).toBeVisible();
  scope.push({ id: 9, task_id: 7, kind: "subdomain", domain: "a.example.test", source: "agent" });
  await expect(page.getByText("a.example.test", { exact: true })).toBeVisible();
});

test("a rule of a task that could not be switched on says so and stays off", async ({ page }) => {
  const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
  const rule = { id: 3, enabled: false, action: "block", kind: "fuzzy_domain", pattern: ".internal", note: "" };
  let down = false;
  await fakeApi(page, (call) => {
    if (down && call.path.startsWith("/tasks/7/intercept-rules"))
      return { status: 500, json: { error: "no database" } };
    if (call.path === "/tasks") return { json: { tasks: [detail] } };
    if (call.path === "/tasks/7") return { json: detail };
    if (call.path === "/tasks/7/intercept-rules") return { json: { rules: [rule] } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=overview");
  const enabled = page.getByRole("switch", { name: "규칙 사용" });
  await expect(enabled).not.toBeChecked();
  down = true;
  await enabled.click();
  await expect(page.getByText(/처리하지 못했습니다: .*no database/)).toBeVisible();
  await expect(enabled).not.toBeChecked();
});

test("the account picture at the top right shows the initial of who is signed in", async ({ page }) => {
  await open(page, seed());

  // The tests sign in as "e2e"; the sidebar's account entry names the same user.
  await expect(page.getByRole("button", { name: /e2e/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "계정 메뉴" })).toHaveText("E");
});

for (const key of ["Space", "ArrowDown"]) {
  test(`the account menu at the top right opens with ${key} too`, async ({ page }) => {
    await open(page, seed());

    const account = page.getByRole("button", { name: "계정 메뉴" });
    await account.focus();
    await expect(account).toBeFocused();
    await page.keyboard.press(key);
    await expect(page.getByRole("menuitem", { name: "비밀번호 변경" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(account).toBeFocused();
  });
}

test("the account menu at the top right opens from the keyboard", async ({ page }) => {
  await open(page, seed());

  // Tab moves on from the theme button to the account picture, and Enter opens its menu.
  await page.getByRole("button", { name: /현재 테마/ }).focus();
  await page.keyboard.press("Tab");
  const account = page.getByRole("button", { name: "계정 메뉴" });
  await expect(account).toBeFocused();
  await page.keyboard.press("Enter");
  // The menu opens with the focus on its first entry, so the arrows go on from there.
  await expect(page.getByRole("menuitem").first()).toBeFocused();
  await expect(page.getByRole("menuitem", { name: "비밀번호 변경" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menu")).toHaveCount(0);
  await expect(account).toBeFocused();
});

for (const theme of ["light", "dark"] as const) {
  test(`in the ${theme} theme the finding counts of a ticked task are readable`, async ({ page, context, baseURL }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    const { row } = await open(page, seed());

    await row("9").getByRole("checkbox", { name: "작업 9 선택" }).click();
    await expect(row("9")).toHaveAttribute("data-state", "selected");
    // A ticked row is filled more than one the pointer is on, and its fill fades in.
    await page.mouse.move(0, 0);
    await row("9").evaluate((el) => Promise.all(el.getAnimations().map((fade) => fade.finished)));

    const counts = row("9").getByTitle("심각 / 높음 / 중간 / 낮음");
    expect(await textContrast(counts.getByText("1", { exact: true })), "critical").toBeGreaterThanOrEqual(AA);
    expect(await textContrast(counts.getByText("2", { exact: true })), "high").toBeGreaterThanOrEqual(AA);
  });

  test(`in the ${theme} theme the button that deletes a task stays readable under the pointer`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    const { row } = await open(page, seed());

    await row("3").getByRole("button", { name: "작업 삭제" }).click();
    const confirm = page.getByRole("alertdialog").getByRole("button", { name: "삭제", exact: true });
    await expect(confirm).toBeVisible();
    expect(await textContrast(confirm), "at rest").toBeGreaterThanOrEqual(AA);

    // Its fill deepens under the pointer, and fades to that.
    await confirm.hover();
    await confirm.evaluate((el) => Promise.all(el.getAnimations().map((fade) => fade.finished)));
    expect(await textContrast(confirm), "under the pointer").toBeGreaterThanOrEqual(AA);
  });

  test(`in the ${theme} theme the search box of the task list shows where the keyboard is`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await open(page, seed());

    const search = page.getByPlaceholder("설명 / 목표 / ID 검색");
    await search.focus();
    expect(await focusMarkContrast(search)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme the button that deletes a task shows where the keyboard is`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    const { row } = await open(page, seed());

    await row("3").getByRole("button", { name: "작업 삭제" }).click();
    const dialog = page.getByRole("alertdialog");
    // The dialog opens on "취소", and the button that deletes comes next.
    await expect(dialog.getByRole("button", { name: "취소" })).toBeFocused();
    await page.keyboard.press("Tab");
    const confirm = dialog.getByRole("button", { name: "삭제", exact: true });
    await expect(confirm).toBeFocused();
    expect(await focusMarkContrast(confirm)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme the list under the tabs shows where the keyboard is`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await open(page, seed());

    // Tab leaves the row of tabs for the panel beneath it, which takes the focus itself.
    await page.getByRole("tab", { name: "현재 작업" }).focus();
    await page.keyboard.press("Tab");
    const panel = page.getByRole("tabpanel");
    await expect(panel).toBeFocused();
    expect(await focusMarkContrast(panel)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme a button with an outline shows where the keyboard is`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await open(page, seed());

    // Leave it and come back with the keyboard: only then does a control show its mark.
    const categories = page.getByRole("button", { name: "분류 관리" });
    await categories.focus();
    await page.keyboard.press("Shift+Tab");
    await page.keyboard.press("Tab");
    await expect(categories).toBeFocused();
    expect(await focusMarkContrast(categories)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme the account picture at the top right shows where the keyboard is`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await open(page, seed());

    // Tab moves on from the theme button to the picture.
    await page.getByRole("button", { name: /현재 테마/ }).focus();
    await page.keyboard.press("Tab");
    const account = page.getByRole("button", { name: "계정 메뉴" });
    await expect(account).toBeFocused();
    expect(await focusMarkContrast(account)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme the account menu shows which entry the keyboard is on`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    await open(page, seed());

    // Opened from the keyboard, the menu puts the focus on its first entry; the arrow moves it on.
    await page.getByRole("button", { name: /e2e/ }).focus();
    await page.keyboard.press("Enter");
    const entry = page.getByRole("menuitem").and(page.locator(":focus"));
    await expect(entry).toHaveCount(1);
    const first = (await entry.textContent()) ?? "";
    await page.keyboard.press("ArrowDown");
    await expect(entry).not.toHaveText(first);
    expect(await focusMarkContrast(entry)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme the search list shows which page the keyboard is on`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    const { row } = await open(page, seed());
    await expect(row("12")).toBeVisible(); // the screen listens for the shortcut only once it is up

    // The focus stays in the search box; the list names the entry the arrows are on.
    await page.keyboard.press("Control+j");
    const search = page.getByRole("dialog");
    await expect(search.getByRole("combobox")).toBeFocused();
    const entry = search.getByRole("option", { selected: true });
    await expect(entry).toHaveCount(1);
    const first = (await entry.textContent()) ?? "";
    await page.keyboard.press("ArrowDown");
    await expect(entry).not.toHaveText(first);
    expect(await focusMarkContrast(entry)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme the list of LLM settings shows which one the keyboard is on`, async ({
    page,
    context,
    baseURL,
  }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    const profiles = [1, 2, 3].map((id) => ({
      id,
      name: `설정 ${id}`,
      provider: "anthropic",
      model: "m",
      is_default: id === 1,
      enabled: true,
    }));
    await open(page, seed(), (call) =>
      call.method === "GET" && call.path === "/llm/profiles" ? { json: { profiles } } : undefined,
    );

    await page.getByRole("button", { name: "새 작업" }).click();
    await page.getByPlaceholder("LLM 설정을 검색해 추가").click();
    await page.keyboard.press("ArrowDown");
    const entry = page.getByRole("option").and(page.locator("[data-highlighted]"));
    await expect(entry).toHaveCount(1);
    expect(await focusMarkContrast(entry)).toBeGreaterThanOrEqual(AA_MARK);
  });

  test(`in the ${theme} theme the warning sign on a task's overview stands out`, async ({ page, context, baseURL }) => {
    await context.addCookies([{ name: "theme_mode", value: theme, url: baseURL }]);
    const detail = { id: "7", name: "진단", description: "진단", status: "done", paused: false, created_at: "" };
    await fakeApi(page, (call) => {
      if (call.path === "/tasks") return { json: { tasks: [detail] } };
      if (call.path === "/tasks/7") return { json: detail };
      return undefined;
    });
    await page.goto("/function/tasks/detail/?id=7&tab=overview");

    const sign = page.locator("[data-slot=card-title]").filter({ hasText: "주의 필요" }).locator("svg");
    await expect(sign).toBeVisible();
    expect(await textContrast(sign), "the sign").toBeGreaterThanOrEqual(AA_LARGE);
  });
}

// The colour presets of the layout settings bring a focus colour of their own.
for (const preset of ["soft-pop", "brutalist", "tangerine"]) {
  for (const theme of ["light", "dark"] as const) {
    test(`with the ${preset} colours in the ${theme} theme the keyboard's place shows`, async ({
      page,
      context,
      baseURL,
    }) => {
      await context.addCookies([
        { name: "theme_mode", value: theme, url: baseURL },
        { name: "theme_preset", value: preset, url: baseURL },
      ]);
      await open(page, seed());
      await expect(page.locator("html")).toHaveAttribute("data-theme-preset", preset);

      const search = page.getByPlaceholder("설명 / 목표 / ID 검색");
      await search.focus();
      expect(await focusMarkContrast(search), "the search box").toBeGreaterThanOrEqual(AA_MARK);

      // Leave it and come back with the keyboard: only then does a link show its mark.
      const link = page.getByRole("link", { name: "취약점", exact: true }).first();
      await link.focus();
      await page.keyboard.press("Shift+Tab");
      await page.keyboard.press("Tab");
      await expect(link).toBeFocused();
      expect(await focusMarkContrast(link), "a link in the sidebar").toBeGreaterThanOrEqual(AA_MARK);

      await page.getByRole("button", { name: "계정 메뉴" }).focus();
      await page.keyboard.press("Enter");
      const entry = page.getByRole("menuitem").and(page.locator(":focus"));
      await expect(entry).toHaveCount(1);
      expect(await focusMarkContrast(entry), "an entry of the account menu").toBeGreaterThanOrEqual(AA_MARK);
    });
  }
}

for (const preset of ["default", "soft-pop", "brutalist", "tangerine"]) {
  for (const theme of ["light", "dark"] as const) {
    test(`with the ${preset} colours in the ${theme} theme every icon of the sidebar can be seen`, async ({
      page,
      context,
      baseURL,
    }) => {
      await context.addCookies([
        { name: "theme_mode", value: theme, url: baseURL },
        { name: "theme_preset", value: preset, url: baseURL },
      ]);
      await open(page, seed());
      await expect(page.locator("html")).toHaveAttribute("data-theme-preset", preset);

      const entries = page.locator("[data-slot=sidebar] a:visible").filter({ has: page.locator("svg") });
      await expect(entries.filter({ hasText: "취약점" }).first()).toBeVisible();
      for (const entry of await entries.all()) {
        const name = (await entry.textContent()) ?? "";
        expect.soft(await textContrast(entry.locator("svg").first()), name).toBeGreaterThanOrEqual(AA_LARGE);
      }

      // Under the pointer the entry takes the highlight, and its icon the colour that goes with it.
      const link = page.getByRole("link", { name: "취약점", exact: true }).first();
      await link.hover();
      await expect
        .poll(() => textContrast(link.locator("svg")), { message: "under the pointer" })
        .toBeGreaterThanOrEqual(AA_LARGE);
    });
  }
}

test.describe("the archives", () => {
  const kept = (id: number, state: TaskArchive["state"], task_name: string): TaskArchive => ({
    id,
    task_id: id,
    state,
    task_name,
    phase: "",
    progress: 100,
    format_version: 1,
    original_size: 2048,
    compressed_size: 1024,
    task_description: "",
    task_goal: "",
    original_status: "done",
    source_task_ids: [],
    remaining_timeout_seconds: 0,
    data_counts: {},
    aggregate_stats: {},
    requested_at: "2026-12-23T00:00:00Z",
    created_at: "2026-12-23T00:00:00Z",
    updated_at: "2026-12-23T00:00:00Z",
  });
  const archives = [kept(1, "ready", "끝난 점검"), kept(2, "archive_failed", "보관하지 못한 점검")];
  const handle: ApiHandler = (call) => {
    if (call.path !== "/task-archives") return undefined;
    const items = archives.filter((archive) => archive.state === (call.query.get("state") ?? archive.state));
    return { json: { items, total: items.length, page: 1, size: 20 } };
  };

  test("an archive shows its name, its state and its buttons at every width", async ({ page }) => {
    const name = "OWASP Juice Shop 모의해킹 (host.docker.internal) 수정 뒤 재비교";
    const long = { ...kept(3, "restore_failed", name), category_name: "분기별 정기 점검 대상", error: "x".repeat(90) };
    await open(page, seed(), (call) =>
      call.path === "/task-archives" ? { json: { items: [long], total: 1, page: 1, size: 20 } } : undefined,
    );
    await page.getByRole("tab", { name: "보관됨" }).click();
    const row = page.getByRole("row").filter({ hasText: name });
    for (const width of [390, 768, 1024, 1280, 1536]) {
      await page.setViewportSize({ width, height: 900 });
      const table = page.locator("main [data-slot=table-container]").first();
      await expect
        .poll(() => table.evaluate((e) => e.scrollWidth - e.clientWidth), `${width}px`)
        .toBeLessThanOrEqual(1);
      const shown = row.getByText(name).first();
      expect(await shown.evaluate((e) => e.scrollHeight - e.clientHeight), `${width}px`).toBeLessThanOrEqual(1);
      await expect(row.getByText("분기별 정기 점검 대상").filter({ visible: true })).toHaveCount(1);
      for (const button of await row.getByRole("button").or(row.getByRole("checkbox")).all()) {
        const box = await button.boundingBox();
        expect((box?.x ?? 0) + (box?.width ?? 9999), `${width}px`).toBeLessThanOrEqual(width);
      }
    }
  });

  test("with none of them, what says so stays inside its card", async ({ page }) => {
    await open(page, seed(), (call) =>
      call.path === "/task-archives" ? { json: { items: [], total: 0, page: 1, size: 20 } } : undefined,
    );
    await page.getByRole("tab", { name: "보관됨" }).click();
    for (const width of [390, 1280]) {
      await page.setViewportSize({ width, height: 900 });
      // Both at once: the menu still slides in after the window got wider.
      const room = await page.locator("[data-slot=empty]").evaluate((e) => {
        const box = e.getBoundingClientRect();
        const card = e.closest("[data-slot=card]")?.getBoundingClientRect();
        return card ? [box.left - card.left, card.right - box.right] : [];
      });
      expect(room[1], `${width}px`).toBeCloseTo(room[0], 0);
    }
  });

  const all = (url: URL) => url.pathname === "/api/task-archives" && !url.searchParams.has("state");

  test("an answer for the state of before does not replace the ones now chosen", async ({ page }) => {
    const { promise: waiting, resolve: answer } = Promise.withResolvers<void>();
    await open(page, seed(), handle);
    await page.route(all, async (route) => {
      await waiting;
      await route.fallback();
    });
    await page.getByRole("tab", { name: "보관됨" }).click();
    await page.getByRole("combobox", { name: "처리 상태" }).click();
    await page.getByRole("option", { name: "보관 실패" }).click();
    await expect(page.getByText("보관하지 못한 점검")).toBeVisible();

    const answered = page.waitForResponse((response) => all(new URL(response.url())));
    answer();
    await (await answered).finished();
    await page.waitForTimeout(300);
    // Looked at once: the list is read again every two seconds, which would hide the mistake.
    expect(await page.getByText("끝난 점검", { exact: true }).count()).toBe(0);
  });

  test("are listed even if the server takes longer than the time between two polls", async ({ page }) => {
    await open(page, seed(), handle);
    await page.route(all, async (route) => {
      await new Promise((resolve) => setTimeout(resolve, 3_000));
      await route.fallback();
    });
    await page.getByRole("tab", { name: "보관됨" }).click();
    await expect(page.getByText("끝난 점검", { exact: true })).toBeVisible({ timeout: 8_000 });
  });
});

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme every text of the list and of the account menu is readable`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    await open(page, seed());
    expect(await dimTexts(page), "the list").toEqual([]);

    await page.getByRole("button", { name: "새 작업" }).hover();
    expect(await dimTexts(page), "with the pointer on the main button").toEqual([]);

    await page.getByRole("button", { name: "계정 메뉴" }).click();
    await page.getByRole("menuitem").first().hover();
    expect(await dimTexts(page), "with the pointer on the account").toEqual([]);

    await page.getByRole("menuitem", { name: "로그아웃", exact: true }).hover();
    expect(await dimTexts(page), "with the pointer on the way out").toEqual([]);

    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: /^검색/ }).click();
    await expect(page.getByRole("dialog").getByRole("combobox")).toBeFocused();
    expect(await dimTexts(page), "with the search open").toEqual([]);
  });
}
