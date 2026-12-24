import { expect, type Page } from "@playwright/test";

import type { Task } from "../src/lib/types";
import { type ApiHandler, fakeApi, test } from "./fake-api";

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
