import { expect, type Page, test } from "@playwright/test";

import type { AegisOverview } from "../src/lib/defensive-api";
import type { ComparedFinding, TaskComparison } from "../src/lib/types";
import { type ApiCall, fakeApi } from "./fake-api";

// Where the work stands: the next step on the overview, and a diagnosis next to an
// earlier one of the same target.

const overview = (flow: Partial<AegisOverview["flow"]> & { open: number }, sources: number): AegisOverview => ({
  offensive: { tasks: 2, active_tasks: 0, findings: flow.open, assets: 10 },
  defensive: { cases: 0, active_runs: 0, sources, observed_events: 0 },
  closed_loop: { cycles: 0 },
  flow: {
    reproduced: 0,
    checked: 0,
    manual: 0,
    missed: 0,
    recurred: 0,
    conflict: 0,
    overdue: 0,
    regressed: 0,
    ...flow,
  },
  generated_at: "2026-12-24T00:00:00Z",
});

async function dashboard(page: Page, data: AegisOverview) {
  await fakeApi(page, (call) => {
    if (call.path === "/aegis/overview") return { json: data };
    if (call.path === "/hunting/runs" || call.path.startsWith("/hunting")) return { json: { hunts: [] } };
    return undefined;
  });
  await page.goto("/dashboard/");
}

test("통합 현황은 단계마다 진행을 보여 주고 맨 앞의 남은 일을 다음 할 일로 표시한다", async ({ page }) => {
  await dashboard(
    page,
    overview({ open: 30, reproduced: 30, checked: 2, manual: 2, missed: 3, recurred: 1, overdue: 4, regressed: 1 }, 1),
  );

  await expect(page.getByText("재현 확인 30 / 30건")).toBeVisible();
  await expect(page.getByText("실행으로 확인 2 / 30건")).toBeVisible();
  await expect(page.getByText("탐지됨 1 / 4건")).toBeVisible();
  await expect(page.getByText("다음 할 일")).toHaveCount(1);
  // Each count opens the list of what it counts.
  for (const [name, href] of [
    ["26건 방어 검증하기", "/function/purple/?filter=unchecked"],
    ["탐지 못 한 3건 규칙 보완", "/function/purple/?filter=missed"],
    ["수동 기록만 있음 2건", "/function/purple/?filter=manual"],
    ["수정 후 재현 1건", "/function/findings/?retestFlag=recurred"],
    ["조치 기한 지남 4건", "/function/findings/?due=overdue"],
    ["탐지·차단이 약해짐 1건", "/function/purple/?filter=regressed"],
  ])
    await expect(page.getByRole("link", { name })).toHaveAttribute("href", href);
  await expect(page.getByText(/결정 확인 필요/)).toHaveCount(0);
});

test("로그 연결이 없으면 방어 검증보다 연결 등록을 먼저 안내한다", async ({ page }) => {
  await dashboard(page, overview({ open: 5, reproduced: 5 }, 0));

  await expect(page.getByRole("link", { name: "로그 연결 등록" })).toHaveAttribute(
    "href",
    /\/function\/purple\/sources\/$/,
  );
  await expect(page.getByText("방어를 확인한 취약점이 없습니다")).toBeVisible();
});

const found = (id: number, name: string, status: ComparedFinding["status"] = "pending"): ComparedFinding => ({
  id,
  name,
  vulnclass: "실습",
  severity: "high",
  status,
  created_at: "2026-12-23T00:00:00Z",
});
const earlier = (id: number) => ({
  id,
  name: `진단 ${id}`,
  status: "done",
  first_run_at: "2026-12-20T00:00:00Z",
});

async function findingsTab(page: Page, answer: (call: ApiCall) => TaskComparison) {
  const task = { id: "7", name: "재진단", description: "재진단", status: "done", paused: false, created_at: "" };
  const api = await fakeApi(page, (call) => {
    if (call.path === "/tasks/7/comparison") return { json: answer(call) };
    if (call.path === "/tasks") return { json: { tasks: [task] } };
    if (call.path === "/tasks/7") return { json: task };
    if (call.path === "/tasks/7/cve-checks") return { json: { targets: [], findings: {} } };
    if (call.path === "/exploration/findings") return { json: [] };
    if (call.path === "/exploration/findings/duplicates") return { json: { groups: [] } };
    if (call.path.startsWith("/llm")) return { json: { profiles: [] } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=findings");
  return api;
}

test("재진단은 이전 진단과 비교해 새로 발견, 남음, 안 보임을 나눠 보여 준다", async ({ page }) => {
  await findingsTab(page, (call) => {
    const older = call.query.get("base") === "2";
    return {
      base: earlier(older ? 2 : 5),
      candidates: [earlier(5), earlier(2)],
      added: older ? [] : [found(31, "새 CORS 설정")],
      remaining: [
        {
          current: found(32, "장바구니 IDOR"),
          previous: found(12, "IDOR", "fixed"),
          others: [],
          returned: true,
          unsure: false,
        },
      ],
      missing: [found(13, "디렉터리 목록 노출")],
    };
  });

  const title = page.getByRole("button", { name: "이전 진단(#5) 대비: 새로 발견 1 · 남음 1 · 이번에 안 보임 1" });
  await expect(page.getByText("새 CORS 설정")).toHaveCount(0);
  await title.click();
  await expect(page.getByRole("region", { name: "새로 발견 1건" })).toContainText("새 CORS 설정");
  await expect(page.getByRole("region", { name: "남음 1건" })).toContainText("다시 나타남");
  await expect(page.getByRole("region", { name: "남음 1건" }).getByRole("link", { name: "이전 #12" })).toBeVisible();
  await expect(page.getByRole("region", { name: "이번에 안 보임 1건" })).toContainText("디렉터리 목록 노출");

  await page.getByRole("combobox", { name: "비교할 이전 진단" }).click();
  await page.getByRole("option", { name: "#2 진단 2" }).click();
  await expect(page.getByRole("region", { name: "새로 발견 0건" })).toBeVisible();
});

test("비슷한 이전 취약점이 여럿이고 상태가 다르면 모두 보여 주고 확인을 청한다", async ({ page }) => {
  await findingsTab(page, () => ({
    base: earlier(5),
    candidates: [earlier(5)],
    added: [],
    remaining: [
      {
        current: found(32, "장바구니 IDOR"),
        previous: found(14, "IDOR 조회"),
        others: [found(12, "IDOR 수정", "fixed")],
        returned: false,
        unsure: true,
      },
    ],
    missing: [],
  }));
  await page.getByRole("button", { name: /이전 진단\(#5\) 대비/ }).click();
  const remaining = page.getByRole("region", { name: "남음 1건" });
  await expect(remaining.getByText("연결 확인 필요", { exact: true })).toBeVisible();
  await expect(remaining.getByText("다시 나타남", { exact: true })).toHaveCount(0);
  const candidates = remaining.getByRole("list", { name: "#32과(와) 비슷한 이전 취약점" }).getByRole("listitem");
  await expect(candidates).toHaveText(["이전 #14 IDOR 조회처리 대기", "이전 #12 IDOR 수정수정됨"]);
});

test("같은 대상의 이전 진단이 없으면 비교를 보여 주지 않는다", async ({ page }) => {
  const { calls } = await findingsTab(page, () => ({
    base: null,
    candidates: [],
    remaining: [],
    added: [],
    missing: [],
  }));
  await expect.poll(() => calls.some((call) => call.path === "/tasks/7/comparison")).toBe(true);
  await expect(page.getByText("이 작업과 직접 연관된 작업에 확인된 취약점이 없습니다.")).toBeVisible();
  await expect(page.getByText("대비:")).toHaveCount(0);
});
