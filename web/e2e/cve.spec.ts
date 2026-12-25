import { expect, type Page } from "@playwright/test";

import type { CveChecks, CveRound, CveTracked } from "../src/lib/cve-api";
import { dimTexts, LOOKS, wear } from "./contrast";
import { type ApiCall, fakeApi, test } from "./fake-api";

// A task's CVE tab against a fake API: the way down to none, round by round.

const round = (over: Partial<CveRound> & Pick<CveRound, "id" | "version" | "total">): CveRound => ({
  target: "실습 프로그램",
  note: "",
  db_updated_at: "2026-12-23T01:45:15Z",
  scanned_at: `2026-12-23T0${over.id}:00:00Z`,
  scanner: "Trivy 0.77.0",
  artifact: "filesystem",
  packages: 69,
  severity: {},
  gone: [],
  new: [],
  ...over,
});

const lodash = (to: string[]) => [{ kind: "npm", name: "lodash", from: "4.17.4", to }];
const affected = (name: string, installed: string, fixed?: string) => [{ kind: "npm", name, installed, fixed }];
const tracked = (over: Partial<CveTracked> & Pick<CveTracked, "id">): CveTracked => ({
  severity: "high",
  title: "prototype pollution",
  url: `https://avd.aquasec.com/nvd/${over.id.toLowerCase()}`,
  affected: affected("lodash", "4.17.4", "4.17.12"),
  rounds: [0],
  open: false,
  gone: "fixed",
  ...over,
});

const first = round({ id: 1, version: "1.0.0", total: 3, severity: { critical: 1, high: 2 } });
const second = round({
  id: 2,
  version: "1.1.0",
  total: 1,
  severity: { high: 1 },
  note: "lodash 4.17.4 → 4.18.1",
  gone: [
    { id: "CVE-2019-10744", severity: "critical", reason: "fixed", moves: lodash(["4.18.1"]) },
    { id: "CVE-2020-8203", severity: "high", reason: "fixed", moves: lodash(["4.18.1"]) },
  ],
});
const third = round({
  id: 3,
  version: "1.2.0",
  total: 0,
  note: "axios를 뺌",
  gone: [
    {
      id: "CVE-2021-3749",
      severity: "high",
      reason: "fixed",
      moves: [{ kind: "npm", name: "axios", from: "0.21.0", to: [] }],
    },
  ],
});
const axios = { id: "CVE-2021-3749", affected: affected("axios", "0.21.0", "0.21.2"), rounds: [0, 1] };

function checks(rounds: number): CveChecks {
  const open = rounds < 3;
  return {
    targets: [
      {
        target: "실습 프로그램",
        rounds: [first, second, third].slice(0, rounds),
        vulnerabilities: [
          tracked({ ...axios, open, gone: open ? undefined : "fixed" }),
          tracked({ id: "CVE-2019-10744", severity: "critical" }),
          tracked({ id: "CVE-2020-8203" }),
        ],
      },
      {
        target: "bkimminich/juice-shop",
        rounds: [
          round({
            id: 4,
            version: "v20.2.0",
            total: 1,
            severity: { unknown: 1 },
            target: "bkimminich/juice-shop",
            artifact: "container_image",
          }),
        ],
        vulnerabilities: [
          tracked({
            id: "GHSA-xxxx",
            severity: "unknown",
            open: true,
            gone: undefined,
            affected: affected("marsdb", "0.6.11"),
          }),
        ],
      },
    ],
    findings: { "CVE-2020-8203": [{ id: 9, name: "lodash 오염", status: "confirmed" }] },
  };
}

const task = {
  id: "7",
  name: "실습 진단",
  description: "실습 진단",
  status: "done",
  paused: false,
  created_at: "2026-12-23T00:00:00Z",
};

async function open(page: Page, answer: (call: ApiCall) => { status?: number; json?: unknown } | undefined) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const api = await fakeApi(page, (call) => {
    if (call.path.startsWith("/tasks/7/cve-checks")) return answer(call);
    if (call.path === "/tasks") return { json: { tasks: [task] } };
    if (call.path === "/tasks/7") return { json: task };
    if (call.path.startsWith("/llm")) return { json: { profiles: [] } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=cve");
  return { ...api, errors };
}

test("the CVE tab shows the way down to none", async ({ page }) => {
  let rounds = 2;
  const { errors, unexpected } = await open(page, () => ({ json: checks(rounds) }));

  const summary = page.getByTestId("cve-summary");
  await expect(summary).toContainText("지금 남은 취약점1");
  await expect(summary).toContainText("처음 점검3");
  await expect(summary).toContainText("고쳐서 없앤 것2");
  await expect(page.getByTestId("cve-clean")).toHaveCount(0);
  await expect(page.getByTestId("cve-todo")).toHaveText(["axios 0.21.0높음10.21.2 이상"]);
  await expect(page.getByText("--target '실습 프로그램' --dir ../myapp")).toBeVisible();

  // The next scan comes from outside, and the open tab picks it up.
  rounds = 3;
  await expect(page.getByTestId("cve-clean")).toContainText("알려진 취약점이 남아 있지 않습니다", { timeout: 15_000 });
  await expect(page.getByTestId("cve-clean")).toContainText("2026-12-23 10:45");
  await expect(summary).toContainText("지금 남은 취약점0");
  const newest = page.getByTestId("cve-round").first();
  await expect(newest).toContainText("3회차 · 1.2.0");
  await expect(newest).toContainText("1건 → 0건");
  await newest.getByText("고쳐서 없어짐 1건").click();
  await expect(newest).toContainText("axios 0.21.0 제거");

  const rows = page.getByTestId("cve-row");
  await expect(rows).toHaveCount(3);
  await expect(rows.first().getByRole("img", { name: "있음", exact: true })).toHaveCount(2);
  await expect(rows.first().getByRole("img", { name: "없음", exact: true })).toHaveCount(1);
  await expect(page.getByRole("link", { name: "이 작업의 취약점: lodash 오염" })).toHaveAttribute(
    "href",
    /findings\/detail\/?\?id=9/,
  );
  await page.getByRole("searchbox", { name: "CVE, 라이브러리, 설명 찾기" }).fill("AXIOS");
  await expect(rows).toHaveCount(1);
  await page.getByRole("combobox", { name: "상태", exact: true }).selectOption("open");
  await expect(page.getByText("조건에 맞는 CVE가 없습니다.")).toBeVisible();

  await page.getByRole("radio", { name: /juice-shop/ }).click();
  await expect(summary).toHaveText("지금 남은 취약점1");
  await expect(page.getByTestId("cve-todo")).toContainText("아직 고친 버전 없음 1건");
  await expect(page.getByText("--target 'bkimminich/juice-shop' --image myapp:1.1")).toBeVisible();

  expect(errors).toEqual([]);
  expect(unexpected.filter((call) => call.includes("cve"))).toEqual([]);
});

test("a round is added from a file and deleted after asking", async ({ page }) => {
  let data: CveChecks = { targets: [], findings: {} };
  let refuse = true;
  const { calls } = await open(page, (call) => {
    if (call.method === "POST") {
      if (refuse) return { status: 400, json: { error: "패키지 목록이 없습니다" } };
      data = checks(3);
      return { status: 201, json: { id: 3, target: "실습 프로그램" } };
    }
    if (call.method === "DELETE") {
      data = checks(2);
      return { json: { ok: true } };
    }
    return { json: data };
  });

  await expect(page.getByText("CVE 점검 기록이 없습니다")).toBeVisible();
  await expect(page.getByText("./scripts/cve-check.sh --task 7 --image myapp:1.1")).toBeVisible();

  await page.getByRole("button", { name: "결과 파일 넣기" }).click();
  const dialog = page.getByRole("dialog");
  const file = (text: string) => ({ name: "result.json", mimeType: "application/json", buffer: Buffer.from(text) });
  await dialog.getByLabel("대상", { exact: true }).fill("실습 프로그램");
  await dialog.getByLabel("버전(선택)").fill("1.2.0");
  await dialog.getByLabel("Trivy 결과 파일(JSON)").setInputFiles(file("not json"));
  await dialog.getByRole("button", { name: "넣기", exact: true }).click();
  await expect(dialog.getByRole("alert")).toHaveText("JSON 파일이 아닙니다.");
  await dialog.getByLabel("Trivy 결과 파일(JSON)").setInputFiles(file('{"SchemaVersion":2}'));
  await dialog.getByRole("button", { name: "넣기", exact: true }).click();
  await expect(dialog.getByRole("alert")).toHaveText("패키지 목록이 없습니다");
  refuse = false;
  await dialog.getByRole("button", { name: "넣기", exact: true }).click();
  await expect(page.getByTestId("cve-clean")).toBeVisible();
  expect(calls.filter((c) => c.method === "POST").at(-1)?.body).toEqual({
    target: "실습 프로그램",
    version: "1.2.0",
    note: "",
    report: { SchemaVersion: 2 },
  });

  await page.getByRole("button", { name: "3회차 지우기" }).click();
  expect(calls.filter((c) => c.method === "DELETE")).toHaveLength(0);
  await page.getByRole("alertdialog").getByRole("button", { name: "지우기" }).click();
  await expect(page.getByTestId("cve-round")).toHaveCount(2);
  expect(calls.filter((c) => c.method === "DELETE").map((c) => c.path)).toEqual(["/tasks/7/cve-checks/3"]);
});

for (const look of LOOKS) {
  test(`with the ${look.preset} colours in the ${look.theme} theme every text of the CVE tab and its chart is readable`, async ({
    page,
    baseURL,
  }) => {
    await wear(page, baseURL, look);
    await open(page, () => ({ json: checks(3) }));
    await expect(
      page
        .getByRole("img", { name: /회차별/ })
        .locator("svg text")
        .first(),
    ).toBeVisible();
    expect(await dimTexts(page)).toEqual([]);
  });
}
