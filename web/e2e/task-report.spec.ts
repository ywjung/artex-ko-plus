import { expect, type Page } from "@playwright/test";

import type { ReportFinding, TaskReport } from "../src/lib/task-report";
import { fakeApi, test } from "./fake-api";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

// A task's report tab against a fake API: read on the screen, and as the files
// it gives.

const finding = (over: Partial<ReportFinding> & Pick<ReportFinding, "id" | "name">): ReportFinding => ({
  vulnclass: "SQL Injection",
  severity: "critical",
  status: "pending",
  summary: "비밀번호 없이 관리자로 들어간다.",
  evidence: "curl -s http://target/login",
  report: "",
  found_at: "2026-12-21T03:50:00Z",
  confidence: "",
  report_stale: false,
  report_unversioned: false,
  ...over,
});

const report: TaskReport = {
  id: 7,
  title: "실습 진단 (http://target:3000)",
  goal: "주요 취약점을 찾는다",
  status: "done",
  started_at: "2026-12-21T03:30:00Z",
  finished_at: "2026-12-21T04:21:00Z",
  generated_at: "2026-12-23T03:00:00Z",
  findings: [
    finding({
      id: 9,
      name: "로그인 우회",
      status: "fixed",
      confidence: "observed",
      report_stale: true,
      retest: { verdict: "fixed", at: "2026-12-22T01:00:00Z" },
      report: "# 로그인 우회 상세\n\n## 재현 단계\n\n```bash\ncurl x\n```\n\n<img src=x onerror=alert(1)>",
    }),
    finding({ id: 7, name: "상세 오류 노출", severity: "medium" }),
  ],
  excluded: [
    finding({ id: 11, name: "중복된 것", status: "duplicate" }),
    finding({ id: 12, name: "오탐이라 한 것", status: "false_positive", retest_flag: "conflict" }),
  ],
  assets: 40,
  cve: [{ target: "app", version: "4", rounds: 4, first: 53, now: 0, scanned_at: "2026-12-23T03:00:00Z" }],
  scope: {
    areas: [
      { code: "ATHN", name: "인증", state: "found", findings: 1, facts: 2, tested: 2, tests: 8, note: "" },
      { code: "INPV", name: "입력값 검증", state: "tested", findings: 0, facts: 3, tested: 5, tests: 13, note: "" },
      { code: "CRYP", name: "암호화", state: "none", findings: 0, facts: 0, tested: 0, tests: 1, note: "" },
    ],
    unmarked: 4,
    unplaced: 0,
    by_test: true,
  },
};

// As report/report.go writes it, with what a hostile target could leave in it.
const markdown = `# 침투 테스트 보고서: 실습 진단

| 번호 | 심각도 | 취약점 |
| ---: | --- | --- |
| 1 | 심각 | [로그인 \\[우회\\] \\| SQL\\_x](#1-심각-로그인-우회--sql_x) |

## 취약점 상세

${"본문\n\n".repeat(60)}
### 1. \\[심각\\] 로그인 \\[우회\\] \\| SQL\\_x

#### 재현

&lt;script>alert(1)&lt;/script> <b>굵게</b> [열기](javascript:alert(1)) ![그림](http://evil.test/x.png)

\`\`\`bash
curl '<x>'
\`\`\`
`;

const task = {
  id: "7",
  name: report.title,
  description: report.title,
  status: "done",
  paused: false,
  created_at: "2026-12-21T03:30:00Z",
};

async function open(page: Page, answer: () => { status?: number; json?: unknown } = () => ({ json: report })) {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const api = await fakeApi(page, (call) => {
    if (call.path === "/tasks/7/report")
      return call.query.get("format") === "md" ? { body: markdown, contentType: "text/markdown" } : answer();
    if (call.method === "PUT" && call.path.startsWith("/tasks/7/test-areas/")) return { json: { ok: true } };
    if (call.path === "/tasks/7/cve-checks") return { json: { targets: [], findings: {} } };
    if (call.path === "/tasks") return { json: { tasks: [task] } };
    if (call.path === "/tasks/7") return { json: task };
    if (call.path.startsWith("/llm")) return { json: { profiles: [] } };
    return undefined;
  });
  await page.goto("/function/tasks/detail/?id=7&tab=report");
  return { ...api, errors };
}

test("the report tab lists the findings and opens each in place", async ({ page }) => {
  const { errors } = await open(page);

  await expect(page.getByTestId("report-counts").getByRole("listitem")).toHaveText([
    "전체2처리함 1",
    "심각1처리함 1",
    "높음0없음",
    "중간1처리함 0",
    "낮음0없음",
  ]);
  await expect(page.getByTestId("report-proof").locator("dd")).toHaveText([
    "재현 확인 1건 · 추정 0건 · 표시 없음 1건",
    "1건 (재현됨 0건 · 수정됨 1건 · 확인 불가 0건)",
    "상세 보고서 1건",
  ]);
  await expect(page.getByText("2026-12-21 12:30 ~ 2026-12-21 13:21")).toBeVisible();
  await expect(page.getByText("자산 40개")).toBeVisible();

  const rows = page.getByTestId("report-finding");
  const closed = ["1심각로그인 우회재현 확인수정됨", "2중간상세 오류 노출재현 여부 없음처리 대기"];
  await expect(rows).toHaveText(closed);
  await rows.first().getByRole("button").click();
  await expect(rows.first()).toContainText("비밀번호 없이 관리자로 들어간다.");
  await expect(rows.first().getByRole("heading", { name: "재현 단계" })).toBeVisible();
  await expect(rows.first()).toContainText("마지막 재검증수정됨 (2026-12-22 10:00)");
  await expect(rows.first().getByRole("alert")).toContainText("트래픽 증거가 바뀌었습니다");
  // The detail report's own title repeats the row, and its HTML is only text.
  await expect(rows.first()).not.toContainText("로그인 우회 상세");
  await expect(rows.first()).toContainText("<img src=x onerror=alert(1)>");
  await expect(rows.first().getByRole("link", { name: "취약점 9번 화면 열기" })).toHaveAttribute(
    "href",
    /findings\/detail\/?\?id=9/,
  );
  await expect(rows.first().getByText("curl -s http://target/login")).toBeHidden();
  await rows.first().getByText("발견 당시 증거").click();
  await expect(rows.first().getByText("curl -s http://target/login")).toBeVisible();

  await page.getByRole("button", { name: "모두 펼치기" }).click();
  await expect(rows.nth(1)).toContainText("상세 보고서가 아직 없습니다");
  await expect(rows.nth(1).getByText("curl -s http://target/login")).toBeVisible();
  await page.getByRole("button", { name: "모두 접기" }).click();
  await expect(rows).toHaveText(closed);

  await expect(page.getByText("제외한 취약점 2건")).toBeVisible();
  await expect(page.locator("li").filter({ hasText: "오탐이라 한 것" })).toContainText("결정 확인 필요");
  await expect(page.getByRole("link", { name: "중복된 것" })).toBeVisible();
  await expect(page.getByText("처음 53건 → 지금 0건")).toBeVisible();
  await page.getByRole("button", { name: "CVE 개선 보기" }).click();
  await expect(page.getByRole("tab", { name: "CVE 개선" })).toHaveAttribute("aria-selected", "true");
  expect(errors).toEqual([]);
});

test("a detail report whose evidence nobody noted is not said to be older than it", async ({ page }) => {
  const unknown = finding({ id: 5, name: "버전 모름", report: "본문", report_unversioned: true });
  await open(page, () => ({ json: { ...report, findings: [unknown], excluded: [] } }));
  const proof = page.getByTestId("report-proof");
  await expect(proof).toContainText("확인 필요상세 보고서 1건");
  await expect(proof).not.toContainText("갱신 필요");
  const row = page.getByTestId("report-finding");
  await row.getByRole("button").click();
  await expect(row.getByRole("alert")).toHaveText(
    "아래 내용을 어느 트래픽 증거로 썼는지 기록이 없습니다. 지금 증거와 맞는지 확인하세요.",
  );
});

test("the report is downloaded as Markdown and as a page that runs and loads nothing", async ({
  page,
  context,
}, info) => {
  const { calls, errors } = await open(page);
  const take = async (item: string) => {
    await page.getByRole("button", { name: "내려받기" }).click();
    const download = page.waitForEvent("download");
    await page.getByRole("menuitem", { name: item, exact: true }).click();
    return download;
  };

  const md = await take("Markdown (.md)");
  expect(md.suggestedFilename()).toMatch(/^보고서_작업7_실습-진단-target-3000_\d{8}\.md$/);
  expect(await readFile(await md.path(), "utf8")).toBe(markdown);
  expect(calls.find((c) => c.query.get("format") === "md")?.query.get("tz")).toBe("540");

  const html = await take("웹 페이지 (.html)");
  expect(html.suggestedFilename()).toMatch(/\.html$/);
  const file = info.outputPath("report.html");
  await html.saveAs(file);
  const text = await readFile(file, "utf8");
  expect(text).toMatch(/^<!DOCTYPE html><html lang="ko">/);
  expect(text).not.toMatch(/<script|<img|<b>|href="javascript/i);

  const saved = await context.newPage();
  const asked: string[] = [];
  saved.on("request", (r) => asked.push(r.url()));
  await saved.goto(pathToFileURL(file).href);
  await expect(saved).toHaveTitle("침투 테스트 보고서: 실습 진단 (http://target:3000)");
  await expect(saved.locator("body")).toContainText("<script>alert(1)</script> <b>굵게</b>");
  await expect(saved.locator("pre")).toHaveText("curl '<x>'\n");
  await expect(saved.locator("td .level.critical")).toHaveText("심각");
  const heading = saved.getByRole("heading", { name: "1. 심각 로그인 [우회] | SQL_x" });
  await expect(heading).toHaveCount(1);
  await expect(heading).not.toBeInViewport();
  await saved.getByRole("link", { name: "로그인 [우회] | SQL_x" }).click();
  await expect(heading).toBeInViewport();
  expect(asked).toHaveLength(1); // the file itself
  expect(errors).toEqual([]);
});

test("the report prints from a frame that may run no script", async ({ page }) => {
  await open(page);
  await page.getByRole("button", { name: "내려받기" }).click();
  await page.getByRole("menuitem", { name: "인쇄 · PDF 저장", exact: true }).click();
  const frame = page.locator("#print-page");
  await expect(frame).toHaveAttribute("sandbox", "allow-same-origin allow-modals");
  await expect(frame.contentFrame().locator("h1")).toHaveText("침투 테스트 보고서: 실습 진단");
});

test("a report that cannot be made says why and can be asked for again", async ({ page }) => {
  let refuse = true;
  await open(page, () =>
    refuse
      ? { status: 500, json: { error: "데이터베이스에 연결할 수 없습니다" } }
      : { json: { ...report, findings: [], excluded: [], cve: [], assets: 0 } },
  );
  await expect(page.getByRole("tabpanel").getByText("데이터베이스에 연결할 수 없습니다")).toBeVisible();
  refuse = false;
  await page.getByRole("button", { name: "다시 시도" }).click();
  await expect(page.getByText("등록된 취약점이 없습니다")).toBeVisible();
});

test("시험한 기록이 없는 영역을 알리고, 사람이 근거를 적어 넣는다", async ({ page }) => {
  let areas = report.scope.areas;
  const { calls } = await open(page, () => ({ json: { ...report, scope: { ...report.scope, areas } } }));
  const card = page.getByTestId("report-scope");
  await expect(card).toContainText("1개 영역은 시험한 기록이 없습니다. 취약점이 없다는 뜻이 아닙니다.");
  await expect(card).toContainText("영역을 적지 않은 사실 4건");
  const row = (name: string) => card.getByRole("row").filter({ hasText: name });
  await expect(row("인증")).toContainText("취약점 있음");
  await expect(row("인증")).toContainText("2/8"); // tested in part
  await expect(row("입력값 검증")).toContainText("시험함");
  await expect(row("암호화")).toContainText("시험 기록 없음");

  await card.getByRole("button", { name: "암호화 근거 적기" }).click();
  await expect(page.getByRole("button", { name: "저장", exact: true })).toBeDisabled();
  await page.getByLabel("결과", { exact: true }).selectOption("해당 없음");
  await page.getByLabel("근거", { exact: true }).fill("암호화한 통신이 없는 실습 서버");
  areas = areas.map((area) =>
    area.code === "CRYP"
      ? { ...area, state: "excluded", note: "암호화한 통신이 없는 실습 서버", note_state: "excluded" }
      : area,
  );
  await page.getByRole("button", { name: "저장", exact: true }).click();
  await expect(row("암호화")).toContainText("해당 없음");
  await expect(row("암호화")).toContainText("암호화한 통신이 없는 실습 서버");
  await expect(card).not.toContainText("시험한 기록이 없습니다");
  expect(calls.find((call) => call.method === "PUT")).toMatchObject({
    path: "/tasks/7/test-areas/CRYP",
    body: { state: "excluded", note: "암호화한 통신이 없는 실습 서버" },
  });
});

test("외부 공유용 보고서는 서버가 뺀 것으로 받고, 읽어 보라고 알린다", async ({ page }) => {
  const { calls } = await open(page);
  await page.getByRole("button", { name: "내려받기" }).click();
  await expect(page.getByRole("menu")).toContainText("증거, 재현 단계, 코드와 요청·응답을 뺍니다");
  const download = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: "공유용 Markdown (.md)" }).click();
  expect((await download).suggestedFilename()).toMatch(/^보고서-공유용_작업7_/);
  expect(calls.find((call) => call.query.get("format") === "md")?.query.get("share")).toBe("1");
  await expect(page.getByText("보내기 전에 읽어 보세요")).toBeVisible();
});

test("수용한 위험의 이유와 조치 기한, CVSS 점수를 보고서에 보인다", async ({ page }) => {
  const accepted = finding({
    id: 5,
    name: "낡은 라이브러리",
    status: "risk_accepted",
    accepted_reason: "다음 분기에 없앨 서버",
    accepted_until: "2027-03-31T14:59:59Z",
    cvss_score: 7.5,
  });
  const late = finding({ id: 6, name: "기한 지난 것", due_at: "2026-01-31T14:59:59Z" });
  await open(page, () => ({ json: { ...report, findings: [accepted, late], excluded: [] } }));
  const rows = page.getByTestId("report-finding");
  await page.getByRole("button", { name: "모두 펼치기" }).click();
  await expect(rows.first()).toContainText("위험을 수용한 이유: 다음 분기에 없앨 서버 (2027-03-31까지)");
  await expect(rows.first()).toContainText("CVSS 3.17.5");
  await expect(rows.nth(1)).toContainText("조치 기한2026-01-31");
  await expect(rows.nth(1)).toContainText(/기한 \d+일 지남/);
});
