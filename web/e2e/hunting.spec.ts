import { expect, type Page } from "@playwright/test";

import type { HuntingRequest, HuntingRun } from "../src/lib/hunting-api";
import type { SecuritySource } from "../src/lib/security-api";
import { type ApiCall, type ApiReply, fakeApi, test } from "./fake-api";

const source: SecuritySource = {
  id: "1",
  revision: 2,
  name: "실습 OpenSearch",
  enabled: true,
  credential_set: true,
  config: {
    type: "opensearch",
    base_url: "https://opensearch:9200",
    streams: [{ index: "practice-*", sourcetype: "practice.audit", kind: "audit" }],
    correlation_field: "artex_verification_id",
    action_field: "action",
    tls_fingerprint: "",
  },
  updated_at: "2026-12-21T00:00:00Z",
};

const QUESTION = "출발지 10.0.0.7의 SIEM 사건(SQL injection attempt)이 실제 공격인지 조사";
const WHY = "공개 자료 2개를 읽었지만 “로그인 우회”라는 표현이 원문에 없어 모두 제외했습니다.";

// A run that ended in its first stage, as one saved before the reason was kept with it.
function failedRun(request: HuntingRequest): HuntingRun {
  return {
    id: "7",
    status: "failed",
    request,
    error: "헌팅을 완료하지 못했습니다. 보존된 조사 단계와 근거를 확인해 주세요",
    events: [],
    result: {
      engine_version: "autonomous-hunting-v1",
      status: "failed",
      stage: "research",
      started_at: "2026-12-26T03:25:26Z",
      finished_at: "2026-12-26T03:25:29Z",
      research: { term: request.term, summary: WHY, cves: [], sources: [], claims: [], warnings: [] },
      design: { title: "", summary: "", stages: null },
      investigation: {
        status: "",
        summary: "",
        observations: null,
        collections: null,
        usage: { rounds: 0, model_calls: 0, queries: 0, remote_queries: 0, input_tokens: 0, output_tokens: 0 },
        gaps: null,
        next_steps: null,
      },
      verification: { status: "", summary: "", stages: null, warnings: null, impact_confirmed: false },
      events: null,
    },
    created_at: "2026-12-26T03:25:26Z",
    updated_at: "2026-12-26T03:25:29Z",
  };
}

function hunting(runs: HuntingRun[]) {
  return ({ method, path, body }: ApiCall): ApiReply | undefined => {
    if (path === "/purple/sources") return { json: { sources: [source] } };
    if (path === "/defensive/hunts/trends") {
      const collection = { last_attempt: null, last_success: null, last_error: "", busy: false };
      return {
        json: { reports: [], collection, inventory: { scanned_assets: 0, truncated: false, available: true } },
      };
    }
    if (path === "/defensive/hunts" && method === "POST") {
      const run = failedRun(body as HuntingRequest);
      runs.push(run);
      return { status: 202, json: run };
    }
    if (path === "/defensive/hunts") {
      return { json: { hunts: runs.map(({ result: _result, events: _events, ...run }) => run) } };
    }
    const run = runs.find((item) => path === `/defensive/hunts/${item.id}`);
    return run ? { json: run } : undefined;
  };
}

test("SIEM에서 연 헌팅은 자료 검색어와 참고 URL을 조사 질문과 따로 채워 보낸다", async ({ page }) => {
  const api = await fakeApi(page, hunting([]));
  const params = new URLSearchParams({
    from: "siem",
    source: "1",
    term: QUESTION,
    research_term: "SQL injection",
    target: "juice-shop:3000",
    start: "2026-12-22T03:00:00.000Z",
    end: "2026-12-22T03:10:00.000Z",
  });
  await page.goto(`/defensive/hunting/?${params}`);

  await expect(page.getByLabel("취약점·공격 기법 이름 (자료 검색어)")).toHaveValue("SQL injection");
  await expect(page.getByLabel("조사 질문 (선택)")).toHaveValue(QUESTION);
  await expect(page).not.toHaveURL(/research_term/);
  await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
  await page.getByRole("button", { name: "자율 헌팅 시작" }).click();

  await expect(page.getByText(WHY).first()).toBeVisible();
  const sent = api.calls.find((call) => call.method === "POST")?.body as HuntingRequest;
  expect(sent.term).toBe(QUESTION);
  expect(sent.research_term).toBe("SQL injection");
  expect(sent.research_urls).toEqual(["https://cwe.mitre.org/data/definitions/89.html"]);
  expect(api.unexpected).toEqual([]);
});

test("맞는 이름이 없으면 자료 검색어를 비워 두고, 적기 전에는 시작하지 못한다", async ({ page }) => {
  const api = await fakeApi(page, hunting([]));
  const params = new URLSearchParams({ from: "siem", source: "1", term: QUESTION, target: "juice-shop:3000" });
  await page.goto(`/defensive/hunting/?${params}`);

  const name = page.getByLabel("취약점·공격 기법 이름 (자료 검색어)");
  await expect(page.getByLabel("조사 질문 (선택)")).toHaveValue(QUESTION);
  await expect(name).toHaveValue("");
  await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
  const start = page.getByRole("button", { name: "자율 헌팅 시작" });
  await expect(start).toBeDisabled();

  // Without a question, the name is what the run is about.
  await name.fill("CVE-2021-44228");
  await page.getByLabel("조사 질문 (선택)").fill("");
  await start.click();
  await expect(page.getByRole("heading", { name: "CVE-2021-44228" })).toBeVisible();
  const sent = api.calls.find((call) => call.method === "POST")?.body as HuntingRequest;
  expect(sent).toMatchObject({ term: "CVE-2021-44228", research_term: "CVE-2021-44228", research_urls: [] });
});

const NAME = "취약점·공격 기법 이름 (자료 검색어)";
const ASSET = "대상 자산";
const PATH = "허용 경로 접두어 (선택)";
const START = "조사 시작 (현지 시각)";
const END = "조사 종료 (현지 시각)";
const URLS = "공식 권고문·기술 자료 URL";

// What is in the form, by the label of each field.
async function filled(page: Page) {
  const values: Record<string, string> = {};
  for (const label of [NAME, "조사 질문 (선택)", ASSET, PATH, START, END, "로그 연결"]) {
    values[label] = await page.getByLabel(label, { exact: true }).inputValue();
  }
  return values;
}

test("새로고침해도 헌팅에 적던 내용이 남고, 범위 확인은 다시 받는다", async ({ page }) => {
  await fakeApi(page, hunting([]));
  await page.goto("/defensive/hunting/");
  await page.getByRole("tab", { name: "헌팅 작업" }).click();
  await page.getByLabel(NAME).fill("SQL injection");
  await page.getByLabel("조사 질문 (선택)").fill(QUESTION);
  await page.getByLabel("로그 연결").selectOption("1");
  await page.getByLabel(ASSET, { exact: true }).fill("juice-shop:3000");
  await page.getByLabel(PATH).fill("/rest");
  await page.getByLabel(START).fill("2026-12-20T09:00:00");
  await page.getByLabel(END).fill("2026-12-21T09:00:00");
  await page.getByText("공개 참고 URL 추가 (선택)").click();
  await page.getByLabel(URLS).fill("https://cwe.mitre.org/data/definitions/89.html");
  const confirm = page.getByLabel(/읽기 전용 조회를 허용합니다/);
  await confirm.check();
  const before = await filled(page);

  await page.reload();
  await expect(page.getByLabel(NAME)).toHaveValue("SQL injection");
  await expect(page.getByLabel("로그 연결")).toHaveValue("1");
  expect(await filled(page)).toEqual(before);
  await expect(page.getByRole("checkbox", { name: /practice\.audit/ })).toBeChecked();
  await page.getByText("공개 참고 URL 추가 (선택)").click();
  await expect(page.getByLabel(URLS)).toHaveValue("https://cwe.mitre.org/data/definitions/89.html");
  // What the hunt may read is agreed to for what is seen now, not for what was there before.
  await expect(confirm).not.toBeChecked();
});

test("연결과 필드 이름만 바꾼 입력도 새로고침한 뒤에 남는다", async ({ page }) => {
  await fakeApi(page, hunting([]));
  await page.goto("/defensive/hunting/");
  await page.getByRole("tab", { name: "헌팅 작업" }).click();
  await page.getByLabel("로그 연결").selectOption("1");
  await page.getByText("원본 로그 필드 매핑").click();
  const field = page.getByLabel("실제 요청 대상 자산", { exact: true });
  await field.fill("http.host");
  await page.reload();
  await expect(page.getByLabel("로그 연결")).toHaveValue("1");
  await page.getByText("원본 로그 필드 매핑").click();
  await expect(field).toHaveValue("http.host");
});

for (const [what, streams, all] of [
  ["남은 유형이 있으면", [{ index: "practice-*", sourcetype: "practice.web", kind: "audit" }], false],
  ["유형 이름 없는 스트림만 남으면", [{ index: "findings-*", sourcetype: "", kind: "alert" }], true],
] as const) {
  test(`고른 로그 유형이 연결에서 없어졌고 ${what} 뺀 것과 지금 읽는 범위를 알린다`, async ({ page }) => {
    const handle = hunting([]);
    let now: SecuritySource = source;
    await fakeApi(page, (call) => (call.path === "/purple/sources" ? { json: { sources: [now] } } : handle(call)));
    await page.goto("/defensive/hunting/");
    await page.getByRole("tab", { name: "헌팅 작업" }).click();
    await page.getByLabel(NAME).fill("SQL injection");
    await page.getByLabel("로그 연결").selectOption("1");
    const gone = page.getByRole("alert").filter({ hasText: "practice.audit" });
    await expect(gone).toHaveCount(0);

    now = { ...source, revision: 3, config: { ...source.config, streams: [...streams] } };
    await page.reload();
    await expect(page.getByLabel(NAME)).toHaveValue("SQL injection");
    await expect(gone).toContainText("이 연결에 없어 뺐습니다");
    if (all) await expect(gone).toContainText("모든 스트림을 조회합니다");
    else {
      await expect(gone).not.toContainText("모든 스트림");
      // Choosing what to read instead settles it.
      await page.getByRole("checkbox", { name: /practice\.web/ }).check();
      await expect(gone).toHaveCount(0);
    }
  });
}

test("시작 응답이 오기 전에 다른 화면에 다녀와도 시작한 실행이 열린다", async ({ page }) => {
  await fakeApi(page, hunting([]));
  const { promise: held, resolve: release } = Promise.withResolvers<void>();
  await page.route("**/api/defensive/hunts", async (route) => {
    if (route.request().method() === "POST") await held;
    await route.fallback();
  });
  await page.goto("/defensive/hunting/");
  await page.getByRole("tab", { name: "헌팅 작업" }).click();
  await page.getByLabel(NAME).fill("SQL injection");
  await page.getByLabel("로그 연결").selectOption("1");
  await page.getByLabel(ASSET, { exact: true }).fill("juice-shop:3000");
  await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
  await page.getByRole("button", { name: "자율 헌팅 시작" }).click();
  await page.getByRole("link", { name: "도움말", exact: true }).first().click();
  await expect(page).toHaveURL(/\/help/);
  const started = page.waitForResponse((r) => r.request().method() === "POST" && r.url().endsWith("/defensive/hunts"));
  release();
  await (await started).finished();
  await page.goBack();
  await page.getByRole("tab", { name: "헌팅 작업" }).click();
  await expect(page.getByText(WHY).first()).toBeVisible();
  await expect(page.getByLabel(NAME)).toHaveCount(0);
});

test("SIEM에서 채워 연 헌팅도 새로고침한 뒤에 남는다", async ({ page }) => {
  await fakeApi(page, hunting([]));
  const params = new URLSearchParams({
    from: "siem",
    source: "1",
    term: QUESTION,
    research_term: "SQL injection",
    target: "juice-shop:3000",
    start: "2026-12-22T03:00:00.000Z",
    end: "2026-12-22T03:10:00.000Z",
  });
  await page.goto(`/defensive/hunting/?${params}`);
  await expect(page.getByLabel(NAME)).toHaveValue("SQL injection");
  const before = await filled(page);
  await page.reload();
  await expect(page.getByLabel(NAME)).toHaveValue("SQL injection");
  expect(await filled(page)).toEqual(before);
});

test("로그아웃하면 헌팅에 적던 내용이 브라우저에 남지 않는다", async ({ page }) => {
  const handle = hunting([]);
  await fakeApi(page, (call) => (call.path === "/auth/logout" ? { json: { ok: true } } : handle(call)));
  await page.goto("/defensive/hunting/");
  await page.getByRole("tab", { name: "헌팅 작업" }).click();
  await page.getByLabel(NAME).fill("SQL injection");
  const kept = () => page.evaluate(() => JSON.stringify(Object.entries(window.sessionStorage)));
  await expect.poll(kept).toContain("SQL injection");
  await page.getByRole("button", { name: "계정 메뉴" }).click();
  await page.getByRole("menuitem", { name: "로그아웃", exact: true }).click();
  await expect(page).toHaveURL(/\/login/);
  // The address may change once more while the page loads; what is asked then is asked again.
  await expect(async () => expect(await kept()).not.toContain("SQL injection")).toPass({ timeout: 5000 });
});

test("시작한 헌팅의 입력은 다음에 열 때 남아 있지 않고, 보던 실행은 그대로 열린다", async ({ page }) => {
  await fakeApi(page, hunting([]));
  await page.goto("/defensive/hunting/");
  await page.getByRole("tab", { name: "헌팅 작업" }).click();
  await page.getByLabel(NAME).fill("SQL injection");
  await page.getByLabel("로그 연결").selectOption("1");
  await page.getByLabel(ASSET, { exact: true }).fill("juice-shop:3000");
  await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
  await page.getByRole("button", { name: "자율 헌팅 시작" }).click();
  await expect(page.getByText(WHY).first()).toBeVisible();
  await page.reload();
  await expect(page.getByText(WHY).first()).toBeVisible();
  await expect(page.getByLabel(NAME)).toHaveCount(0);
  await page.getByRole("button", { name: "새 헌팅" }).click();
  await expect(page.getByLabel(NAME)).toHaveValue("");
});

test("실행 기록은 도구 호출의 원문 대신 무엇을 했는지 적고, 원문은 펼쳐서 본다", async ({ page }) => {
  const run = failedRun({
    term: QUESTION,
    research_term: "SQL injection",
    source_id: "1",
    expected_source_revision: 2,
    scope: { target: "shop:80", path_prefix: "", start: "2026-12-22T03:00:00Z", end: "2026-12-22T04:00:00Z" },
    mapping: {} as HuntingRequest["mapping"],
    sourcetypes: [],
  });
  const plan = { action: "investigate", reason: "401이 몰려 있다", objective: "로그인 요청의 간격을 확인" };
  const log = (sequence: number, kind: string, tool: string, detail: string, is_error = false) => ({
    sequence,
    kind,
    created_at: "2026-12-26T03:25:27Z",
    payload: {
      stage: "hunting",
      summary: kind === "investigator_tool_use" ? `${tool} ${detail.slice(0, 60)}` : detail.slice(0, 60),
      detail: "web-login",
      payload: { tool, detail, is_error },
    },
  });
  run.events = [
    log(1, "investigator_tool_use", "plan_investigation", JSON.stringify(plan)),
    log(2, "investigator_tool_result", "plan_investigation", JSON.stringify({ saved: true })),
    log(3, "investigator_tool_use", "read_evidence", JSON.stringify({ refs: ["a:1", "a:2"] })),
    log(4, "investigator_tool_result", "read_evidence", "저장된 로그에 없는 ref입니다", true),
    log(5, "investigator_result", "", JSON.stringify(plan)),
    log(6, "investigator_tool_use", "record_observation", JSON.stringify({ summary: "**401 2건**\n\n- `a:1`" })),
    { ...log(7, "investigator_observation", "", ""), payload: { stage: "hunting", summary: "**401 2건**\n\n- `a:1`" } },
    // As runs of before have it, without words of its own.
    {
      ...log(8, "investigator_usage", "", ""),
      payload: {
        stage: "hunting",
        summary: "조사 진행: usage",
        payload: { kind: "usage", summary: "", usage: { model_calls: 2, queries: 1 } },
      },
    },
  ] as HuntingRun["events"];
  await fakeApi(page, hunting([run]));
  await page.goto(`/defensive/hunting/?run=${run.id}`);
  await page.getByText("실행 기록 · 8건").click();
  const lines = page.locator("details").filter({ hasText: "실행 기록 · 8건" }).locator("ol > li");
  await expect(lines).toHaveCount(8);
  await expect(lines.nth(0)).toContainText("조사 계획: 로그인 요청의 간격을 확인");
  await expect(lines.nth(2)).toContainText("로그 원문 2건 요청");
  await expect(lines.nth(3)).toContainText("저장된 로그에 없는 ref입니다");
  await expect(lines.nth(5).locator("> p")).toHaveText("관측 기록: 401 2건");
  await expect(lines.nth(6).locator("> p")).toContainText("a:1");
  await expect(lines.nth(7).locator("> p")).toHaveText("모델 호출 누계 2회, 로그 조회 누계 1회");
  for (const line of await lines.locator("> p").allTextContents()) expect(line).not.toMatch(/[{}*`]|_|usage/);
  await lines.nth(0).getByText("상세 기록").click();
  await expect(lines.nth(0).locator("pre")).toContainText("401이 몰려 있다");
});

test("시작하지 못한 까닭은 누른 단추 곁에 보인다", async ({ page }) => {
  const refused = "자율 헌팅에는 활성 LLM 연결이 필요합니다";
  const handle = hunting([]);
  await fakeApi(page, (call) => (call.method === "POST" ? { status: 503, json: { error: refused } } : handle(call)));
  const params = new URLSearchParams({ from: "siem", source: "1", research_term: "SQL injection", target: "shop:80" });
  await page.goto(`/defensive/hunting/?${params}`);
  await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
  const start = page.getByRole("button", { name: "자율 헌팅 시작" });

  await start.click();
  await expect(page.getByText(refused)).toBeInViewport({ ratio: 1 });

  // What the form itself refuses shows in the same place, until something is changed.
  for (const [from, until, why] of [
    ["2020-02-01T00:00", "2020-01-01T00:00", "조사 종료는 시작보다 뒤여야 합니다."],
    ["2020-03-01T00:00", "2999-01-01T00:00", "조사 종료는 지금보다 뒤일 수 없습니다."],
    ["2020-01-01T00:00", "2020-02-02T00:00", "조사 구간은 최대 31일입니다."],
  ]) {
    await page.getByLabel("조사 시작 (현지 시각)").fill(from);
    await expect(page.locator("form").getByRole("alert")).toHaveCount(0);
    await page.getByLabel("조사 종료 (현지 시각)").fill(until);
    await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
    await start.click();
    await expect(page.getByText(why)).toBeInViewport({ ratio: 1 });
  }
});

test("동향 리포트로 여는 헌팅에는 앞서 시작하지 못한 까닭이 남지 않는다", async ({ page }) => {
  const report = {
    topic_key: "kev:CVE-2026-0001",
    term: "CVE-2026-0001",
    title: "웹 서버 경로 우회",
    summary: "요약",
    reason: "악용 확인",
    priority: "high",
    kind: "kev",
    published_at: new Date().toISOString(),
    references: [{ source: "NVD", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-0001", title: "NVD" }],
  };
  const handle = hunting([]);
  await fakeApi(page, (call) => {
    const reply = handle(call);
    return call.path === "/defensive/hunts/trends"
      ? { json: { ...(reply?.json as object), reports: [report] } }
      : reply;
  });
  const params = new URLSearchParams({ from: "siem", source: "1", research_term: "SQL injection", target: "shop:80" });
  await page.goto(`/defensive/hunting/?${params}`);
  await page.getByLabel("조사 시작 (현지 시각)").fill("2020-02-01T00:00");
  await page.getByLabel("조사 종료 (현지 시각)").fill("2020-01-01T00:00");
  await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
  await page.getByRole("button", { name: "자율 헌팅 시작" }).click();
  const why = page.getByText("조사 종료는 시작보다 뒤여야 합니다.");
  await expect(why).toBeVisible();

  await page.getByRole("tab", { name: /동향/ }).click();
  await page.getByText(report.title).first().click();
  await page
    .getByRole("button", { name: /헌팅 설정/ })
    .first()
    .click();
  await expect(page.getByLabel("취약점·공격 기법 이름 (자료 검색어)")).toHaveValue(report.term);
  await expect(why).toHaveCount(0);
});

test("너무 긴 조사 질문은 말없이 자르지 않고 줄여 달라고 한다", async ({ page }) => {
  const api = await fakeApi(page, hunting([]));
  const params = new URLSearchParams({ from: "siem", source: "1", research_term: "SQL injection", target: "shop:80" });
  await page.goto(`/defensive/hunting/?${params}`);
  const question = page.getByLabel("조사 질문 (선택)");
  const long = "어제 밤 검색 요청이 실제 공격인가? ".repeat(15).trim();
  await expect(question).toBeEnabled(); // the form is locked until the connections are read
  await question.focus();
  await page.evaluate((text) => document.execCommand("insertText", false, text), long); // as pasting does
  await expect(question).toHaveValue(long);
  await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
  await page.getByRole("button", { name: "자율 헌팅 시작" }).click();
  await expect(page.getByText("각각 200자 이내로 입력해 주세요")).toBeInViewport({ ratio: 1 });
  expect(api.calls.filter((call) => call.method === "POST")).toEqual([]);
});

test("여러 줄로 적은 조사 질문은 한 줄로 이어 보낸다", async ({ page }) => {
  const api = await fakeApi(page, hunting([]));
  const params = new URLSearchParams({ from: "siem", source: "1", research_term: "SQL injection", target: "shop:80" });
  await page.goto(`/defensive/hunting/?${params}`);
  await page.getByLabel("조사 질문 (선택)").fill("어제 밤 검색 요청이\n  실제 공격인가?\n");
  await page.getByLabel(/읽기 전용 조회를 허용합니다/).check();
  await page.getByRole("button", { name: "자율 헌팅 시작" }).click();
  await expect(page.getByText(WHY).first()).toBeVisible();
  const sent = api.calls.find((call) => call.method === "POST")?.body as HuntingRequest;
  expect(sent.term).toBe("어제 밤 검색 요청이 실제 공격인가?");
});

test("자료를 모은 뒤에 실패한 실행은 모은 자료의 요약이 아니라 실패한 이유를 위쪽에 보여 준다", async ({ page }) => {
  const summary = "SQL injection 관련 공개 원문 1개를 확보했습니다.";
  const run = failedRun({
    term: QUESTION,
    research_term: "SQL injection",
    source_id: "1",
    expected_source_revision: 2,
    scope: { target: "shop:80", path_prefix: "", start: "2026-12-22T03:00:00Z", end: "2026-12-22T04:00:00Z" },
    mapping: {} as HuntingRequest["mapping"],
    sourcetypes: [],
  });
  run.error = "리서치의 출처 또는 주장 근거를 검증하지 못했습니다";
  if (!run.result) throw new Error("fixture has no result");
  run.result.research.summary = summary;
  run.result.research.sources = [
    {
      id: "r1",
      url: "https://cwe.mitre.org/data/definitions/89.html",
      title: "CWE-89",
      excerpt: "SQL injection",
      sha256: "0".repeat(64),
      fetched_at: "2026-12-22T03:00:00Z",
    },
  ];
  await fakeApi(page, hunting([run]));
  await page.goto(`/defensive/hunting/?run=${run.id}`);
  const failure = page.getByRole("alert").filter({ hasText: "검증하지 못했습니다" });
  await expect(failure).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: summary })).toHaveCount(0);
});

test("자료 조사에서 끝난 실행은 이유와 로그를 조회하지 않았음을 위쪽에 보여 준다", async ({ page }) => {
  const request: HuntingRequest = {
    term: "로그인 우회",
    source_id: "1",
    expected_source_revision: 2,
    scope: {
      target: "juice-shop:3000",
      path_prefix: "",
      start: "2026-12-26T01:25:26Z",
      end: "2026-12-26T03:25:26Z",
    },
    mapping: {} as HuntingRequest["mapping"],
    sourcetypes: [],
  };
  await fakeApi(page, hunting([failedRun(request)]));
  await page.goto("/defensive/hunting/?run=7");

  await expect(page.getByRole("alert").filter({ hasText: WHY })).toBeVisible();
  await expect(
    page.getByText("로그에서 근거를 찾기 전에 끝났습니다. 침해 여부를 확인한 결과가 아닙니다."),
  ).toBeVisible();
  await expect(page.getByText(/헌팅을 완료하지 못했습니다/)).toHaveCount(0);
});

test("일부만 확인한 헌팅은 질문별 결과와 다른 이름으로 빠진 로그를 위쪽에 보여 준다", async ({ page }) => {
  const run = failedRun({
    term: "SQL 삽입 흔적",
    source_id: "1",
    expected_source_revision: 2,
    scope: {
      target: "host.docker.internal",
      path_prefix: "",
      start: "2026-12-26T01:25:26Z",
      end: "2026-12-26T03:25:26Z",
    },
    mapping: {} as HuntingRequest["mapping"],
    sourcetypes: [],
  });
  const result = run.result;
  if (!result) throw new Error("fixture has no result");
  const assessment = (stage_id: string, status: string) => ({
    stage_id,
    status,
    summary: `${stage_id} 요약`,
    evidence_refs: [],
    known_verification_refs: [],
    missing_fields: [],
    reasons: [],
    alternatives: [],
    next_steps: [],
    rejected_observations: 0,
  });
  run.status = "partial";
  run.error = "";
  result.status = "partial";
  result.stage = "verification";
  result.investigation.other_targets = {
    events: 71,
    names: [
      { name: "juice-shop:3000", events: 64 },
      { name: "10.0.0.7", events: 5 },
    ],
    more: true,
    unnamed: 12,
  };
  result.verification = {
    status: "partial",
    summary: "단계별로 검토했습니다",
    stages: [
      assessment("web", "not_observed"),
      assessment("db", "insufficient_data"),
      assessment("host", "insufficient_data"),
    ],
    warnings: [],
    impact_confirmed: false,
  };
  // The kinds and paths a question fixes decide what "not observed" covers.
  result.design = {
    title: "SQL 삽입 시나리오",
    summary: "",
    stages: [
      {
        id: "web",
        attack_description: "검색 요청에 SQL 구문을 넣는다",
        detection_question: "검색 요청에 SQL 구문이 있는가?",
        required_fields: ["target", "path"],
        success_criteria: "",
        benign_alternatives: [],
        source_ids: [],
        event_kinds: ["web"],
        path_contains: ["/rest/products/search", "/api/Search"],
      },
    ],
  };
  const api = await fakeApi(page, hunting([run]));
  await page.goto("/defensive/hunting/?run=7");

  await expect(page.getByText("일부만 확인").first()).toBeVisible();
  await expect(page.getByText("질문 3개: 선택 범위에서 미관측 1 · 자료 부족 2")).toBeVisible();
  const other = page.getByRole("alert").filter({ hasText: "다른 대상 이름으로 기록된 71건" });
  await expect(other).toContainText("juice-shop:3000 (64건)");
  await expect(other).toContainText("다시 헌팅");
  await expect(other).toContainText("대상 이름이 적히지 않은 12건");

  // A folded question shows that it opens.
  const folded = (text: string) => page.locator("details > summary").filter({ hasText: text });
  await page.getByRole("tab", { name: "근거 판정" }).click();
  await expect(folded("db").locator("svg")).toBeVisible();

  await page.getByRole("tab", { name: "시나리오" }).click();
  await expect(folded("검색 요청에 SQL 구문이 있는가?").locator("svg")).toBeVisible();
  await expect(page.getByText("기록 종류: web")).toBeVisible();
  await expect(page.getByText("경로에 포함: /rest/products/search, /api/Search")).toBeVisible();

  // The field names start from what an OpenSearch record really has.
  await page.getByRole("button", { name: "새 헌팅" }).click();
  await page.getByLabel("로그 연결", { exact: true }).selectOption("1");
  await page.getByText("원본 로그 필드 매핑").click();
  await expect(page.getByLabel("원본 이벤트 ID")).toHaveValue("_id");
  expect(api.unexpected).toEqual([]);
});

test("다른 이름을 하나도 나눠 세지 못했으면 이름 자리를 비워 두지 않는다", async ({ page }) => {
  const run = failedRun({
    term: "SQL 삽입 흔적",
    source_id: "1",
    expected_source_revision: 2,
    scope: { target: "app.example", path_prefix: "", start: "2026-12-26T01:25:26Z", end: "2026-12-26T03:25:26Z" },
    mapping: {} as HuntingRequest["mapping"],
    sourcetypes: [],
  });
  if (!run.result) throw new Error("fixture has no result");
  run.result.investigation.other_targets = { events: 9, names: [], more: true, unnamed: 0 };
  await fakeApi(page, hunting([run]));
  await page.goto("/defensive/hunting/?run=7");
  const other = page.getByRole("alert").filter({ hasText: "다른 대상 이름으로 기록된 9건" });
  await expect(other).toContainText("이름별로 세지 못했습니다");
  await expect(other).not.toContainText("빠졌습니다:");
});
