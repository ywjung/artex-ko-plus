import { expect, type Page, test } from "@playwright/test";

import type { FindingDefense, PurpleOverview } from "../src/lib/purple-api";
import type { DefenseExecution, SecuritySource } from "../src/lib/security-api";
import type { Finding } from "../src/lib/types";
import { type ApiCall, type ApiReply, fakeApi } from "./fake-api";

// Defense validation: several findings at once from the list, and one finding with the
// connected SIEM as the default.

const source: SecuritySource = {
  id: "3",
  name: "실습 OpenSearch",
  revision: 1,
  enabled: true,
  credential_set: true,
  updated_at: "2026-12-24T00:00:00Z",
  config: {
    type: "opensearch",
    base_url: "https://siem.invalid",
    streams: [
      { kind: "audit", index: "web" },
      { kind: "alert", index: "web", findings: "artex_web" },
    ],
  } as SecuritySource["config"],
};
const splunkWithoutPassword = { ...source, id: "2", name: "비밀번호 없는 연결", credential_set: false };

const item = (id: string, over: Partial<PurpleOverview["items"][number]> = {}): PurpleOverview["items"][number] => ({
  finding_id: id,
  name: `취약점 ${id}`,
  vulnclass: "실습",
  severity: "high",
  finding_status: "pending",
  state: "unplanned",
  plan_revision: 0,
  detection: "not_tested",
  prevention: "not_tested",
  updated_at: "2026-12-24T00:00:00Z",
  execution_state: "none",
  ...over,
});

test("목록에서 여러 취약점을 골라 한 번에 방어 검증한다", async ({ page }) => {
  const items = [item("11"), item("12"), item("13")];
  let started: ApiCall | undefined;
  await fakeApi(page, (call): ApiReply | undefined => {
    if (call.path === "/purple/overview") {
      const zero = { planned: 0, validated: 0, needs_revalidation: 0, detected: 0, missed: 0, blocked: 0 };
      const none = { execution_detected: 0, execution_missed: 0, execution_blocked: 0, execution_inconclusive: 0 };
      const stats = { total_findings: 3, ...zero, execution_total: 0, ...none };
      return { json: { stats, items, total: 3, page: 1, limit: 20 } satisfies PurpleOverview };
    }
    if (call.path === "/purple/sources") return { json: { sources: [splunkWithoutPassword, source] } };
    if (call.path === "/purple/executions" && call.method === "POST") {
      started = call;
      for (const id of [0, 2]) {
        items[id] = item(items[id].finding_id, {
          execution_state: "current",
          execution_id: String(id + 1),
          execution_status: id ? "pending" : "running",
        });
      }
      return { status: 202, json: { started: 2, skipped: 0, missing: 0 } };
    }
    return undefined;
  });
  await page.goto("/function/purple/");

  await expect(page.getByRole("button", { name: "검증할 취약점을 고르세요" })).toBeDisabled();
  await page.getByRole("checkbox", { name: "이 페이지의 취약점 모두 선택" }).click();
  await page.getByRole("checkbox", { name: "취약점 #12 선택" }).click();
  await page.getByRole("button", { name: "선택한 2건 방어 검증" }).click();

  const dialog = page.getByRole("dialog", { name: "취약점 2건 방어 검증" });
  await expect(dialog.getByLabel("로그·경보 연결").locator("option")).toHaveText(["실습 OpenSearch"]);
  await expect(dialog.getByText("모델 비용이 듭니다")).toBeVisible();
  await dialog.getByRole("button", { name: "검증 시작" }).click();

  await expect(page.getByText("2건의 방어 검증을 시작했습니다.")).toBeVisible();
  expect(started?.body).toEqual({ ids: [11, 13], source_id: "3" });
  await expect(page.getByRole("link", { name: "#1 · 진행 중" })).toBeVisible();
  await expect(page.getByRole("button", { name: "검증할 취약점을 고르세요" })).toBeDisabled();
});

const finding = {
  id: "n9",
  finding_id: "9",
  task_id: "7",
  task_description: "실습 진단",
  vulnclass: "실습",
  name: "검색 SQL 삽입",
  severity: "high",
  summary: "요약",
  evidence: "HTTP 500",
  status: "pending",
  ts: "2026-12-23T01:00:00Z",
  traffic_count: 0,
} as Finding;

const plan = {
  revision: 1,
  hypothesis: "검색 요청이 경보를 남긴다",
  log_source: "",
  rule_format: "query",
  rule_text: "",
  remediation: "",
  updated_at: "2026-12-24T00:00:00Z",
} as FindingDefense["plan"];

const rule = {
  name: "검색 SQL",
  any: [{ all: [{ field: "path", op: "equals", value: "/rest/products/search", case_sensitive: false }] }],
};
const sigma = "title: '검색 SQL'\nlogsource:\n  category: artex_web\n";

function execution(endedAgo: number): DefenseExecution {
  const at = (ago: number) => new Date(Date.now() - ago).toISOString();
  return {
    id: "5",
    finding_id: "9",
    source_id: "3",
    source_kind: "splunk",
    retest_id: 8,
    correlation_id: "00000000-0000-4000-8000-000000000005",
    source_revision: 1,
    source_snapshot: source,
    plan_snapshot: plan,
    evidence_version: 0,
    source_fingerprint: "f",
    remediation_note: "",
    created_at: at(endedAgo + 60_000),
    retest: { id: 8, finding_id: 9, status: "completed", verdict: "reproduced", finished_at: at(endedAgo) },
    assessments: [],
    assessments_truncated: false,
    state: "current",
  } as unknown as DefenseExecution;
}

async function detail(
  page: Page,
  defense: Partial<FindingDefense>,
  sources: SecuritySource[],
  runs: DefenseExecution[],
) {
  const state: FindingDefense = {
    source_fingerprint: "f",
    plan,
    suggested_hypothesis: "",
    scenario: null,
    suggested_rule_format: "sigma",
    evidence_version: 0,
    validations: [],
    state: "untested",
    ...defense,
  };
  const base = "/exploration/findings/9";
  const api = await fakeApi(page, (call): ApiReply | undefined => {
    if (call.path === base) return { json: finding };
    if (call.path === `${base}/defense` && call.method === "GET") return { json: state };
    if (call.path === `${base}/defense/executions`) return { json: { executions: runs } };
    if (call.path === `${base}/defense/scenario/generate`) return { json: state };
    if (call.path === "/purple/sources") return { json: { sources } };
    if (call.method === "GET") return { json: {} };
    return undefined;
  });
  await page.goto("/function/findings/detail/?id=9&tab=defense");
  return api;
}

test("쓸 수 있는 로그 연결이 있으면 기본으로 고르고, 끝난 실행은 자동 조회를 알린다", async ({ page }) => {
  await detail(page, {}, [splunkWithoutPassword, source], [execution(60_000)]);

  await expect(page.getByLabel("1. 검증 근거 연결")).toHaveValue("splunk");
  await expect(page.getByLabel("로그·경보 연결")).toHaveValue("3");
  await expect(page.getByText(/쯤 로그를 자동으로 조회합니다/)).toBeVisible();
});

test("로그 연결이 없으면 파일로 시작하고, 자동 조회가 늦으면 이유를 확인하라고 한다", async ({ page }) => {
  await detail(page, {}, [splunkWithoutPassword], [execution(600_000)]);

  await expect(page.getByLabel("1. 검증 근거 연결")).toHaveValue("file");
  await expect(page.getByText(/자동 조회로 판정을 얻지 못했습니다/)).toBeVisible();
});

test("규칙 초안은 연결된 SIEM의 형식을 먼저 고르고, 다른 형식으로 다시 만들 수 있다", async ({ page }) => {
  const scenario = {
    state: "current",
    title: "검색 SQL 삽입",
    id: "1",
    attack_steps: [{ id: "a1", description: "검색 요청", basis: "observed", evidence: "" }],
    stages: [
      {
        id: "s1",
        attack_step_id: "a1",
        title: "검색 요청",
        equipment: [],
        log_sources: ["감사 로그"],
        required_fields: ["path"],
        rule_draft: { format: "sigma", query: sigma, rationale: "근거", filter: rule },
        benign_baseline: "",
        success_criteria: "",
        limitations: [],
      },
    ],
  } as unknown as FindingDefense["scenario"];
  const { calls } = await detail(page, { scenario }, [source], []);

  const format = page.getByLabel("규칙 형식", { exact: true }).first();
  await expect(format).toHaveValue("sigma");
  await expect(page.getByRole("button", { name: "이 형식으로 다시 생성" })).toHaveCount(0);
  await format.selectOption("spl");
  await page.getByRole("button", { name: "이 형식으로 다시 생성" }).click();
  await expect
    .poll(() => calls.find((call) => call.path.endsWith("/scenario/generate"))?.query.get("format"))
    .toBe("spl");
});
