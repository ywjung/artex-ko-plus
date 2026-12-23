import { expect, type Page, test } from "@playwright/test";

import type { DuplicateGroup, Finding } from "../src/lib/types";
import { type ApiCall, type ApiReply, fakeApi } from "./fake-api";

// The findings list against a fake API that keeps the state of each finding.

const NAMES = [
  "/ftp 디렉터리 목록 노출",
  "/ftp/acquisitions.md 기밀 문서 노출",
  "/rest/user/login SQL Injection",
  "상품 리뷰 저장형 XSS",
];

function backend() {
  const findings: Finding[] = NAMES.map((name, index) => ({
    id: `n${index + 1}`,
    finding_id: String(index + 1),
    task_id: "7",
    task_description: "실습 진단",
    vulnclass: "실습",
    name,
    severity: index === 1 ? "high" : "medium",
    summary: name,
    evidence: "HTTP 200",
    status: "pending",
    ts: "2026-12-23T01:00:00Z",
    traffic_count: 0,
  })) as Finding[];
  let distinct = false;
  const groups = (): DuplicateGroup[] => {
    const open = findings.slice(0, 2).filter((finding) => finding.status !== "duplicate");
    if (distinct || open.length < 2) return [];
    return [
      {
        task_id: 7,
        path: "/ftp",
        keep_id: 2,
        findings: open.map((finding) => ({
          id: Number(finding.finding_id),
          name: finding.name ?? "",
          vulnclass: finding.vulnclass,
          severity: finding.severity,
          status: finding.status,
          created_at: finding.ts,
        })),
      },
    ];
  };
  const handle = (call: ApiCall): ApiReply | undefined => {
    const base = "/exploration/findings";
    if (call.method === "GET") {
      if (call.path === base) return { json: { items: findings, total: findings.length, page: 1, page_size: 20 } };
      if (call.path === `${base}/stats`)
        return {
          json: {
            total: findings.length,
            pending: findings.filter((finding) => finding.status === "pending").length,
            critical: 0,
            high: 1,
            medium: 3,
            low: 0,
            vulnclasses: ["실습"],
            tasks: [{ id: 7, name: "실습 진단", description: "", count: findings.length }],
          },
        };
      if (call.path === `${base}/duplicates`) return { json: { groups: groups() } };
      if (call.path === `${base}/retests/active`) return { json: { retests: [] } };
    }
    const id = call.path.match(/^\/exploration\/findings\/(\d+)$/)?.[1];
    if (call.method === "PATCH" && id) {
      const finding = findings[Number(id) - 1];
      Object.assign(finding, call.body);
      return { json: finding };
    }
    if (call.method === "POST" && call.path === `${base}/duplicates/distinct`) {
      distinct = true;
      return { json: { ok: true } };
    }
    return undefined;
  };
  return { findings, handle };
}

async function open(page: Page) {
  const state = backend();
  const api = await fakeApi(page, state.handle);
  await page.goto("/function/findings/");
  await expect(page.getByText(NAMES[2]).first()).toBeVisible();
  return { ...state, ...api };
}

test("중복 후보에서 남길 것을 고르면 나머지만 중복이 된다", async ({ page }) => {
  const { findings, calls, unexpected } = await open(page);
  await page.getByRole("button", { name: /중복 후보 1묶음 · 취약점 2건/ }).click();
  const group = page.getByRole("region", { name: /중복 후보/ });
  await expect(group.getByText("/ftp", { exact: true })).toBeVisible();
  await expect(group.getByRole("radio", { name: NAMES[1] })).toBeChecked();

  await group.getByRole("radio", { name: NAMES[0] }).click();
  await group.getByRole("button", { name: "#1만 남기고 1건을 중복으로 표시" }).click();
  await expect(page.getByRole("button", { name: /중복 후보/ })).toHaveCount(0);
  expect(findings.map((finding) => finding.status)).toEqual(["pending", "duplicate", "pending", "pending"]);
  expect(calls.filter((call) => call.method === "PATCH")).toHaveLength(1);
  await expect(page.locator("tr").filter({ hasText: NAMES[1] })).toContainText("중복");
  expect(unexpected).toEqual([]);
});

test("서로 다른 취약점이라고 하면 아무 상태도 바꾸지 않고 제안이 사라진다", async ({ page }) => {
  const { findings, calls, unexpected } = await open(page);
  await page.getByRole("button", { name: /중복 후보/ }).click();
  await page.getByRole("button", { name: "서로 다른 취약점" }).click();
  await expect(page.getByRole("button", { name: /중복 후보/ })).toHaveCount(0);
  expect(calls.find((call) => call.path.endsWith("/distinct"))?.body).toEqual({ ids: [1, 2] });
  expect(findings.every((finding) => finding.status === "pending")).toBe(true);
  expect(unexpected).toEqual([]);
});
