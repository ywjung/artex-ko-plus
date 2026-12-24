import { proofCounts, reportFileName, severityCounts, withoutTitle } from "./task-report.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("심각도마다 건수와 처리한 건수를 세고, 모르는 심각도는 있을 때만 미평가로 센다", () => {
  const known = [
    { severity: "critical", status: "fixed" },
    { severity: "critical", status: "pending" },
    { severity: "low", status: "resolved" },
  ];
  assert.deepEqual(severityCounts(known), [
    { severity: "critical", total: 2, handled: 1 },
    { severity: "high", total: 0, handled: 0 },
    { severity: "medium", total: 0, handled: 0 },
    { severity: "low", total: 1, handled: 1 },
  ]);
  assert.deepEqual(severityCounts([...known, { severity: "info", status: "ignored" }]).at(-1), {
    severity: "unknown",
    total: 1,
    handled: 0,
  });
});

test("재현 여부와 재검증 결과를 따로 세고, 기록이 없는 것을 재현 확인으로 세지 않는다", () => {
  const counts = proofCounts([
    { confidence: "observed", report_stale: true, retest: { verdict: "reproduced", at: "" } },
    {
      confidence: "inferred",
      report_stale: false,
      report_unversioned: true,
      retest: { verdict: "inconclusive", at: "" },
    },
    { confidence: "", report_stale: false },
  ]);
  assert.deepEqual(counts, {
    observed: 1,
    inferred: 1,
    none: 1,
    retested: 2,
    reproduced: 1,
    fixed: 0,
    inconclusive: 1,
    stale: 1,
    unversioned: 1,
  });
});

test("상세 보고서의 제목 한 줄만 뺀다", () => {
  assert.equal(withoutTitle("\n# 제목\r\n\n## 개요\n# 둘째"), "\n## 개요\n# 둘째");
  assert.equal(withoutTitle("## 개요\n본문"), "## 개요\n본문");
  assert.equal(withoutTitle("#태그"), "#태그");
  assert.equal(withoutTitle("# 제목뿐"), "");
});

test("파일 이름은 작업과 날짜로 짓고, 쓸 수 없는 글자를 넣지 않는다", () => {
  const made = new Date(2026, 11, 3, 0, 10);
  assert.equal(
    reportFileName({ id: 1, title: "OWASP Juice Shop 모의해킹 (http://a.b:3000/)" }, made, "md"),
    "보고서_작업1_OWASP-Juice-Shop-모의해킹-a.b-3000_20261203.md",
  );
  assert.equal(reportFileName({ id: 2, title: '../..\\"<>|' }, made, "html"), "보고서_작업2_20261203.html");
  // A file name holds 255 bytes, and a Korean letter takes three.
  const long = reportFileName({ id: 1234567, title: "가".repeat(300) }, made, "html");
  assert.ok(Buffer.byteLength(long) < 255, long);
});
