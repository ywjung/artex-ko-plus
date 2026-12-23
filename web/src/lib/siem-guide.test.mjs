import { GUIDE_PARTS, incidentGuides, RULE_GUIDES } from "./siem-guide.ts";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

const root = new URL("../../../", import.meta.url);

test("실습 규칙마다 대응 안내가 있고, 규칙 파일의 제목과 맞는다", () => {
  const dir = new URL("lab/practice-opensearch/siem-rules/", root);
  const titles = Object.fromEntries(
    readdirSync(dir)
      .filter((name) => name.endsWith(".yml"))
      .map((name) => [/^title: (.+)$/m.exec(readFileSync(new URL(name, dir), "utf8"))[1], name.replace(".yml", "")]),
  );
  assert.deepEqual({ ...RULE_GUIDES }, titles);
});

// The kinds the server reports (securitysource/opensearch_anomaly.go).
const kinds = [
  ...readFileSync(new URL("securitysource/opensearch_anomaly.go", root), "utf8").matchAll(/^\tAnomaly\w+ += "(\w+)"/gm),
]
  .map((m) => m[1])
  .sort();

test("안내는 두 언어 모두 확인할 것·막는 방법·오탐인 경우를 갖춘다", () => {
  for (const locale of ["ko", "zh"]) {
    const { guide: guides, anomaly } = JSON.parse(
      readFileSync(new URL(`web/messages/${locale}.json`, root), "utf8"),
    ).siem;
    const { rules, anomalies } = guides;
    assert.deepEqual(Object.keys(rules).sort(), Object.values(RULE_GUIDES).sort(), locale);
    assert.deepEqual(Object.keys(anomalies).sort(), kinds, locale);
    assert.deepEqual(Object.keys(anomaly.kind).sort(), kinds, locale);
    for (const [key, guide] of [...Object.entries(rules), ...Object.entries(anomalies)]) {
      assert.deepEqual(Object.keys(guide), [...GUIDE_PARTS], `${locale} ${key}`);
      for (const part of GUIDE_PARTS) {
        assert.ok(
          guide[part].length > 0 && guide[part].every((line) => line.trim() !== ""),
          `${locale} ${key} ${part}`,
        );
      }
    }
  }
});

test("더 멀리 간 규칙의 안내가 먼저 나오고, 실습 규칙이 아니면 작성자의 설명을 쓴다", () => {
  const rule = (name, stage, level, first) => ({ rule: name, stage, level, first: `2026-12-23T00:0${first}:00Z` });
  const incident = {
    rules: [
      rule("ARTEX practice - Scanner user agent", "recon", "medium", 0),
      rule("Web shell", "attempt", "critical", 3),
      rule("ARTEX practice - FTP directory access", "recon", "low", 1),
      rule("Nothing written", "success", "high", 4),
      rule("ARTEX practice - SQL injection attempt", "success", "high", 2),
      rule("toString", "recon", "low", 5),
    ],
  };
  const about = { "Web shell": { description: "A shell", false_positives: ["Admin tools"] } };
  assert.deepEqual(incidentGuides(incident, about), [
    { rule: "ARTEX practice - SQL injection attempt", key: "sql_injection" },
    { rule: "Web shell", about: about["Web shell"] },
    { rule: "ARTEX practice - Scanner user agent", key: "scanner_user_agent" },
    { rule: "ARTEX practice - FTP directory access", key: "ftp_directory_access" },
  ]);
  assert.equal(incidentGuides(incident).length, 3);
});
