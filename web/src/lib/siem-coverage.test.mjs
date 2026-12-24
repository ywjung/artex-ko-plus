import { coverageColumns, coverageCounts, navigatorLayer, techniqueURL } from "./siem-coverage.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const technique = (id, tactics, status = "rule") => ({ id, tactics, status, rules: [] });

test("coverageColumns lays techniques out by tactic in matrix order", () => {
  const columns = coverageColumns([
    technique("T1190", ["initial_access"], "validated"),
    technique("T1087", ["discovery"]),
    technique("T1083", ["discovery"], "detected"),
    technique("T1078", ["persistence", "initial_access"]),
    technique("T9999", [], "detected"),
    technique("T1595.002", ["reconnaissance", "not_a_tactic"]),
  ]);
  assert.deepEqual(
    columns.map((c) => [c.tactic, c.techniques.map((t) => t.id)]),
    [
      ["reconnaissance", ["T1595.002"]],
      ["initial_access", ["T1078", "T1190"]],
      ["persistence", ["T1078"]],
      ["discovery", ["T1083", "T1087"]],
      ["", ["T9999"]],
    ],
  );
  assert.deepEqual(coverageColumns([]), []);
});

test("coverageCounts counts techniques at each status", () => {
  assert.deepEqual(coverageCounts([]), { validated: 0, detected: 0, rule: 0 });
  assert.deepEqual(
    coverageCounts([technique("T1", [], "validated"), technique("T2", [], "rule"), technique("T3", [], "rule")]),
    { validated: 1, detected: 0, rule: 2 },
  );
});

test("techniqueURL links techniques and sub-techniques", () => {
  assert.equal(techniqueURL("T1190"), "https://attack.mitre.org/techniques/T1190/");
  assert.equal(techniqueURL("T1595.002"), "https://attack.mitre.org/techniques/T1595/002/");
  assert.equal(techniqueURL("t1190"), undefined);
  assert.equal(techniqueURL("T1190/../x"), undefined);
});

test("navigatorLayer has a cell for each tactic of a technique, as layer format 4.5 names them", () => {
  const names = {
    title: "커버리지",
    description: "설명",
    status: (status) => `상태:${status}`,
    rule: (name) => name.toUpperCase(),
    ruleLabel: "규칙",
  };
  const layer = navigatorLayer(
    {
      techniques: [
        { ...technique("T1190", ["initial_access"], "validated"), rules: [{ name: "sqli" }, { name: "xss" }] },
        technique("T1078", ["persistence", "initial_access"], "detected"),
        technique("T1595.002", ["not_a_tactic"]),
        technique("nonsense", ["discovery"]),
      ],
    },
    names,
  );
  assert.deepEqual(
    layer.techniques.map((t) => [t.techniqueID, t.tactic, t.score, t.comment]),
    [
      ["T1190", "initial-access", 3, "상태:validated"],
      ["T1078", "persistence", 2, "상태:detected"],
      ["T1078", "initial-access", 2, "상태:detected"],
      ["T1595.002", undefined, 1, "상태:rule"],
    ],
  );
  assert.deepEqual(layer.techniques[0].metadata, [
    { name: "규칙", value: "SQLI" },
    { name: "규칙", value: "XSS" },
  ]);
  assert.deepEqual([layer.name, layer.domain, layer.versions.layer], ["커버리지", "enterprise-attack", "4.5"]);
  // Colors and legend say the same.
  for (const cell of layer.techniques)
    assert.equal(layer.legendItems.find((item) => item.label === cell.comment).color, cell.color);
  assert.equal(layer.gradient.colors.length, 3);
});
