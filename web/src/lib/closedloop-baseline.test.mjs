import { baselineRule } from "./closedloop-baseline.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

const filter = (name) => ({
  name,
  any: [{ all: [{ field: "path", op: "equals", value: "/x", case_sensitive: false }] }],
});
const stage = (query, rule) => ({ rule_draft: { format: rule ? "sigma" : "spl", query, rationale: "", filter: rule } });
const scenario = (state, ...stages) => ({ state, stages });
const plan = (rule_format, rule_text) => ({ rule_format, rule_text });

test("an event filter plan is the baseline", () => {
  assert.deepEqual(
    baselineRule({ plan: plan("event_filter", JSON.stringify(filter("a"))), scenario: null }),
    filter("a"),
  );
  assert.equal(baselineRule({ plan: plan("event_filter", "{"), scenario: null }), null);
});

test("a plan copied from a Sigma draft starts from the conditions of that draft", () => {
  const drafts = scenario("current", stage("one", filter("a")), stage("two", filter("b")));
  assert.deepEqual(baselineRule({ plan: plan("sigma", "two\n"), scenario: drafts }), filter("b"));
  assert.deepEqual(baselineRule({ plan: plan("query", ""), scenario: drafts }), filter("a"));
  assert.equal(baselineRule({ plan: plan("sigma", "edited by hand"), scenario: drafts }), null);
});

test("an outdated or Splunk draft gives none", () => {
  assert.equal(
    baselineRule({ plan: plan("sigma", "one"), scenario: scenario("stale", stage("one", filter("a"))) }),
    null,
  );
  assert.equal(baselineRule({ plan: plan("query", "one"), scenario: scenario("current", stage("one")) }), null);
  assert.equal(baselineRule({ plan: null, scenario: null }), null);
});
