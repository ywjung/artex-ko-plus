import { findingsHref, linkedFilters, NO_FILTERS, readPreferences, writePreferences } from "./finding-link.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

test("a list opened from a count shows just those findings", () => {
  const href = findingsHref({ status: "open", confidence: "unproven" });
  assert.equal(href, "/function/findings/?status=open&confidence=unproven");
  assert.deepEqual(linkedFilters(href.split("?")[1]), { ...NO_FILTERS, status: "open", confidence: "unproven" });
  assert.deepEqual(linkedFilters("cwe=CWE-89&task=7"), { ...NO_FILTERS, cwe: "CWE-89", task: "7" });
});

test("an address without a filter it knows leaves the saved ones", () => {
  for (const search of ["", "?", "id=3", "status=nonsense", "confidence=&retestFlag=all"])
    assert.equal(linkedFilters(search), null, search);
  assert.deepEqual(linkedFilters("status=nonsense&retestFlag=conflict"), { ...NO_FILTERS, retestFlag: "conflict" });
});

test("what was saved is read back, and what is missing or unknown becomes the default", () => {
  const saved = { filters: { ...NO_FILTERS, severity: "high", task: "7" }, view: "grouped", sort: "time" };
  assert.deepEqual(readPreferences(writePreferences(saved)), saved);
  for (const sort of ["priority", "severity", "due"])
    assert.equal(readPreferences(writePreferences({ ...saved, sort })).sort, sort);
  const defaults = { filters: NO_FILTERS, view: "flat", sort: "severity" };
  for (const raw of [null, "", "{", "null", "3", '{"view":"task","sort":1,"severity":["high"],"status":"nonsense"}'])
    assert.deepEqual(readPreferences(raw), defaults, String(raw));
});
