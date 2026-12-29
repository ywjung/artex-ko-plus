import { HUNT_TOPICS, huntTopic, huntTopicURL } from "./hunt-topics.ts";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import test from "node:test";

test("a rule's name gives the attack's published name", () => {
  for (const [rule, name] of [
    ["ARTEX practice - SQL injection attempt", "SQL injection"],
    ["ARTEX practice - Cross-site scripting attempt", "cross-site scripting"],
    ["ARTEX practice - Path traversal attempt", "path traversal"],
    ["ARTEX practice - JNDI injection attempt (SigmaHQ/Florian Roth)", "JNDI"],
    ["ARTEX practice - Java code injection attempt (SigmaHQ/frack113)", "code injection"],
    ["ARTEX practice - Template injection attempt (SigmaHQ/Nasreddine Bencherchali)", "template injection"],
    ["ARTEX practice - Login failure", "brute force"],
    ["ARTEX practice - Source code folder probe (SigmaHQ/James Ahearn)", "forced browsing"],
    ["ARTEX practice - Backup or confidential file probe", "forced browsing"],
    ["Potential OS Command Injection", "command injection"],
  ]) {
    assert.equal(huntTopic([rule]), name, rule);
  }
});

test("a rule that names a CVE is looked up by it", () => {
  assert.equal(huntTopic(["SQL Injection Exploit cve-2023-34362"]), "CVE-2023-34362");
});

test("the first rule with a published name is used, and none is guessed", () => {
  assert.equal(
    huntTopic(["ARTEX practice - Scanner user agent", "ARTEX practice - SQL injection attempt"]),
    "SQL injection",
  );
  assert.equal(huntTopic(["ARTEX practice - Scanner user agent"]), "");
  assert.equal(huntTopic([]), "");
});

test("an attack attempt is preferred to the probing before it", () => {
  assert.equal(
    huntTopic(["ARTEX practice - Backup or confidential file probe", "ARTEX practice - SQL injection attempt"]),
    "SQL injection",
  );
});

test("each published name has one public page over HTTPS", () => {
  assert.equal(new Set(HUNT_TOPICS.map((topic) => topic.name)).size, HUNT_TOPICS.length);
  for (const { name, url } of HUNT_TOPICS) {
    assert.equal(new URL(url).protocol, "https:");
    assert.equal(huntTopicURL(name.toUpperCase()), url);
  }
  assert.equal(huntTopicURL("CVE-2023-34362"), "");
});

test("the practice rules about an attack are all covered", () => {
  const dir = new URL("../../../lab/practice-opensearch/siem-rules/", import.meta.url);
  const titles = readdirSync(dir)
    .filter((file) => file.endsWith(".yml"))
    .map((file) => /^title: (.+)$/m.exec(readFileSync(new URL(file, dir), "utf8"))[1]);
  assert.ok(titles.length > 0);
  for (const title of titles.filter((value) => /attempt|probe|login failure/i.test(value))) {
    assert.notEqual(huntTopic([title]), "", title);
  }
});
