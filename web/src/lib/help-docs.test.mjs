import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

import {
  headingSlug,
  helpDocUrl,
  helpHeadings,
  prepareHelpMarkdown,
  resolveHelpImage,
  resolveHelpLink,
  SCREEN_GUIDE_ID,
  SCREEN_HELP,
  screenHelpSection,
  searchHelp,
} from "./help-docs.ts";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const docs = JSON.parse(readFileSync(join(here, "..", "data", "help-docs.json"), "utf8"));
const tasks = JSON.parse(readFileSync(join(here, "..", "data", "help-tasks.json"), "utf8"));
const flow = JSON.parse(readFileSync(join(here, "..", "data", "help-flow.json"), "utf8"));
const cases = JSON.parse(readFileSync(join(here, "..", "data", "help-cases.json"), "utf8"));
const screenWords = JSON.parse(readFileSync(join(here, "..", "..", "messages", "ko.json"), "utf8"));
const docsDir = join(here, "..", "..", "..", "docs");

test("heading anchors follow GitHub for Korean headings", () => {
  assert.equal(headingSlug("2단계. ARTEX에 OpenSearch 연결 등록"), "2단계-artex에-opensearch-연결-등록");
  assert.equal(headingSlug("SIEM으로 쓰기: 탐지 규칙과 탐지 결과"), "siem으로-쓰기-탐지-규칙과-탐지-결과");
  assert.equal(headingSlug("3. 침해 조사"), "3-침해-조사");
});

test("headings skip code fences, drop inline markup and number repeats", () => {
  const headings = helpHeadings(
    ["# 제목", "```bash", "# 주석은 제목이 아니다", "```", "## `코드` 와 **굵게**", "## 반복", "### 반복"].join("\n"),
  );
  assert.deepEqual(
    headings.map((heading) => [heading.depth, heading.text, heading.slug]),
    [
      [1, "제목", "제목"],
      [2, "코드 와 굵게", "코드-와-굵게"],
      [2, "반복", "반복"],
      [3, "반복", "반복-1"],
    ],
  );
});

test("inline HTML is rewritten outside code fences only", () => {
  const prepared = prepareHelpMarkdown(
    ["<details>", "<summary>화면 캡처</summary>", "| a<br>b |", "</details>", "```mermaid", 'A["x<br>y"]', "```"].join(
      "\n",
    ),
  );
  assert.deepEqual(prepared.split("\n"), ["", "**화면 캡처**", "| a · b |", "", "```mermaid", 'A["x<br>y"]', "```"]);
});

test("links resolve to anchors, other guides, external sites, or nothing", () => {
  assert.deepEqual(resolveHelpLink("#7단계-방어-검증", docs), { kind: "anchor", hash: "7단계-방어-검증" });
  assert.deepEqual(resolveHelpLink("OPENSEARCH_PRACTICE_KO.md#주의", docs), {
    kind: "doc",
    id: "opensearch-practice",
    hash: "주의",
  });
  assert.deepEqual(resolveHelpLink("FINDING_DEFENSE_INVESTIGATION_KO.md", docs), {
    kind: "doc",
    id: "finding-defense-investigation",
    hash: "",
  });
  assert.deepEqual(resolveHelpLink("https://example.com/a", docs), { kind: "external", href: "https://example.com/a" });
  assert.deepEqual(resolveHelpLink("../README.md", docs), { kind: "none" });
  assert.deepEqual(resolveHelpLink("javascript:alert(1)", docs), { kind: "none" });
  assert.deepEqual(resolveHelpLink("/etc/passwd", docs), { kind: "none" });
});

test("only copied screenshots get an image URL", () => {
  assert.equal(resolveHelpImage("guide-images/a-1.jpg"), "/help-docs/guide-images/a-1.jpg");
  assert.equal(resolveHelpImage("guide-images/../../secret.png"), null);
  assert.equal(resolveHelpImage("https://example.com/a.png"), null);
});

test("help URLs encode Korean anchors", () => {
  assert.equal(helpDocUrl("opensearch-siem"), "/help/?doc=opensearch-siem");
  assert.equal(
    helpDocUrl("opensearch-siem", "7단계-방어-검증"),
    `/help/?doc=opensearch-siem#${encodeURIComponent("7단계-방어-검증")}`,
  );
});

test("every listed guide exists and its links to other guides and anchors resolve", {
  skip: !existsSync(docsDir),
}, () => {
  const anchors = new Map();
  for (const doc of docs) {
    const path = join(docsDir, doc.file);
    assert.ok(existsSync(path), `${doc.file} is listed but missing`);
    anchors.set(doc.id, new Set(helpHeadings(readFileSync(path, "utf8")).map((heading) => heading.slug)));
  }
  for (const doc of docs) {
    const text = readFileSync(join(docsDir, doc.file), "utf8");
    for (const match of text.matchAll(/(!?)\[[^\]]*\]\(([^)\s]+)\)/g)) {
      if (match[1]) {
        if (match[2].startsWith("guide-images/")) {
          assert.ok(resolveHelpImage(match[2]), `${doc.file}: ${match[2]}`);
          assert.ok(existsSync(join(docsDir, match[2])), `${doc.file}: ${match[2]} is missing`);
        }
        continue;
      }
      const target = resolveHelpLink(match[2], docs);
      if (target.kind === "anchor") {
        assert.ok(anchors.get(doc.id).has(target.hash), `${doc.file}: #${target.hash}`);
      } else if (target.kind === "doc" && target.hash) {
        assert.ok(anchors.get(target.id).has(target.hash), `${doc.file}: ${match[2]}`);
      }
    }
  }
});

// Markdown ends bold text after a bracket or a sign only where a space follows, so the
// asterisks of `**이름(선택)**에` are shown as they are.
test("no guide shows the asterisks of its bold text", { skip: !existsSync(docsDir) }, () => {
  const files = [
    join(docsDir, "..", "README.md"),
    ...readdirSync(docsDir)
      .filter((name) => name.endsWith(".md"))
      .map((name) => join(docsDir, name)),
  ];
  const shown = files.flatMap((file) => {
    const page = createElement(ReactMarkdown, { remarkPlugins: [remarkGfm] }, readFileSync(file, "utf8"));
    const words = renderToStaticMarkup(page).replace(/<(pre|code)\b[^>]*>.*?<\/\1>/gs, "");
    return [...words.matchAll(/.{0,30}\*\*.{0,20}/g)].map((match) => `${file}: ${match[0]}`);
  });
  assert.deepEqual(shown, []);
});

test("the first help screen links to sections and pictures that exist", { skip: !existsSync(docsDir) }, () => {
  const guides = new Map(docs.map((doc) => [doc.id, readFileSync(join(docsDir, doc.file), "utf8")]));
  assert.ok(flow.length > 0);
  for (const task of [...flow, ...cases, ...tasks]) {
    const anchors = helpHeadings(guides.get(task.doc) ?? "").map((heading) => heading.slug);
    assert.ok(anchors.includes(task.hash), `${task.title}: ${task.doc}#${task.hash}`);
  }
  // sync-help copies only the pictures a guide shows, so a card has to use one of them.
  for (const doc of docs.filter((item) => item.image)) {
    assert.ok(guides.get(doc.id).includes(`](guide-images/${doc.image})`), `${doc.id}: ${doc.image}`);
  }
});

test("the first help screen lists every case of the follow-along guide, in order", {
  skip: !existsSync(docsDir),
}, () => {
  const guide = docs.find((doc) => doc.id === "scenarios");
  assert.ok(guide, "the follow-along guide is not listed");
  const written = helpHeadings(readFileSync(join(docsDir, guide.file), "utf8")).filter(
    (heading) => heading.depth === 2 && heading.text.startsWith("CASE "),
  );
  assert.ok(written.length > 1);
  assert.deepEqual(
    cases.map((item) => [item.doc, item.title, item.hash]),
    written.map((heading) => [guide.id, heading.text, heading.slug]),
  );
});

// The log source that scripts/opensearch-start.sh registers: a name, not a word of the screen.
const PRACTICE_SOURCE = "실습 OpenSearch";

// The numbered steps are followed word for word, so a button or field that is renamed in the
// app has to be renamed there too.
test("the follow-along steps name what the screens really show", { skip: !existsSync(docsDir) }, () => {
  const shown = new Set();
  const collect = (value) => {
    if (typeof value === "string") {
      shown.add(value);
    } else {
      Object.values(value).forEach(collect);
    }
  };
  collect(screenWords);
  // `{n}건` on the screen is `N건` in a guide, which also leaves out a remark such as ` · 선택`.
  const names = new Set([...shown].flatMap((text) => [text, text.replace(/\{\w+\}/g, "N"), text.split(" · ")[0]]));
  const guide = docs.find((doc) => doc.id === "scenarios");
  const steps = readFileSync(join(docsDir, guide.file), "utf8").match(/^\d+\. .*$/gm);
  const bold = steps.flatMap((step) => [...step.matchAll(/\*\*(.+?)\*\*/g)].flatMap((match) => match[1].split(" → ")));
  assert.ok(bold.length > 50, "the steps name no screen");
  const unknown = bold.filter((name) => !names.has(name) && name !== PRACTICE_SOURCE);
  assert.deepEqual([...new Set(unknown)], []);
});

test("a page maps to the most specific screen section", () => {
  assert.equal(screenHelpSection("/function/tasks/"), "작업");
  assert.equal(screenHelpSection("/function/tasks/detail/"), "작업-상세");
  assert.equal(screenHelpSection("/function/purple/sources/"), "로그-연결");
  assert.equal(screenHelpSection("/function/purple/"), "공격방어-검증");
  assert.equal(screenHelpSection("/system/intercept/approvals"), "승인-기록");
  assert.equal(screenHelpSection("/system/agents/detail/"), "에이전트");
  assert.equal(screenHelpSection("/function/tasksx"), "");
  assert.equal(screenHelpSection("/"), "");
});

test("every sidebar screen has a section in the screen guide", { skip: !existsSync(docsDir) }, () => {
  const guide = docs.find((doc) => doc.id === SCREEN_GUIDE_ID);
  assert.ok(guide, "the screen guide is not listed");
  const sections = new Set(
    helpHeadings(readFileSync(join(docsDir, guide.file), "utf8"))
      .filter((heading) => heading.depth === 3)
      .map((heading) => heading.slug),
  );
  for (const [route, heading] of SCREEN_HELP) {
    assert.ok(sections.has(headingSlug(heading)), `${route}: no "${heading}" section`);
  }
  const sidebar = readFileSync(join(here, "..", "navigation", "sidebar", "sidebar-items.ts"), "utf8");
  const routes = [...sidebar.matchAll(/url: "(\/[^"]*)"/g)].map((match) => match[1]);
  assert.ok(routes.length > 20, "sidebar routes were not found");
  for (const route of routes) {
    assert.ok(
      SCREEN_HELP.some(([mapped]) => mapped === route),
      `${route} is in the sidebar but has no screen guide section`,
    );
  }
});

test("search finds sections by heading and by text, headings first", () => {
  const guides = [
    {
      id: "a",
      title: "Guide A",
      text: [
        "# Guide A",
        "intro about log sources",
        "## Log connection",
        "Register a **Splunk** or [OpenSearch](https://example.com) endpoint.",
        "```",
        "curl opensearch-secret-command",
        "```",
        "## Other",
        "nothing here",
      ].join("\n"),
    },
    { id: "b", title: "Guide B", text: "## Hunting\nPick a log connection before you start hunting." },
  ];
  const hits = searchHelp(guides, "log connection");
  assert.deepEqual(
    hits.map((hit) => [hit.doc, hit.slug]),
    [
      ["a", "log-connection"],
      ["b", "hunting"],
    ],
  );
  assert.equal(hits[0].title, "Guide A");
  assert.equal(hits[0].heading, "Log connection");

  // Markdown syntax is stripped from the snippet and matching ignores case.
  const [hit] = searchHelp(guides, "OPENSEARCH endpoint");
  assert.equal(hit.slug, "log-connection");
  assert.equal(hit.snippet, "Register a Splunk or OpenSearch endpoint.");

  // List markers, emphasis and table rules do not leak into the snippet.
  const [listed] = searchHelp(
    [
      {
        id: "d",
        title: "D",
        text: "## Flow\n- **Requests** pass the proxy.\n\n| a | b |\n| --- | :---: |\n| one | two |",
      },
    ],
    "proxy",
  );
  assert.equal(listed.snippet, "Requests pass the proxy. a b one two");

  // An asterisk in code is part of a name, not emphasis.
  const [named] = searchHelp(
    [{ id: "e", title: "E", text: "## Pattern\nPick `practice-juice-shop-*` and **then** save." }],
    "pick",
  );
  assert.equal(named.snippet, "Pick practice-juice-shop-* and then save.");

  // Text above the first heading belongs to the guide's top section.
  assert.deepEqual(
    searchHelp(guides, "intro").map((entry) => entry.slug),
    ["guide-a"],
  );
  // Code blocks are not searched; every word has to be present; blank finds nothing.
  assert.deepEqual(searchHelp(guides, "opensearch-secret-command"), []);
  assert.deepEqual(searchHelp(guides, "splunk hunting"), []);
  assert.deepEqual(searchHelp(guides, "   "), []);
  assert.equal(searchHelp(guides, "log", 1).length, 1);
});

test("search shortens a long section around the first match", () => {
  const text = `## Long\n${"filler ".repeat(60)}needle ${"tail ".repeat(60)}`;
  const [hit] = searchHelp([{ id: "c", title: "C", text }], "needle");
  assert.ok(hit.snippet.startsWith("…") && hit.snippet.endsWith("…"));
  assert.ok(hit.snippet.includes("needle"));
  assert.ok(hit.snippet.length <= 142);
});
