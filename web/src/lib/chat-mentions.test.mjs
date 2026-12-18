import { activeMention, mentionSearch, mentionToken, selectedMentions } from "./chat-mentions.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("mention trigger supports Korean/Chinese and cursor placement without hijacking email", () => {
  assert.equal(activeMention("user@example.com", 16), null);
  assert.equal(activeMention("선택됨 @[취약점#1 X]", 14), null);
  assert.deepEqual(activeMention("보기@취약점 뒤의 글자", 6), { start: 2, end: 6, query: "취약점" });
  assert.deepEqual(activeMention("查看@漏洞 后面的文字", 5), { start: 2, end: 5, query: "漏洞" });
  assert.equal(activeMention("@취약점\n다음 줄", 9), null);
});

test("categories, Korean labels, legacy Chinese aliases, IP and keyword search", () => {
  assert.equal(mentionSearch("").categories.length, 9);
  assert.equal(mentionSearch("취").categories[0].kind, "finding");
  assert.equal(mentionSearch("취약점").kind, "finding");
  assert.equal(mentionSearch("취약점SQL 인젝션").query, "SQL 인젝션");
  assert.equal(mentionSearch("서브도메인 api").kind, "subdomain");
  assert.equal(mentionSearch("도메인 acme.com").kind, "root_domain");
  assert.equal(mentionSearch("漏").categories[0].kind, "finding");
  assert.equal(mentionSearch("漏洞").kind, "finding");
  assert.equal(mentionSearch("ip 192.0.2.1").kind, "ip");
  assert.equal(mentionSearch("엔드포인트 GET /api").query, "GET /api");
  assert.equal(mentionSearch("接口 GET /api").query, "GET /api");
  assert.equal(mentionSearch("acme.com").kind, "");
});

test("tokens roundtrip labels and removing one reference preserves its neighbors", () => {
  const first = mentionToken({ kind: "finding", id: 12, label: "제목[1]\n설명" });
  const second = mentionToken({ kind: "ip", id: 13, label: "192.0.2.1" });
  assert.equal(first, "@[취약점#12 제목(1) 설명]");
  const value = `분석 ${first} 그리고 ${second}`;
  const selected = selectedMentions(value);
  assert.equal(selected.length, 2);
  assert.equal(selected[0].kind, "finding");
  assert.equal(selected[0].id, "12");
  assert.equal(selected[0].text, "제목(1) 설명");
  assert.equal(selected[1].kind, "ip");
  const next = value.slice(0, selected[0].start) + value.slice(selected[0].start + selected[0].token.length);
  assert.equal(selectedMentions(next)[0].token, second);
});

test("legacy Chinese tokens from older conversations are still recognized", () => {
  const selected = selectedMentions("分析@[漏洞#12 同名] 与 @[子域名#7 a.example.com] @[서브도메인#8]");
  assert.deepEqual(
    selected.map((item) => [item.kind, item.id]),
    [
      ["finding", "12"],
      ["subdomain", "7"],
      ["subdomain", "8"],
    ],
  );
});
