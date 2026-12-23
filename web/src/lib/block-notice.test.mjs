import { translateBlockNotices } from "./block-notice.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const notice = (reason) => `【ARTEX 平台管控·非目标防御】此调用被平台拦截。原因：${reason}。此操作被禁止。`;
const show = (text) => translateBlockNotices(text, (kind, reason) => `<${kind}|${reason}>`);

test("a block notice is translated and the text around it stays", () => {
  assert.equal(show(`Blocked by hook: ${notice("DELETE 요청 전송 금지")}`), "<rule|DELETE 요청 전송 금지>");
  assert.equal(show(`앞\n${notice("여러 줄\n사유。둘")}\n뒤`), "앞\n<rule|여러 줄\n사유。둘>\n뒤");
  assert.equal(show(`${notice("하나")} ${notice("둘")}`), "<rule|하나> <rule|둘>");
  assert.equal(show(notice("[模型] 운영 파일 삭제")), "<model|운영 파일 삭제>");
  assert.equal(show("HTTP/1.1 403 Forbidden"), "HTTP/1.1 403 Forbidden");
});

test("the notice is still written in the way this file reads it", () => {
  const guard = readFileSync(new URL("../../../guard/guard.go", import.meta.url), "utf8");
  const [, head, middle, tail] = guard.match(/return "(【ARTEX[^"]*)" \+\s*"([^"]*)" \+ reason \+ "([^"]*)"/);
  assert.equal(show(`${head}${middle}사유${tail}`), "<rule|사유>");
  const fixed = [...guard.matchAll(/systemBlockMessage\("([^"]+)"\)/g)].map((match) => show(notice(match[1])));
  assert.ok(fixed.includes("<cancelled|>") && fixed.includes("<notApproved|>"));
  assert.ok(
    fixed.every((shown) => !/\p{Script=Han}/u.test(shown)),
    fixed.join(" "),
  );
});
