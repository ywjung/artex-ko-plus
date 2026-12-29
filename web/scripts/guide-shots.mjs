// Takes the numbered pictures used by the guides in ../docs, so they can be
// taken again after a screen changes. Not part of the build.
//
//   GUIDE_BASE=http://127.0.0.1:8792 GUIDE_KEY=<설치 폴더>/.local-runtime/jwt.key \
//     node scripts/guide-shots.mjs [이름 …]        without names: every picture
//   GUIDE_OUT=<폴더>             write somewhere else than ../docs/guide-images
//   PLAYWRIGHT_CHANNEL=chrome    use the installed Google Chrome
//
// Use a separate installation filled with practice data (docs/INSTALL_GUIDE_KO.md):
// whatever is on its screens ends up in a public document. The script signs
// itself a 30-minute login with that installation's key, opens screens and
// dialogs, and fills in example values. It never saves, sends or deletes.

import { chromium } from "@playwright/test";

import { createHmac } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const base = (process.env.GUIDE_BASE ?? "").replace(/\/$/, "");
if (!base || !process.env.GUIDE_KEY) {
  console.error("GUIDE_BASE 와 GUIDE_KEY 가 필요합니다. 파일 머리의 설명을 보세요.");
  process.exit(2);
}
const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(process.env.GUIDE_OUT ?? join(here, "..", "..", "docs", "guide-images"));
mkdirSync(out, { recursive: true });

const button = (name) => (page) => page.getByRole("button", { name }).first();
const tab = (name) => (page) => page.getByRole("tab", { name, exact: true });
const text = (value) => (page) => page.getByText(value).first();
const menu = (name) => (page) =>
  page
    .locator('[data-slot="sidebar"]')
    .getByText(name, { exact: true })
    .first()
    .locator("xpath=ancestor-or-self::*[self::a or self::button][1]");
// The box around a heading or label: the nearest card, or n levels up.
const card = (value) => (page) =>
  page
    .getByText(value)
    .first()
    .locator(
      'xpath=ancestor::*[@data-slot="card" or (contains(concat(" ",@class," ")," border ") and contains(@class,"rounded"))][1]',
    );
const up = (value, levels) => (page) => page.getByText(value).first().locator(`xpath=ancestor::*[${levels}]`);
const field = (label) => (page) => page.getByLabel(label).first();
const holder = (placeholder) => (page) => page.getByPlaceholder(placeholder).first();
const click = (target) => async (page) => {
  await target(page).click();
};
const steps =
  (...actions) =>
  async (page) => {
    for (const action of actions) await action(page);
  };
const fill = (target, value) => async (page) => {
  await target(page).fill(value);
};
const show = (target) => async (page) => {
  await target(page).evaluate((element) => {
    element.style.scrollMarginTop = "24px";
    element.scrollIntoView({ block: "start" });
  });
};

// name: file name without .jpg, path: screen, act: what to open first,
// marks: numbered boxes in reading order, main: without the sidebar.
const SHOTS = [
  // 처음 시작하기
  {
    name: "start-password",
    path: "/setup/",
    guest: true,
    marks: [field("새 비밀번호"), field("비밀번호 확인"), button("비밀번호 설정 후 로그인")],
  },
  {
    name: "start-dashboard",
    path: "/dashboard/",
    marks: [
      menu("Offensive"),
      menu("Defensive"),
      menu("Closed-loop"),
      menu("도움말"),
      card("공격 결과와 방어 결과를 같은 근거로 연결"),
    ],
  },
  { name: "start-llm", path: "/system/llm/", marks: [menu("LLM"), button("새로 만들기")] },
  {
    name: "start-llm-form",
    path: "/system/llm/",
    act: steps(
      click(button("새로 만들기")),
      fill(holder("예: 기본 진단 모델"), "기본 진단 모델"),
      fill(holder("claude-opus-4-8"), "claude-opus-4-8"),
    ),
    marks: [
      holder("예: 기본 진단 모델"),
      (page) => page.getByRole("dialog").getByRole("combobox").first(),
      holder("claude-opus-4-8"),
      holder("sk-…"),
      button("연결 테스트"),
      (page) => page.getByRole("dialog").getByRole("button", { name: "새로 만들기" }),
    ],
  },
  { name: "start-task-list", path: "/function/tasks/", marks: [menu("작업"), button("새 작업")] },
  {
    name: "start-task-new",
    path: "/function/tasks/",
    act: steps(
      click(button("새 작업")),
      fill(holder("알아보기 쉬운 이름을 지어 주세요"), "Juice Shop 실습"),
      fill(holder("테스트 대상과 배경"), "실습용 OWASP Juice Shop. http://juice-shop:3000 하나만 대상으로 합니다."),
      fill(
        holder("무엇을 달성할지"),
        "인증 우회, SQL Injection, 접근 제어 문제를 찾아 재현 근거와 함께 기록합니다. 다른 호스트와 포트는 시험하지 않습니다.",
      ),
    ),
    size: { width: 1240, height: 1060 },
    marks: [
      holder("알아보기 쉬운 이름을 지어 주세요"),
      holder("테스트 대상과 배경"),
      holder("무엇을 달성할지"),
      (page) => page.getByRole("dialog").getByRole("button", { name: "생성" }),
    ],
  },
  {
    name: "start-task-session",
    path: "/function/tasks/detail/?id=1",
    marks: [(page) => page.getByRole("tablist").first(), up("작업 합계", 3), holder("메인 에이전트에게 메시지 보내기")],
  },
  {
    name: "start-task-graph",
    path: "/function/tasks/detail/?id=1&tab=paths",
    act: click(tab("탐색 경로")),
    wait: 1500,
    marks: [tab("탐색 경로"), card("의도 체인")],
  },
  {
    name: "start-task-report",
    path: "/function/tasks/detail/?id=1&tab=report",
    marks: [tab("보고서"), up("처리함", 3), button("내려받기")],
  },

  // 결과 읽고 분석하기
  {
    name: "read-findings",
    path: "/function/findings/",
    size: { width: 1440, height: 860 },
    main: true,
    marks: [
      card("재현 확인"),
      card("기한 지남"),
      (page) => page.getByText("재현 여부 전체").first().locator("xpath=.."),
      (page) => page.locator("tbody tr").first(),
      button("내보내기"),
    ],
  },
  {
    name: "read-finding",
    path: "/function/findings/detail/?id=19",
    size: { width: 1440, height: 980 },
    main: true,
    marks: [
      card("요약"),
      card("증거 / PoC"),
      card("취약점 재검증"),
      up("심각도 등급", 1),
      up("처리 상태", 1),
      up("CVSS 3.1", 1),
      card("변경 이력"),
    ],
  },
  {
    name: "read-finding-status",
    path: "/function/findings/detail/?id=26",
    size: { width: 1440, height: 860 },
    main: true,
    act: click((page) => page.getByText("처리 중").last()),
    marks: [(page) => page.getByRole("menu").or(page.getByRole("listbox")).first()],
  },
  {
    name: "read-finding-defense",
    path: "/function/findings/detail/?id=19",
    size: { width: 1240, height: 980 },
    main: true,
    act: click(tab("방어 검증")),
    marks: [tab("방어 검증"), card("1. 공격·탐지 시나리오"), card("2. 방어 계획")],
  },
  {
    name: "read-export",
    path: "/function/findings/",
    act: click(button("내보내기")),
    marks: [up("현재 필터 결과 내보내기", 2), up("Markdown 통합 보고서", 2)],
  },
  {
    name: "read-report-findings",
    path: "/function/tasks/detail/?id=2&tab=report",
    size: { width: 1240, height: 860 },
    main: true,
    act: show(text(/^취약점 \d+건$/)),
    marks: [button("모두 펼치기")],
  },
  {
    name: "read-gaps",
    path: "/function/purple/",
    main: true,
    wait: 2500,
    marks: [card("ARTEX · 증거 기반 방어 검증"), card("로그에는 있지만 탐지 규칙에 걸리지 않는 취약점")],
  },
  {
    name: "read-siem-top",
    path: "/defensive/siem/",
    size: { width: 1440, height: 900 },
    main: true,
    wait: 3500,
    marks: [up("출발지 IP", 3), card("로그 수집"), card("감사 로그 집계에서 평소와 다른")],
  },
  {
    name: "read-siem-triage",
    path: "/defensive/siem/",
    size: { width: 1440, height: 900 },
    main: true,
    act: steps((page) => page.waitForTimeout(3000), show(card("이 기간의 탐지 결과를 규칙과 출발지별로 묶었습니다"))),
    marks: [],
  },
  {
    name: "read-siem-risk",
    path: "/defensive/siem/",
    size: { width: 1440, height: 900 },
    main: true,
    act: steps((page) => page.waitForTimeout(3000), show(card("출발지별 위험도"))),
    marks: [],
  },
  {
    name: "read-siem-incident",
    path: "/defensive/siem/",
    size: { width: 1440, height: 900 },
    main: true,
    act: steps((page) => page.waitForTimeout(3000), show(card("한 출발지의 탐지가 1시간 넘게 끊기지 않고"))),
    marks: [],
  },

  // 화면별 사용 안내
  { name: "screen-dashboard", path: "/dashboard/", size: { width: 1440, height: 1000 } },
  { name: "screen-offensive", path: "/offensive/", size: { width: 1440, height: 900 } },
  { name: "screen-tasks", path: "/function/tasks/", size: { width: 1440, height: 560 } },
  {
    name: "screen-task-overview",
    path: "/function/tasks/detail/?id=1&tab=overview",
    size: { width: 1440, height: 900 },
    main: true,
  },
  {
    name: "screen-task-accounts",
    path: "/function/tasks/detail/?id=1&tab=overview",
    size: { width: 1240, height: 620 },
    main: true,
    act: show(card("시험 계정")),
    marks: [button("계정 추가")],
  },
  {
    name: "screen-assets",
    path: "/function/assets/",
    act: click((page) => page.getByText("엔드포인트").first()),
    size: { width: 1440, height: 860 },
  },
  { name: "screen-findings", path: "/function/findings/", size: { width: 1440, height: 900 } },
  { name: "screen-finding-detail", path: "/function/findings/detail/?id=20", size: { width: 1440, height: 900 } },
  { name: "screen-traffic", path: "/function/traffic/", size: { width: 1440, height: 700 } },
  { name: "screen-siem", path: "/defensive/siem/", size: { width: 1440, height: 1000 }, wait: 3500 },
  { name: "screen-hunting", path: "/defensive/hunting/", size: { width: 1440, height: 1000 } },
  {
    name: "screen-sources",
    path: "/function/purple/sources/",
    size: { width: 1440, height: 900 },
    marks: [card("연결 추가"), up("저장된 연결", 2), button("연결 테스트"), button("스트림 확인")],
  },
  { name: "screen-closed-loop", path: "/closed-loop/", size: { width: 1440, height: 900 } },
  { name: "screen-purple", path: "/function/purple/", size: { width: 1440, height: 900 }, wait: 2500 },
  { name: "screen-chat", path: "/chat/", size: { width: 1440, height: 780 } },
  {
    name: "screen-commands",
    path: "/function/commands/",
    size: { width: 1240, height: 640 },
    marks: [holder("도구 / 인자 검색"), holder("작업 ID"), button("통계"), (page) => page.locator("tbody tr").first()],
  },
  {
    name: "screen-llm-records",
    path: "/function/llm-records/",
    size: { width: 1240, height: 420 },
    marks: [(page) => page.getByRole("switch").first(), button("작업 대화 삭제")],
  },
  {
    name: "screen-sync",
    path: "/function/sync/",
    size: { width: 1240, height: 640 },
    marks: [holder("http://<호스트>:8082/mcp"), holder("ssk_"), button("저장하고 활성화")],
  },
  {
    name: "screen-workspace",
    path: "/function/workspace/",
    size: { width: 1240, height: 520 },
    marks: [button("새 폴더"), button("업로드"), (page) => page.locator("tbody tr").first()],
  },
  { name: "screen-help", path: "/help/", size: { width: 1440, height: 900 } },
  {
    name: "screen-llm",
    path: "/system/llm/",
    size: { width: 1240, height: 420 },
    marks: [button("순환 설정"), button("새로 만들기"), tab("재시도와 백오프")],
  },
  {
    name: "screen-agents",
    path: "/system/agents/",
    size: { width: 1440, height: 780 },
    marks: [button("새 에이전트"), up("플래너", 3)],
  },
  {
    name: "screen-mcp",
    path: "/system/mcp/",
    size: { width: 1240, height: 480 },
    marks: [up("MCP 추가", 1), (page) => page.getByRole("switch").first(), up("노출 범위", 1)],
  },
  {
    name: "screen-skills",
    path: "/system/skills/",
    size: { width: 1240, height: 620 },
    marks: [button("새 스킬"), button("압축 파일 업로드"), text("autonomous-diagnosis")],
  },
  {
    name: "screen-tools",
    path: "/system/tools/",
    size: { width: 1240, height: 700 },
    marks: [tab("시스템 도구"), tab("사용자 정의 도구"), holder("도구 이름, 설명")],
  },
  {
    name: "screen-notify",
    path: "/system/notify/",
    size: { width: 1240, height: 860 },
    marks: [(page) => page.getByRole("switch").first(), card("전역 설정"), up("채널 추가", 1), tab("전송 기록")],
  },
  {
    name: "screen-notify-channel",
    path: "/system/notify/",
    size: { width: 1240, height: 1100 },
    act: click(text("채널 추가")),
    marks: [],
  },
  { name: "screen-intercept", path: "/system/intercept/", size: { width: 1440, height: 900 } },
  {
    name: "screen-asset-block",
    path: "/system/intercept/assets/",
    size: { width: 1240, height: 560 },
    marks: [
      (page) => page.getByTestId("network-state"),
      button("규칙 추가"),
      (page) => page.getByRole("switch").first(),
    ],
  },
  {
    name: "screen-approvals",
    path: "/system/intercept/approvals/",
    size: { width: 1240, height: 560 },
    marks: [up("모든 상태", 1), up("모든 출처", 1)],
  },
  {
    name: "screen-logs",
    path: "/system/logs/",
    size: { width: 1240, height: 620 },
    marks: [holder("필터 (텍스트 / tag)"), button("warn"), button("일시정지")],
  },
  {
    name: "screen-access",
    path: "/system/access/",
    size: { width: 1440, height: 900 },
    marks: [up("포워더 실행 중", 2), holder("192.168.0.10 또는"), button("추가")],
  },
  { name: "screen-audit", path: "/system/audit/", size: { width: 1440, height: 700 } },
  { name: "screen-settings", path: "/system/settings/", size: { width: 1440, height: 900 } },
];

const enc = (value) => Buffer.from(value).toString("base64url");
const now = Math.floor(Date.now() / 1000);
const message = `${enc('{"alg":"HS256","typ":"JWT"}')}.${enc(JSON.stringify({ sub: "ARTEX", iat: now, exp: now + 1800 }))}`;
const key = readFileSync(process.env.GUIDE_KEY, "utf8").trim();
const token = `${message}.${createHmac("sha256", key).update(message).digest("base64url")}`;

const size = { width: 1240, height: 780 };
const browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL || undefined });
const options = {
  viewport: size,
  deviceScaleFactor: 1.5,
  locale: "ko-KR",
  timezoneId: "Asia/Seoul",
  colorScheme: "light",
  reducedMotion: "reduce",
};
const member = await browser.newContext(options);
await member.addCookies([
  {
    name: `artex_session${new URL(base).port && `_${new URL(base).port}`}`,
    value: token,
    url: new URL("/api", base).href,
    httpOnly: true,
    sameSite: "Strict",
  },
]);
await member.addInitScript(() => localStorage.setItem("artex_signed_in", "ARTEX"));
const guest = await browser.newContext(options);

// Boxes are drawn over the page rather than on the picture, so they follow the
// real position of each control.
function draw(boxes) {
  const layer = document.createElement("div");
  layer.style.cssText = "position:fixed;inset:0;z-index:2147483647;pointer-events:none";
  for (const [index, box] of boxes.entries()) {
    const pad = 4;
    const left = Math.max(2, box.x - pad);
    const top = Math.max(2, box.y - pad);
    const right = Math.min(innerWidth - 2, box.x + box.width + pad);
    const bottom = Math.min(innerHeight - 2, box.y + box.height + pad);
    const frame = document.createElement("div");
    frame.style.cssText = `position:absolute;left:${left}px;top:${top}px;width:${right - left}px;height:${bottom - top}px;border:3px solid #e11d48;border-radius:10px;box-sizing:border-box`;
    const badge = document.createElement("div");
    badge.textContent = String(index + 1);
    // Top right: field labels start above the left corner.
    badge.style.cssText = `position:absolute;left:${Math.min(innerWidth - 30, right - 15)}px;top:${Math.max(4, top - 13)}px;width:26px;height:26px;border-radius:13px;background:#e11d48;color:#fff;font:700 15px/26px sans-serif;text-align:center;box-shadow:0 0 0 2px #fff`;
    layer.append(frame, badge);
  }
  document.body.append(layer);
}

async function take(shot) {
  const page = await (shot.guest ? guest : member).newPage();
  try {
    if (shot.size) await page.setViewportSize(shot.size);
    await page.goto(base + shot.path, { waitUntil: "domcontentloaded" });
    await page.waitForTimeout(2500);
    page.setDefaultTimeout(5000);
    if (shot.act) await shot.act(page);
    await page.evaluate(() => document.activeElement?.blur());
    await page.waitForTimeout(shot.wait ?? 700);
    const boxes = [];
    for (const [index, mark] of (shot.marks ?? []).entries()) {
      const target = mark(page);
      await target.waitFor().catch(() => {
        throw new Error(`${index + 1}번 표시를 찾지 못했습니다`);
      });
      boxes.push(await target.boundingBox());
    }
    const view = page.viewportSize();
    // A number that is off the picture or under another one is a caption nobody can follow.
    for (const [index, box] of boxes.entries()) {
      if (box.y >= view.height || box.x >= view.width || box.y + box.height <= 0) {
        throw new Error(`${index + 1}번 표시가 그림 밖에 있습니다`);
      }
      const under = boxes.findIndex(
        (other, i) =>
          i > index && Math.abs(other.x + other.width - box.x - box.width) < 20 && Math.abs(other.y - box.y) < 20,
      );
      if (under > 0) throw new Error(`${index + 1}번과 ${under + 1}번 표시가 겹칩니다`);
    }
    await page.evaluate(draw, boxes);
    const edge = shot.main ? ((await page.locator('[data-slot="sidebar-inset"]').boundingBox())?.x ?? 0) : 0;
    const clip = { x: edge, y: 0, width: view.width - edge, height: view.height };
    await page.screenshot({ path: join(out, `${shot.name}.jpg`), type: "jpeg", quality: 80, clip });
    return true;
  } catch (error) {
    console.error(`${shot.name}: ${error.message.split("\n")[0]}`);
    return false;
  } finally {
    await page.close();
  }
}

const names = process.argv.slice(2);
const queue = SHOTS.filter((shot) => !names.length || names.includes(shot.name));
const total = queue.length;
let failed = names.filter((name) => !SHOTS.some((shot) => shot.name === name)).length;
await Promise.all(
  Array.from({ length: 4 }, async () => {
    for (let shot = queue.shift(); shot; shot = queue.shift()) {
      if (!(await take(shot))) failed += 1;
    }
  }),
);
await browser.close();
console.log(`${total - failed}/${total} 장을 ${out} 에 저장했습니다.`);
process.exit(failed ? 1 : 0);
