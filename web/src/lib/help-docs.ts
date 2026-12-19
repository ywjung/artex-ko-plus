// Pure helpers for the in-app help page. The guides are the Markdown files in
// docs/, written for GitHub, so anchors and relative links follow GitHub's rules.

export interface HelpDoc {
  id: string;
  file: string;
  group: string;
  title: string;
  summary: string;
}

export interface HelpHeading {
  // 1-based line of the heading, which is how the renderer finds its anchor.
  line: number;
  depth: number;
  text: string;
  slug: string;
}

export type HelpLinkTarget =
  | { kind: "anchor"; hash: string }
  | { kind: "doc"; id: string; hash: string }
  | { kind: "external"; href: string }
  | { kind: "none" };

export const HELP_ASSET_BASE = "/help-docs";

// GitHub's heading anchor: lower case, punctuation dropped, spaces to hyphens.
export function headingSlug(text: string): string {
  return text
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\p{M}_\- ]/gu, "")
    .replace(/ /g, "-");
}

function plainHeading(source: string): string {
  return source
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/[*`]/g, "")
    .trim();
}

function outsideFences(markdown: string, visit: (line: string, index: number) => string): string {
  let fence = "";
  return markdown
    .split("\n")
    .map((line, index) => {
      const marker = /^\s*(```+|~~~+)/.exec(line)?.[1] ?? "";
      if (fence) {
        if (marker.startsWith(fence)) {
          fence = "";
        }
        return line;
      }
      if (marker) {
        fence = marker.slice(0, 3);
        return line;
      }
      return visit(line, index);
    })
    .join("\n");
}

// Headings in document order. A repeated heading gets GitHub's "-1", "-2" suffix.
export function helpHeadings(markdown: string): HelpHeading[] {
  const headings: HelpHeading[] = [];
  const seen = new Map<string, number>();
  outsideFences(markdown, (line, index) => {
    const match = /^(#{1,6})\s+(.+?)\s*#*\s*$/.exec(line);
    if (match) {
      const text = plainHeading(match[2]);
      const base = headingSlug(text);
      const count = seen.get(base) ?? 0;
      seen.set(base, count + 1);
      headings.push({ line: index + 1, depth: match[1].length, text, slug: count ? `${base}-${count}` : base });
    }
    return line;
  });
  return headings;
}

// The guides use a little inline HTML that the Markdown renderer would print as
// text: collapsible sections and line breaks inside table cells.
export function prepareHelpMarkdown(markdown: string): string {
  return outsideFences(markdown, (line) =>
    line
      .replace(/^\s*<\/?details>\s*$/i, "")
      .replace(/^\s*<summary>(.*?)<\/summary>\s*$/i, "**$1**")
      .replace(/<br\s*\/?>/gi, " · "),
  );
}

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

// Where a link inside a guide should go. Links to files that are not part of the
// in-app help (repository files outside the guide list) have no target here.
export function resolveHelpLink(href: string, docs: readonly HelpDoc[]): HelpLinkTarget {
  if (/^(https?:|mailto:)/i.test(href)) {
    return { kind: "external", href };
  }
  if (href.startsWith("#")) {
    return { kind: "anchor", hash: safeDecode(href.slice(1)) };
  }
  if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith("/")) {
    return { kind: "none" };
  }
  const [path, hash = ""] = href.split("#", 2);
  const doc = docs.find((item) => item.file === path);
  return doc ? { kind: "doc", id: doc.id, hash: safeDecode(hash) } : { kind: "none" };
}

// Only the screenshots copied by scripts/sync-help.mjs are available to the app.
export function resolveHelpImage(src: string): string | null {
  const match = /^guide-images\/([A-Za-z0-9._-]+)$/.exec(src);
  return match ? `${HELP_ASSET_BASE}/guide-images/${match[1]}` : null;
}

export function helpDocUrl(id: string, hash = ""): string {
  return `/help/?doc=${encodeURIComponent(id)}${hash ? `#${encodeURIComponent(hash)}` : ""}`;
}

// The guide that describes every screen, and the heading of each screen's section
// in it (docs/SCREEN_GUIDE_KO.md). The header's help button uses this to open the
// section for the screen the user is on.
export const SCREEN_GUIDE_ID = "screens";

export const SCREEN_HELP: ReadonlyArray<readonly [route: string, heading: string]> = [
  ["/dashboard", "통합 현황"],
  ["/offensive", "진단 현황"],
  ["/function/tasks", "작업"],
  ["/function/tasks/detail", "작업 상세"],
  ["/function/assets", "자산"],
  ["/function/findings", "취약점"],
  ["/function/findings/detail", "취약점 상세"],
  ["/function/traffic", "트래픽"],
  ["/defensive/hunting", "자율헌팅"],
  ["/function/purple/sources", "로그 연결"],
  ["/closed-loop", "개선·성능 평가"],
  ["/function/purple", "공격·방어 검증"],
  ["/chat", "대화"],
  ["/function/commands", "도구 실행"],
  ["/function/llm-records", "LLM 기록"],
  ["/function/sync", "자산 동기화"],
  ["/function/workspace", "작업 공간"],
  ["/help", "도움말"],
  ["/system/llm", "LLM"],
  ["/system/agents", "에이전트"],
  ["/system/mcp", "MCP"],
  ["/system/skills", "스킬"],
  ["/system/tools", "도구"],
  ["/system/notify", "알림 발송"],
  ["/system/intercept", "가로채기 규칙"],
  ["/system/intercept/assets", "자산 차단"],
  ["/system/intercept/approvals", "승인 기록"],
  ["/system/logs", "로그"],
  ["/system/settings", "시스템 설정"],
];

// The anchor of the screen guide section for a page, or "" when the page has none.
// A detail page falls back to its list screen unless it has a section of its own.
export function screenHelpSection(pathname: string): string {
  const path = safeDecode(pathname).replace(/\/+$/, "") || "/";
  let best: readonly [string, string] | undefined;
  for (const entry of SCREEN_HELP) {
    if ((path === entry[0] || path.startsWith(`${entry[0]}/`)) && (!best || entry[0].length > best[0].length)) {
      best = entry;
    }
  }
  return best ? headingSlug(best[1]) : "";
}
