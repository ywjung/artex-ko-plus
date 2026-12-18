// label 은 새로 만드는 토큰과 "@분류" 입력에 쓰는 한국어 분류명이다(입력창·대화 기록에
// 그대로 보이므로 한국어). legacy 는 이전 버전이 만든 중국어 토큰(@[漏洞#12 …])을 계속
// 인식하기 위한 별칭이다. 두 라벨 모두 server/chat_mentions.go 의 chatMentionPattern·
// chatMentionKinds 와 같은 집합이어야 한다.
export const mentionKinds = [
  { kind: "finding", label: "취약점", legacy: "漏洞", alias: "finding" },
  { kind: "asset", label: "자산", legacy: "资产", alias: "asset" },
  { kind: "company", label: "기업", legacy: "企业", alias: "company" },
  { kind: "endpoint", label: "엔드포인트", legacy: "接口", alias: "api" },
  { kind: "ip", label: "IP", legacy: "IP", alias: "ip" },
  { kind: "app", label: "앱", legacy: "应用", alias: "app" },
  { kind: "root_domain", label: "도메인", legacy: "域名", alias: "domain" },
  { kind: "subdomain", label: "서브도메인", legacy: "子域名", alias: "subdomain" },
  { kind: "service", label: "서비스", legacy: "服务", alias: "service" },
] as const;

const mentionLabelPattern = [...new Set(mentionKinds.flatMap((item) => [item.label, item.legacy]))].join("|");
const mentionTokenPattern = new RegExp(`@\\[(${mentionLabelPattern})#([0-9]+)(?: ([^\\]\\r\\n]*))?\\]`, "g");

export type MentionKind = (typeof mentionKinds)[number]["kind"];
export interface ChatMention {
  kind: MentionKind;
  id: number;
  label: string;
  description: string;
}

export function activeMention(value: string, caret: number) {
  const before = value.slice(0, caret);
  const start = before.lastIndexOf("@");
  if (start < 0 || (start > 0 && /[\w.+/-]/.test(before[start - 1]))) return null;
  const query = before.slice(start + 1);
  if (/[[\]\r\n@]/.test(query) || query.length > 220) return null;
  return { start, end: caret, query };
}

export function mentionSearch(query: string) {
  const text = query.trimStart().toLowerCase();
  for (const item of mentionKinds) {
    for (const alias of [item.label.toLowerCase(), item.legacy.toLowerCase(), item.alias]) {
      if (text === alias || text.startsWith(`${alias} `) || (/[^a-z]/.test(alias) && text.startsWith(alias))) {
        return { kind: item.kind, query: query.trimStart().slice(alias.length).trim(), categories: [] };
      }
    }
  }
  const categories = mentionKinds.filter(
    (item) =>
      item.label.toLowerCase().startsWith(text) || item.legacy.startsWith(text) || item.alias.startsWith(text),
  );
  return { kind: "" as const, query: query.trim(), categories };
}

export function mentionToken(item: ChatMention) {
  const kind = mentionKinds.find((entry) => entry.kind === item.kind)?.label ?? "자산";
  const label = item.label
    .replace(/[[\]]/g, (char) => (char === "[" ? "(" : ")"))
    .replace(/\s+/g, " ")
    .slice(0, 100);
  return `@[${kind}#${item.id} ${label}]`;
}

export interface SelectedMention {
  token: string;
  kind: MentionKind;
  id: string;
  text: string;
  start: number;
}

// 토큰의 분류 라벨은 한국어(새 토큰)와 중국어(이전 버전 토큰)를 모두 받는다. 화면에
// 보이는 분류명은 여기서 영어 kind 로 되돌려 주고, 소비 컴포넌트가 mentionTextarea.kind 로
// 한국어화한다.
export function selectedMentions(value: string): SelectedMention[] {
  return [...value.matchAll(mentionTokenPattern)].map(
    (match) => ({
      token: match[0],
      kind: mentionKinds.find((entry) => entry.label === match[1] || entry.legacy === match[1])?.kind ?? "asset",
      id: match[2],
      text: match[3] ?? "",
      start: match.index,
    }),
  );
}
