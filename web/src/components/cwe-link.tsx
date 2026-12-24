import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";

// 취약점 종류의 공통 번호. 누르면 그 번호의 공식 설명을 새 창으로 연다.
export function CweLink({ cwe }: { cwe: string }) {
  const t = useTranslations("findings");
  const number = /^CWE-(\d+)$/.exec(cwe)?.[1];
  if (!number) return <Badge variant="outline">{cwe}</Badge>;
  return (
    <Badge variant="outline" asChild>
      <a
        href={`https://cwe.mitre.org/data/definitions/${number}.html`}
        target="_blank"
        rel="noreferrer"
        title={t("cwe.open", { cwe })}
        onClick={(e) => e.stopPropagation()}
      >
        {cwe}
      </a>
    </Badge>
  );
}
