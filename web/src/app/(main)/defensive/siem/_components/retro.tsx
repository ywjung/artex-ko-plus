"use client";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import type { SiemRetro } from "@/lib/siem-api";

// Matches no detector reported at the time: found by checking the stored
// logs again with the current rules (securitysource/opensearch_retro.go).
// total, when given, is what count is out of.
export function RetroBadge({ count, total }: { count?: number; total?: number }) {
  const t = useTranslations("siem.detection.retro");
  if (!count) return null;
  return (
    <Badge variant="outline" className="font-normal text-muted-foreground" title={t("title")}>
      {total === undefined || count >= total ? t("badge") : t("badgeSome", { n: count.toLocaleString() })}
    </Badge>
  );
}

// What checking the stored logs again came to, under the detection trend.
export function RetroNote({ retro }: { retro?: SiemRetro }) {
  const t = useTranslations("siem.detection.retro");
  if (!retro) return null;
  let result = t("failed");
  if (retro.rules > 0) {
    const n = retro.count.toLocaleString();
    result = retro.count > 0 ? t("found", { n, rules: retro.rules }) : t("none", { rules: retro.rules });
  }
  return (
    <p className="mt-2 text-muted-foreground text-xs" data-testid="siem-retro">
      {[result, retro.truncated ? t("truncated") : "", retro.note ? `${retro.note}.` : ""].filter(Boolean).join(" ")}
    </p>
  );
}
