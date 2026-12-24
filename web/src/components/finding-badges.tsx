"use client";

import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import type { Finding } from "@/lib/types";

const AMBER = "border-amber-500/50 text-amber-600 dark:text-amber-400";

// How a finding was found. Nothing is shown when that was not recorded, unless
// showNone asks for it.
export function ConfidenceBadge({ value, showNone }: { value: Finding["confidence"]; showNone?: boolean }) {
  const t = useTranslations("findings.table");
  if (value === "inferred")
    return (
      <Badge variant="outline" className={AMBER} title={t("confidenceInferredTitle")}>
        {t("confidenceInferred")}
      </Badge>
    );
  if (value === "observed")
    return (
      <Badge variant="outline" className="text-muted-foreground" title={t("confidenceObservedTitle")}>
        {t("confidenceObserved")}
      </Badge>
    );
  if (!showNone) return null;
  return (
    <Badge variant="outline" className={AMBER} title={t("confidenceNoneTitle")}>
      {t("confidenceNone")}
    </Badge>
  );
}

// That a retest reproduced a finding someone had closed or dismissed.
export function RetestFlagBadge({ value }: { value: Finding["retest_flag"] }) {
  const t = useTranslations("findings.retestFlag");
  if (!value) return null;
  return (
    <Badge
      variant={value === "recurred" ? "destructive" : "outline"}
      className={value === "conflict" ? AMBER : undefined}
      title={t(`${value}.title`)}
    >
      {t(`${value}.label`)}
    </Badge>
  );
}
