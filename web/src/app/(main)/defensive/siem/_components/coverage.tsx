"use client";

import {
  ActivityIcon,
  CircleDashedIcon,
  DownloadIcon,
  LayoutGridIcon,
  type LucideIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { dayOf } from "@/lib/finding-triage";
import { downloadSecurityJSON } from "@/lib/security-api";
import {
  SIEM_COVERAGE_STATUSES,
  type SiemCoverage,
  type SiemCoverageRule,
  type SiemCoverageStatus,
  type SiemCoverageTechnique,
} from "@/lib/siem-api";
import { coverageColumns, coverageCounts, navigatorLayer, techniqueURL } from "@/lib/siem-coverage";
import { cn } from "@/lib/utils";

import { HEADER_STACKED } from "./parts";

// MITRE ATT&CK coverage of the detectors' rules, and how far each technique
// is proven (securitysource/opensearch_coverage.go).

const STATUS_TONE: Record<SiemCoverageStatus, string> = {
  validated: "border-emerald-600/60 bg-emerald-500/10 text-emerald-800 dark:text-emerald-200",
  detected: "border-sky-600/60 bg-sky-500/10 text-sky-800 dark:text-sky-200",
  rule: "border-dashed text-muted-foreground",
};

// The status is told by the icon and its label as well as the color.
const STATUS_ICON: Record<SiemCoverageStatus, LucideIcon> = {
  validated: ShieldCheckIcon,
  detected: ActivityIcon,
  rule: CircleDashedIcon,
};

function hits(rules: SiemCoverageRule[]) {
  return rules.reduce((sum, r) => sum + (r.count ?? 0), 0);
}

function TechniqueChip({
  technique,
  ruleName,
  levelLabel,
}: {
  technique: SiemCoverageTechnique;
  ruleName: (name: string) => string;
  levelLabel: (level: string) => string;
}) {
  const t = useTranslations("siem.coverage");
  const Icon = STATUS_ICON[technique.status] ?? CircleDashedIcon;
  const n = hits(technique.rules);
  const title = [
    `${technique.id} · ${t(`status.${technique.status}`)}: ${t(`legend.${technique.status}`)}`,
    ...technique.rules.map((r) => {
      const level = r.level ? ` (${levelLabel(r.level)})` : "";
      let result = t("noHits");
      if (r.artex) {
        result = t("hitsArtex", { n: (r.count ?? 0).toLocaleString(), artex: r.artex.toLocaleString() });
      } else if (r.count) {
        result = t("hits", { n: r.count.toLocaleString() });
      }
      return `· ${ruleName(r.name)}${level}: ${result}`;
    }),
  ].join("\n");
  const className = cn(
    "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[11px] tabular-nums",
    STATUS_TONE[technique.status],
  );
  const body = (
    <>
      <Icon className="size-3 shrink-0" aria-hidden />
      {technique.id}
      {n > 0 ? <span className="font-sans">{n.toLocaleString()}</span> : null}
      <span className="sr-only">{t(`status.${technique.status}`)}</span>
    </>
  );
  const url = techniqueURL(technique.id);
  return url ? (
    <a
      href={url}
      target="_blank"
      rel="noreferrer"
      title={title}
      data-status={technique.status}
      className={cn(className, "hover:underline")}
    >
      {body}
    </a>
  ) : (
    <span title={title} data-status={technique.status} className={className}>
      {body}
    </span>
  );
}

export function CoverageCard({
  coverage,
  ruleName,
  tacticLabel,
  levelLabel,
}: {
  coverage: SiemCoverage;
  ruleName: (name: string) => string;
  tacticLabel: (tactic: string) => string;
  levelLabel: (level: string) => string;
}) {
  const t = useTranslations("siem.coverage");
  const columns = coverageColumns(coverage.techniques);
  const counts = coverageCounts(coverage.techniques);

  function downloadLayer() {
    const day = dayOf(new Date());
    const layer = navigatorLayer(coverage, {
      title: t("navigator.name", { day }),
      description: t(coverage.read ? "navigator.description" : "navigator.descriptionFired", {
        detectors: coverage.detectors,
        rules: coverage.rules,
      }),
      status: (status) => t(`status.${status}`),
      rule: ruleName,
      ruleLabel: t("navigator.rule"),
    });
    downloadSecurityJSON(
      new Blob([JSON.stringify(layer, null, 2)], { type: "application/json" }),
      `attack-navigator_${day}.json`,
    );
  }

  return (
    <Card className="gap-3" data-testid="siem-coverage">
      <CardHeader className={HEADER_STACKED}>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <LayoutGridIcon className="size-4" />
          {t("title")}
          {SIEM_COVERAGE_STATUSES.map((status) =>
            counts[status] > 0 ? (
              <Badge key={status} variant="outline" className={cn("font-normal", STATUS_TONE[status])}>
                {t(`count.${status}`, { n: counts[status] })}
              </Badge>
            ) : null,
          )}
        </CardTitle>
        <CardDescription className="text-xs">
          {t(coverage.read ? "description" : "descriptionFired", {
            detectors: coverage.detectors,
            rules: coverage.rules,
          })}
        </CardDescription>
        {columns.length > 0 ? (
          <CardAction>
            <Button size="sm" variant="outline" title={t("navigator.hint")} onClick={downloadLayer}>
              <DownloadIcon />
              {t("navigator.download")}
            </Button>
          </CardAction>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-3">
        {coverage.note ? (
          <p role="note" className="text-amber-700 text-xs dark:text-amber-300">
            {coverage.note}
          </p>
        ) : null}
        {columns.length === 0 ? (
          <p className="text-muted-foreground text-xs">{t("none")}</p>
        ) : (
          <div className="space-y-1.5">
            {columns.map((column) => (
              <div
                key={column.tactic}
                data-tactic={column.tactic}
                className="grid grid-cols-[6.5rem_1fr] items-start gap-2"
              >
                <div className="pt-0.5 text-muted-foreground text-xs">
                  {column.tactic ? tacticLabel(column.tactic) : t("noTactic")}
                </div>
                <ul className="flex flex-wrap gap-1.5">
                  {column.techniques.map((technique) => (
                    <li key={technique.id}>
                      <TechniqueChip technique={technique} ruleName={ruleName} levelLabel={levelLabel} />
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
        <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
          {SIEM_COVERAGE_STATUSES.map((status) => {
            const Icon = STATUS_ICON[status];
            return (
              <li key={status} className="flex items-center gap-1">
                <Icon className="size-3" aria-hidden />
                <span className="font-medium">{t(`status.${status}`)}</span>
                {t(`legend.${status}`)}
              </li>
            );
          })}
        </ul>
        {coverage.untagged.length > 0 ? (
          <p className="text-[11px] text-muted-foreground">
            {t("untagged", {
              n: coverage.untagged.length,
              rules: coverage.untagged.map((r) => ruleName(r.name)).join(", "),
            })}
          </p>
        ) : null}
      </CardContent>
    </Card>
  );
}
