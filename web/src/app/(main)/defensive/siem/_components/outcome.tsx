"use client";

import { format } from "date-fns";
import { ChevronRightIcon, RouteIcon, ScanSearchIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { SiemAttacker, SiemOutcomes } from "@/lib/siem-api";
import { attackerArtexOnly, attackerSteps, outcomeParts } from "@/lib/siem-outcome";
import { cn } from "@/lib/utils";

import { LevelBadge } from "./parts";

// How detected requests were answered, and how far each source address got
// (securitysource/opensearch_outcome.go).

// The response classes that occurred, e.g. "응답 2xx 3 · 4xx 1".
export function OutcomeLine({ outcomes, className }: { outcomes?: SiemOutcomes; className?: string }) {
  const t = useTranslations("siem.outcome");
  const parts = outcomeParts(outcomes);
  if (parts.length === 0) return null;
  return (
    <span className={cn("text-[11px] text-muted-foreground tabular-nums", className)}>
      {t("prefix")} {parts.map((p) => t(p.key, { n: p.n.toLocaleString() })).join(" · ")}
    </span>
  );
}

// A suspected success: attack attempts answered 2xx, and how many of those
// far larger than the path usually is.
export function SuccessBadge({ outcomes }: { outcomes?: SiemOutcomes }) {
  const t = useTranslations("siem.outcome");
  if (!outcomes?.success) return null;
  return (
    <Badge
      variant="outline"
      title={[t("successTitle"), outcomes.large ? t("largeTitle") : ""].filter(Boolean).join("\n")}
      className="border-red-500/60 font-normal text-red-700 dark:text-red-300"
    >
      {t("success", { n: outcomes.success.toLocaleString() })}
      {outcomes.large ? ` · ${t("large", { n: outcomes.large.toLocaleString() })}` : null}
    </Badge>
  );
}

function stamp(time: string) {
  return format(new Date(time), "MM/dd HH:mm");
}

function Step({
  label,
  reached,
  time,
  byAnomaly,
  danger,
}: {
  label: string;
  reached: boolean;
  time?: string;
  byAnomaly: string;
  danger?: boolean;
}) {
  // A stage only an anomaly shows has no time of its own.
  let when = "—";
  if (reached) when = time ? stamp(time) : byAnomaly;
  return (
    <span
      className={cn(
        "inline-flex flex-col rounded-md border px-2 py-0.5 leading-tight",
        reached ? "border-foreground/20 bg-muted" : "border-dashed text-muted-foreground/60",
        reached && danger && "border-red-500/60 bg-red-500/10 text-red-700 dark:text-red-300",
      )}
    >
      <span className="text-[11px]">{label}</span>
      <span className="text-[10px] text-muted-foreground tabular-nums">{when}</span>
    </span>
  );
}

export function AttackerCard({
  attackers,
  total,
  sizeField,
  ruleName,
  anomalyName,
  onTrace,
}: {
  attackers: SiemAttacker[];
  total: number;
  sizeField?: string;
  ruleName: (name: string) => string;
  anomalyName: (kind: string) => string;
  onTrace: (a: SiemAttacker) => void;
}) {
  const t = useTranslations("siem.attack");
  const successes = attackers.filter((a) => a.stage === "success" && !attackerArtexOnly(a)).length;
  return (
    <Card className="gap-3" data-testid="siem-attackers">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <RouteIcon className="size-4" />
          {t("title")}
          {successes > 0 ? <Badge variant="destructive">{t("successCount", { n: successes })}</Badge> : null}
        </CardTitle>
        <CardDescription className="text-xs">{t("description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        <div className="overflow-x-auto">
          <Table className="text-xs">
            <TableHeader>
              <TableRow>
                <TableHead>{t("col.source")}</TableHead>
                <TableHead>{t("col.progress")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {attackers.map((a) => {
                const steps = attackerSteps(a);
                const artexOnly = attackerArtexOnly(a);
                return (
                  <TableRow key={a.source_ip} data-stage={a.stage} className={cn(artexOnly && "opacity-70")}>
                    <TableCell className="align-top">
                      <span className="flex items-center gap-0.5">
                        <span className="font-mono">{a.source_ip}</span>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-6"
                          title={t("traceTitle")}
                          aria-label={t("trace")}
                          onClick={() => onTrace(a)}
                        >
                          <ScanSearchIcon />
                        </Button>
                      </span>
                      <span className="mt-1 flex flex-wrap gap-1">
                        {a.level ? <LevelBadge level={a.level} /> : null}
                        {artexOnly ? (
                          <Badge variant="secondary" className="font-normal">
                            {t("artex")}
                          </Badge>
                        ) : null}
                      </span>
                      {a.detections ? (
                        <span className="mt-1 block text-[11px] text-muted-foreground tabular-nums">
                          {t("count", { n: a.detections.toLocaleString() })}
                        </span>
                      ) : null}
                    </TableCell>
                    <TableCell className="whitespace-normal align-top">
                      {/* Table cells ignore max-width; the block inside keeps the column narrow. */}
                      <div className="w-[25rem] max-w-full space-y-1">
                        <span className="flex items-center gap-1">
                          <Step
                            label={t("stage.recon")}
                            reached={steps.recon.reached}
                            time={steps.recon.time}
                            byAnomaly={t("byAnomaly")}
                          />
                          <ChevronRightIcon className="size-3 shrink-0 text-muted-foreground" />
                          <Step
                            label={t("stage.attempt")}
                            reached={steps.attempt.reached}
                            time={steps.attempt.time}
                            byAnomaly={t("byAnomaly")}
                          />
                          <ChevronRightIcon className="size-3 shrink-0 text-muted-foreground" />
                          <Step
                            label={t("stage.success")}
                            reached={steps.success.reached}
                            time={steps.success.time}
                            byAnomaly={t("byAnomaly")}
                            danger
                          />
                        </span>
                        {a.outcomes.success || outcomeParts(a.outcomes).length ? (
                          <span className="flex flex-wrap items-center gap-1">
                            <SuccessBadge outcomes={a.outcomes} />
                            <OutcomeLine outcomes={a.outcomes} />
                          </span>
                        ) : null}
                        {a.rules.length ? (
                          <span
                            className="block truncate text-[11px] text-muted-foreground"
                            title={a.rules.map((r) => r.key).join("\n")}
                          >
                            {a.rules.map((r) => `${ruleName(r.key)} (${r.count.toLocaleString()})`).join(", ")}
                          </span>
                        ) : null}
                        {a.anomalies?.length ? (
                          <span className="block text-[11px] text-muted-foreground">
                            {t("anomalies", { kinds: a.anomalies.map(anomalyName).join(", ") })}
                          </span>
                        ) : null}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
        {total > attackers.length ? (
          <p className="text-muted-foreground text-xs">
            {t("more", { total: total.toLocaleString(), n: attackers.length })}
          </p>
        ) : null}
        {!sizeField && attackers.some((a) => a.outcomes.success) ? (
          <p className="text-muted-foreground text-xs">{t("noSize")}</p>
        ) : null}
      </CardContent>
    </Card>
  );
}
