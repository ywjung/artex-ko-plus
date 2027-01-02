"use client";

import { format } from "date-fns";
import { RadioTowerIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { SiemIngest } from "@/lib/siem-api";
import { elapsed, ingestName, ingestProblems } from "@/lib/siem-ingest";
import { cn } from "@/lib/utils";

// Whether each stream still receives data (securitysource/opensearch_ingest.go).
// A regular stream quiet for longer than it usually pauses is stopped; a
// bursty one is listed with its last document but never called stopped.

function StatusBadge({ stream }: { stream: SiemIngest }) {
  const t = useTranslations("siem.ingest");
  const { status, severity } = stream;
  return (
    <Badge
      variant={status === "stopped" && severity === "high" ? "destructive" : "outline"}
      className={cn(
        "font-normal",
        status === "receiving" && "border-emerald-500/50 text-emerald-700 dark:text-emerald-300",
        status === "stopped" && severity !== "high" && "border-orange-500/60 text-orange-700 dark:text-orange-300",
        status === "error" && "border-red-500/50 text-red-700 dark:text-red-300",
        (status === "sporadic" || status === "empty") && "text-muted-foreground",
      )}
    >
      {t(`status.${status}`)}
    </Badge>
  );
}

export function IngestCard({ streams, now }: { streams: SiemIngest[]; now: number }) {
  const t = useTranslations("siem.ingest");
  const { stopped, failed } = ingestProblems(streams);
  // What the status rests on: the stop rule, or why there is none.
  const note = (s: SiemIngest) => {
    if (s.status === "error") return t("errorHint", { error: s.error ?? "" });
    if (s.status === "empty") return t("emptyHint");
    if (s.watched) return t("watched", { hours: Math.round((s.quiet_minutes ?? 60) / 60) });
    return t("notWatched");
  };
  const ago = (time: string) => {
    const { unit, n } = elapsed(new Date(time).getTime(), now);
    return t(`ago.${unit}`, { n });
  };
  return (
    <Card className={cn("gap-3", stopped > 0 && "border-red-500/40")} data-testid="siem-ingest">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <RadioTowerIcon className="size-4" />
          {t("title")}
          {stopped > 0 ? <Badge variant="destructive">{t("stoppedCount", { n: stopped })}</Badge> : null}
          {failed > 0 ? (
            <Badge variant="outline" className="border-red-500/50 font-normal text-red-700 dark:text-red-300">
              {t("failedCount", { n: failed })}
            </Badge>
          ) : null}
        </CardTitle>
        <CardDescription className="text-xs">{t("description")}</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="overflow-x-auto">
          <Table className="text-xs">
            <TableHeader>
              <TableRow>
                <TableHead>{t("col.stream")}</TableHead>
                <TableHead>{t("col.status")}</TableHead>
                <TableHead className="max-lg:hidden">{t("col.last")}</TableHead>
                <TableHead className="max-xl:hidden" title={t("col.rhythmTitle")}>
                  {t("col.rhythm")}
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {streams.map((s) => (
                <TableRow key={`${s.kind}\u0000${s.stream}`} data-status={s.status}>
                  <TableCell className="whitespace-normal">
                    <div className="lg:w-44 xl:w-60">
                      <span className="break-words [overflow-wrap:anywhere]">{ingestName(s)}</span>
                      <span className="mt-0.5 block text-[11px] text-muted-foreground">
                        {t(`kind.${s.kind}`)}
                        {s.label ? <span className="font-mono [overflow-wrap:anywhere]"> · {s.stream}</span> : null}
                      </span>
                      {/* The columns a narrow window has no room for. */}
                      {s.last ? (
                        <span className="mt-0.5 block text-[11px] text-muted-foreground tabular-nums xl:hidden">
                          <span className="lg:hidden">
                            {ago(s.last)} ({format(new Date(s.last), "MM/dd HH:mm")}) ·{" "}
                          </span>
                          {t("rhythm", { active: s.active_hours, count: s.count.toLocaleString() })}
                        </span>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-normal">
                    <div className="w-32 sm:w-40 lg:w-56">
                      <StatusBadge stream={s} />
                      <span className="mt-1 block text-[11px] text-muted-foreground">{note(s)}</span>
                    </div>
                  </TableCell>
                  <TableCell className="whitespace-nowrap max-lg:hidden">
                    {s.last ? (
                      <span title={format(new Date(s.last), "yyyy-MM-dd HH:mm:ss")}>
                        {ago(s.last)}
                        <span className="block text-[11px] text-muted-foreground">
                          {format(new Date(s.last), "MM/dd HH:mm")}
                        </span>
                      </span>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                  <TableCell className="whitespace-nowrap tabular-nums max-xl:hidden">
                    {s.last ? (
                      t("rhythm", { active: s.active_hours, count: s.count.toLocaleString() })
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}
