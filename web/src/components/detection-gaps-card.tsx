"use client";

import * as React from "react";

import Link from "next/link";

import { RadarIcon, RefreshCwIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { type SecuritySource, securityApi, securitySourceType } from "@/lib/security-api";
import { type DetectionGap, type DetectionGaps, siemApi } from "@/lib/siem-api";
import { rangeCovering, siemLinkSearch } from "@/lib/siem-link";

const HOUR = 3_600_000;

const defenseHref = (id: string) => `/function/findings/detail?id=${encodeURIComponent(id)}&tab=defense`;

// The latest requests to the endpoint, in the SIEM's own trace.
function traceHref(source: string, gap: DetectionGap): string | null {
  const [path] = gap.log_paths;
  if (!path || !gap.last) return null;
  const last = new Date(gap.last).getTime();
  const from = new Date(last - HOUR).toISOString();
  const trace = { path, from, to: new Date(last + 1000).toISOString() };
  return `/defensive/siem?${siemLinkSearch({ source, range: rangeCovering("24h", from, Date.now()), trace })}`;
}

function GapRow({ source, gap }: { source: string; gap: DetectionGap }) {
  const t = useTranslations("purple.gaps");
  const trace = traceHref(source, gap);
  const defense = defenseHref(gap.finding_id);
  return (
    <TableRow className="max-xl:flex max-xl:flex-wrap max-xl:items-center max-xl:px-4">
      <TableCell className="whitespace-normal max-xl:w-full xl:min-w-40 xl:max-w-xs xl:pl-6">
        <Link className="font-medium hover:underline" href={defense}>
          {gap.name || gap.vulnclass}
        </Link>
        <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
          <span>#{gap.finding_id}</span>
          {gap.hard ? <Badge variant="secondary">{t("hard")}</Badge> : null}
        </div>
      </TableCell>
      <TableCell>
        <StatusBadge domain="severity" value={gap.severity} dot />
      </TableCell>
      <TableCell className="whitespace-normal break-all font-mono text-xs max-xl:min-w-0 max-xl:flex-1 max-xl:basis-[calc(100%-6rem)] xl:max-w-64">
        {gap.log_paths.map((path) => (
          <p key={path}>{path}</p>
        ))}
      </TableCell>
      <TableCell className="text-sm tabular-nums">
        {t("requests", { count: gap.requests, succeeded: gap.succeeded })}
        {gap.last ? <p className="text-xs text-muted-foreground">{new Date(gap.last).toLocaleString()}</p> : null}
      </TableCell>
      <TableCell className="max-xl:ml-auto xl:pr-6">
        <div className="flex flex-wrap justify-end gap-2">
          {trace ? (
            <Button asChild size="sm" variant="ghost">
              <Link href={trace}>{t("viewRequests")}</Link>
            </Button>
          ) : null}
          <Button asChild size="sm" variant="outline">
            <Link href={defense}>{t(gap.hard ? "openDefense" : "draftRule")}</Link>
          </Button>
        </div>
      </TableCell>
    </TableRow>
  );
}

/** Open findings whose requests are in the SIEM while no detection rule matches them. */
export function DetectionGapsCard() {
  const t = useTranslations("purple.gaps");
  const selectId = React.useId();
  const [sources, setSources] = React.useState<SecuritySource[]>([]);
  const [sourceId, setSourceId] = React.useState("");
  const [data, setData] = React.useState<DetectionGaps | null>(null);
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const request = React.useRef(0);

  React.useEffect(() => {
    let alive = true;
    securityApi
      .sources()
      .then((result) => {
        if (!alive) return;
        const usable = (result.sources ?? []).filter(
          (source) => source.enabled && source.credential_set && securitySourceType(source.config) === "opensearch",
        );
        setSources(usable);
        setSourceId(usable[0]?.id ?? "");
      })
      .catch(() => {
        // The page shows its own errors; without a connection there is nothing to compare.
      });
    return () => {
      alive = false;
    };
  }, []);

  const load = React.useCallback(async () => {
    if (!sourceId) return;
    const mine = ++request.current;
    setLoading(true);
    setError("");
    try {
      const result = await siemApi.detectionGaps(sourceId);
      if (mine === request.current) setData(result);
    } catch (e) {
      if (mine !== request.current) return;
      setData(null);
      setError((e as Error).message);
    } finally {
      if (mine === request.current) setLoading(false);
    }
  }, [sourceId]);
  React.useEffect(() => {
    void load();
    return () => {
      request.current++;
    };
  }, [load]);

  if (!sourceId) return null;
  return (
    <Card className="gap-0 overflow-hidden py-0">
      <CardHeader className="py-5">
        <CardTitle className="flex items-center gap-2">
          <RadarIcon className="size-5 text-violet-500" />
          {t("title")}
        </CardTitle>
        <CardDescription>{t("description")}</CardDescription>
        <CardAction className="flex flex-wrap items-center gap-2">
          {sources.length > 1 ? (
            <NativeSelect
              id={selectId}
              aria-label={t("source")}
              value={sourceId}
              onChange={(event) => setSourceId(event.target.value)}
            >
              {sources.map((source) => (
                <NativeSelectOption key={source.id} value={source.id}>
                  {source.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          ) : null}
          <Button variant="outline" size="sm" disabled={loading} onClick={() => void load()}>
            <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
            {t("recheck")}
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-3 pb-5">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{t("failed", { message: error })}</AlertDescription>
          </Alert>
        ) : null}
        {!data && loading ? <Skeleton className="h-16" /> : null}
        {data ? (
          <>
            <p className="text-sm">
              {t("summary", { open: data.open, rules: data.rules, matched: data.matched, gaps: data.gaps.length })}
              {data.alerted ? ` ${t("alerted", { count: data.alerted })}` : null}
            </p>
            <p className="text-xs text-muted-foreground">{t("matchBoundary")}</p>
            <p className="text-xs text-muted-foreground">
              {t("unknown", { absent: data.absent, noPath: data.no_path, setting: data.setting })}
            </p>
            {data.unrecorded.length ? (
              <p className="text-xs text-muted-foreground">
                {t("unrecorded", { count: data.unrecorded.length })}{" "}
                {data.unrecorded.map((id) => (
                  <Link key={id} className="mr-1.5 underline underline-offset-2" href={defenseHref(id)}>
                    #{id}
                  </Link>
                ))}
              </p>
            ) : null}
            {data.warnings.map((warning) => (
              <p key={warning} className="text-xs text-amber-700 dark:text-amber-300">
                {warning}
              </p>
            ))}
            {data.gaps.length ? null : <p className="text-sm text-muted-foreground">{t("none")}</p>}
          </>
        ) : null}
      </CardContent>
      {data?.gaps.length ? (
        <Table aria-busy={loading} className="max-xl:block">
          <TableHeader className="max-xl:hidden">
            <TableRow>
              <TableHead className="pl-6">{t("finding")}</TableHead>
              <TableHead>{t("severity")}</TableHead>
              <TableHead>{t("path")}</TableHead>
              <TableHead>{t("inLog")}</TableHead>
              <TableHead className="pr-6 text-right">{t("next")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody className="max-xl:block">
            {data.gaps.map((gap) => (
              <GapRow key={gap.finding_id} source={sourceId} gap={gap} />
            ))}
          </TableBody>
        </Table>
      ) : null}
    </Card>
  );
}
