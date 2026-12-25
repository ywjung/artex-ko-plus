"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowRightIcon,
  ArrowUpRightIcon,
  FileSearchIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  TargetIcon,
  WorkflowIcon,
} from "lucide-react";
import { useTranslations } from "next-intl";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { useHuntingStatusLabel } from "@/hooks/use-hunting-status-label";
import { type FlowStep, flowSteps } from "@/lib/aegis-flow";
import { type AegisOverview, aegisApi } from "@/lib/defensive-api";
import { type HuntingRunSummary, huntingApi, huntingRunActive } from "@/lib/hunting-api";
import { cn } from "@/lib/utils";

export default function DashboardPage() {
  const t = useTranslations("Aegis");
  const huntingStatusLabel = useHuntingStatusLabel();
  const [data, setData] = React.useState<AegisOverview | null>(null);
  const [hunts, setHunts] = React.useState<HuntingRunSummary[] | null>(null);
  const [historyTruncated, setHistoryTruncated] = React.useState(false);
  const [error, setError] = React.useState("");
  const [huntError, setHuntError] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const refresh = React.useCallback(async () => {
    setLoading(true);
    const results = await Promise.allSettled([aegisApi.overview(), huntingApi.list()]);
    if (results[0].status === "fulfilled") {
      setData(results[0].value);
      setError("");
    } else setError((results[0].reason as Error).message);
    if (results[1].status === "fulfilled") {
      setHunts(results[1].value.hunts ?? []);
      setHistoryTruncated(Boolean(results[1].value.history_truncated));
      setHuntError("");
    } else {
      setHunts(null);
      setHistoryTruncated(false);
      setHuntError((results[1].reason as Error).message);
    }
    setLoading(false);
  }, []);
  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  // The API returns at most 50 recent hunts and does not provide a total.
  const displayedHuntsMayBeTruncated = historyTruncated || (hunts?.length ?? 0) >= 50;
  let defensiveSecondary = "";
  if (huntError) defensiveSecondary = t("overview.huntingUnavailable");
  else if (hunts)
    defensiveSecondary = t("overview.defensiveCounts", {
      active: hunts.filter((hunt) => huntingRunActive(hunt.status)).length,
    });
  const areas = [
    {
      id: "offensive",
      href: "/offensive/",
      icon: TargetIcon,
      color: "text-orange-700 dark:text-orange-400",
      count: data?.offensive.tasks,
      metric: "tasks",
      secondary: data
        ? t("overview.offensiveCounts", {
            active: data.offensive.active_tasks,
            findings: data.offensive.findings,
            assets: data.offensive.assets,
          })
        : "",
    },
    {
      id: "defensive",
      href: "/defensive/hunting/",
      icon: ShieldCheckIcon,
      color: "text-sky-700 dark:text-sky-400",
      count: hunts ? `${hunts.length}${displayedHuntsMayBeTruncated ? "+" : ""}` : undefined,
      metric: "hunts",
      secondary: defensiveSecondary,
    },
    {
      id: "closedLoop",
      href: "/closed-loop/",
      icon: WorkflowIcon,
      color: "text-violet-600 dark:text-violet-400",
      count: data?.closed_loop.cycles,
      metric: "cycles",
      secondary: t("overview.loopCounts"),
    },
  ];
  const steps: FlowStep[] = data?.flow
    ? flowSteps({ tasks: data.offensive.tasks, sources: data.defensive.sources, flow: data.flow })
    : (["attack", "defend", "improve"] as const).map((step) => ({ step, done: 0, total: 0, notes: [] }));
  const next = steps.find((item) => item.todo);
  return (
    <div className="mx-auto flex w-full max-w-7xl flex-col gap-6 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-2">
          <Badge variant="outline">AegisLoop</Badge>
          <h1 className="text-2xl font-semibold tracking-tight">{t("overview.title")}</h1>
          <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{t("overview.description")}</p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void refresh()} disabled={loading}>
          <RefreshCwIcon className={loading ? "animate-spin" : ""} />
          {t("refresh")}
        </Button>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {areas.map((area) => (
          <Card key={area.id} className="relative overflow-hidden">
            <CardHeader>
              <div className="flex items-center justify-between">
                <area.icon className={`size-6 ${area.color}`} />
                <Badge variant="secondary">{t(`overview.area.${area.id}`)}</Badge>
              </div>
              <CardTitle className="pt-2">{t(`overview.area.${area.id}`)}</CardTitle>
              <CardDescription className="min-h-10 leading-relaxed">{t(`overview.help.${area.id}`)}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              <div className="flex items-baseline gap-2">
                {loading && area.count === undefined ? (
                  <Skeleton className="h-9 w-12" />
                ) : (
                  <span className="text-3xl font-semibold tabular-nums">{area.count ?? "—"}</span>
                )}
                <span className="text-sm text-muted-foreground">{t(`overview.metric.${area.metric}`)}</span>
              </div>
              <p className="min-h-8 text-xs leading-relaxed text-muted-foreground">{area.secondary}</p>
              <Button asChild className="w-full" variant="outline">
                <Link href={area.href}>
                  {t("open")}
                  <ArrowUpRightIcon />
                </Link>
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
      <Card className="border-violet-500/20 bg-gradient-to-r from-violet-500/5 via-background to-sky-500/5">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <WorkflowIcon className="size-5 text-violet-500" />
            {t("overview.flowTitle")}
          </CardTitle>
          <CardDescription>{t("overview.flowHelp")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-1 items-stretch gap-3 lg:grid-cols-[1fr_auto_1fr_auto_1fr]">
            {steps.map((item, i) => (
              <React.Fragment key={item.step}>
                {i ? <ArrowRightIcon className="hidden size-4 self-center text-muted-foreground lg:block" /> : null}
                <div className={cn("rounded-lg border bg-background/80 p-4", item === next && "border-primary")}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-muted-foreground">0{i + 1}</span>
                    {item === next ? <Badge>{t("overview.next")}</Badge> : null}
                  </div>
                  <p className="mt-1 font-medium text-sm">{t(`overview.flow.${item.step}`)}</p>
                  {data?.flow ? (
                    <p className="mt-1 text-xs text-muted-foreground tabular-nums">
                      {item.total
                        ? t(`overview.progress.${item.step}`, { done: item.done, total: item.total })
                        : t(`overview.noProgress.${item.step}`)}
                    </p>
                  ) : null}
                  {item.notes.map((note) => (
                    <p key={note.key} className="mt-1 text-xs">
                      <Link className="underline underline-offset-2 tabular-nums" href={note.href}>
                        {t(`overview.note.${note.key}`, { count: note.count })}
                      </Link>
                    </p>
                  ))}
                  {item.todo ? (
                    <Button asChild size="sm" variant={item === next ? "default" : "outline"} className="mt-3">
                      <Link href={item.todo.href}>
                        {t(`overview.todo.${item.todo.key}`, { count: item.todo.count })}
                        <ArrowRightIcon />
                      </Link>
                    </Button>
                  ) : null}
                </div>
              </React.Fragment>
            ))}
          </div>
          <p className="mt-4 text-xs leading-relaxed text-muted-foreground">{t("overview.metricsBoundary")}</p>
        </CardContent>
      </Card>
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.5fr_1fr]">
        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-3">
            <div className="space-y-1.5">
              <CardTitle className="text-base">{t("overview.recentHunts")}</CardTitle>
              <CardDescription>{t("overview.recentHelp")}</CardDescription>
            </div>
            <Button variant="ghost" size="sm" asChild>
              <Link href="/defensive/hunting/">
                {t("all")}
                <ArrowRightIcon />
              </Link>
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            {huntError ? (
              <Alert variant="destructive">
                <AlertDescription>{huntError}</AlertDescription>
              </Alert>
            ) : null}
            {hunts && displayedHuntsMayBeTruncated ? (
              <p className="text-xs text-muted-foreground">{t("overview.huntingTruncated")}</p>
            ) : null}
            {!hunts?.length && !huntError ? (
              <div className="rounded-lg border border-dashed p-6 text-center">
                <FileSearchIcon className="mx-auto mb-3 size-6 text-muted-foreground" />
                <p className="text-sm text-muted-foreground">{loading ? t("loading") : t("overview.emptyHunts")}</p>
                {hunts ? (
                  <Button className="mt-4" size="sm" asChild>
                    <Link href="/defensive/hunting/">{t("overview.start.defend")}</Link>
                  </Button>
                ) : null}
              </div>
            ) : (
              hunts?.slice(0, 4).map((item) => (
                <Link
                  key={item.id}
                  href={`/defensive/hunting/?run=${encodeURIComponent(item.id)}`}
                  className="block space-y-2 rounded-lg border p-4 transition-colors hover:bg-muted/50"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium text-sm">
                      {item.term || item.request?.term || t("overview.untitledHunt", { id: item.id })}
                    </span>
                    <Badge variant="outline">{huntingStatusLabel(item.status)}</Badge>
                    <span className="ml-auto text-xs text-muted-foreground">
                      {new Date(item.created_at).toLocaleString()}
                    </span>
                  </div>
                </Link>
              ))
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("overview.startTitle")}</CardTitle>
            <CardDescription>{t("overview.startHelp")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {[
              { href: "/function/tasks/", icon: TargetIcon, key: "attack" },
              { href: "/defensive/hunting/", icon: FileSearchIcon, key: "defend" },
              { href: "/closed-loop/", icon: WorkflowIcon, key: "improve" },
            ].map((item) => (
              <Link
                key={item.key}
                href={item.href}
                className="flex items-center gap-3 rounded-lg border p-4 transition-colors hover:bg-muted/50"
              >
                <item.icon className="size-5 shrink-0 text-muted-foreground" />
                <div>
                  <p className="font-medium text-sm">{t(`overview.start.${item.key}`)}</p>
                  <p className="mt-1 text-xs text-muted-foreground">{t(`overview.startHint.${item.key}`)}</p>
                </div>
                <ArrowRightIcon className="ml-auto size-4 shrink-0" />
              </Link>
            ))}
          </CardContent>
        </Card>
      </div>
      {data ? (
        <p className="text-right text-xs text-muted-foreground">
          {t("overview.generated", { at: new Date(data.generated_at).toLocaleString() })}
        </p>
      ) : null}
    </div>
  );
}
