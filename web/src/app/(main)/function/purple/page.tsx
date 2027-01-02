"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, PlayIcon, RefreshCwIcon, ShieldCheckIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { DefenseStateBadge } from "@/components/defense-state-badge";
import { DetectionGapsCard } from "@/components/detection-gaps-card";
import { RegressionBadge } from "@/components/finding-badges";
import { FindingDefenseBatchDialog } from "@/components/finding-defense-batch-dialog";
import { StatusBadge } from "@/components/status-badge";
import { TablePagination } from "@/components/table-pagination";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useAddressQuery } from "@/hooks/use-address-query";
import { PURPLE_FILTERS, type PurpleFilter, type PurpleOverview, purpleApi } from "@/lib/purple-api";
import { cn } from "@/lib/utils";

const METRICS = [
  "total_findings",
  "planned",
  "validated",
  "needs_revalidation",
  "detected",
  "missed",
  "blocked",
] as const;
const EXECUTION_METRICS = [
  "execution_total",
  "execution_detected",
  "execution_missed",
  "execution_blocked",
  "execution_inconclusive",
] as const;

function PurpleBoard() {
  const t = useTranslations("purple");
  const [data, setData] = React.useState<PurpleOverview | null>(null);
  // null until the address was read: a link may ask for a filter.
  const [filter, setFilter] = React.useState<PurpleFilter | null>(null);
  const [page, setPage] = React.useState(1);
  const [limit, setLimit] = React.useState(20);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [refresh, setRefresh] = React.useState(0);
  const [selected, setSelected] = React.useState<ReadonlySet<string>>(new Set());
  const [verifying, setVerifying] = React.useState(false);

  // Who comes from a count wants its list, so that comes before all else. Scrolling to
  // it would not do: what is above it is loaded later and pushes it away.
  const [listFirst, setListFirst] = React.useState(false);
  const readAddress = React.useCallback((query: string) => {
    const requested = new URLSearchParams(query).get("filter");
    const known = PURPLE_FILTERS.find((name) => name === requested) ?? "all";
    setListFirst(known !== "all");
    setFilter(known);
    setPage(1);
  }, []);
  const setAddress = useAddressQuery(readAddress);
  const changeFilter = (value: PurpleFilter) => {
    setFilter(value);
    setPage(1);
    const query = new URLSearchParams(window.location.search);
    if (value === "all") query.delete("filter");
    else query.set("filter", value);
    setAddress(query.toString());
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: refresh explicitly reloads the same page at the user's request.
  React.useEffect(() => {
    if (!filter) return;
    let alive = true;
    setLoading(true);
    setError("");
    purpleApi
      .overview(page, limit, filter)
      .then((result) => {
        if (alive) setData(result);
      })
      .catch((e: Error) => {
        if (alive) setError(e.message);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [page, limit, filter, refresh]);

  const running =
    data?.items.some(({ execution_status: status }) => status === "pending" || status === "running") ?? false;
  React.useEffect(() => {
    if (!running || loading) return;
    const timer = setTimeout(() => setRefresh((value) => value + 1), 10_000);
    return () => clearTimeout(timer);
  }, [running, loading]);

  const pageIds = data?.items.map((item) => item.finding_id) ?? [];
  const picked = pageIds.filter((id) => selected.has(id)).length;
  const toggle = (ids: string[], on: boolean) =>
    setSelected((current) => new Set(on ? [...current, ...ids] : [...current].filter((id) => !ids.includes(id))));

  const coverage = data?.stats.total_findings
    ? Math.round((data.stats.validated / data.stats.total_findings) * 100)
    : 0;

  return (
    <div className="flex flex-1 flex-col">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-3 lg:px-6">
        <div className="flex items-center gap-3">
          <ShieldCheckIcon className="size-5 text-violet-500" />
          <h1 className="font-semibold">{t("title")}</h1>
          <Badge variant="outline">PURPLE</Badge>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" asChild>
            <Link href="/function/purple/sources">
              {t("sources.title")}
              <ArrowUpRightIcon />
            </Link>
          </Button>
          <Button variant="outline" size="sm" disabled={loading} onClick={() => setRefresh((value) => value + 1)}>
            <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
            {t("refresh")}
          </Button>
        </div>
      </header>
      <div className="flex flex-col gap-6 p-4 lg:p-6">
        <div className="flex flex-col gap-2">
          <h2 className="text-xl font-semibold tracking-tight">{t("boardTitle")}</h2>
          <p className="max-w-3xl text-sm leading-relaxed text-muted-foreground">{t("boardDescription")}</p>
        </div>
        {error ? (
          <Alert variant="destructive" className={cn(listFirst && "-order-1")}>
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        {!data && loading ? (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            {[1, 2, 3].map((item) => (
              <Skeleton key={item} className="h-28" />
            ))}
          </div>
        ) : null}
        {data ? (
          <>
            <Card className="border-violet-500/40 bg-violet-500/5">
              <CardHeader>
                <CardTitle>{t("execution.boardTitle")}</CardTitle>
                <CardDescription>{t("execution.boardDescription")}</CardDescription>
              </CardHeader>
              <CardContent className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                {EXECUTION_METRICS.map((key) => (
                  <div key={key} className="rounded-lg bg-background/70 p-4">
                    <p className="text-xs text-muted-foreground">{t(`execution.metrics.${key}`)}</p>
                    <p className="mt-2 text-2xl font-semibold tabular-nums">{data.stats[key].toLocaleString()}</p>
                  </div>
                ))}
              </CardContent>
            </Card>
            <DetectionGapsCard />
            <h3 className="text-sm font-medium">{t("manualRecord")}</h3>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4 2xl:grid-cols-7" aria-busy={loading}>
              {METRICS.map((key) => (
                <Card
                  key={key}
                  className={key === "needs_revalidation" && data.stats[key] > 0 ? "border-amber-500/50" : undefined}
                >
                  <CardHeader className="pb-2">
                    <CardDescription>{t(`metrics.${key}`)}</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <p className="text-2xl font-semibold tabular-nums">{data.stats[key].toLocaleString()}</p>
                  </CardContent>
                </Card>
              ))}
            </div>
            <Card className="border-violet-500/20 bg-violet-500/5">
              <CardContent className="flex flex-col gap-3 pt-6 sm:flex-row sm:items-center sm:justify-between">
                <div className="flex flex-col gap-1">
                  <p className="font-medium">{t("coverage", { n: coverage })}</p>
                  <p className="text-xs text-muted-foreground">{t("coverageDescription")}</p>
                </div>
                <Badge variant="outline" className="self-start sm:self-auto">
                  {t("manualRecord")}
                </Badge>
              </CardContent>
            </Card>
            <Card className={cn("gap-0 overflow-hidden py-0", listFirst && "-order-1")}>
              <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-3 py-5">
                <div className="flex flex-col gap-1.5">
                  <CardTitle>{t("findingsTitle")}</CardTitle>
                  <CardDescription>{t("findingsDescription")}</CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <NativeSelect
                    aria-label={t("filter.label")}
                    value={filter ?? "all"}
                    onChange={(event) => changeFilter(event.target.value as PurpleFilter)}
                  >
                    {PURPLE_FILTERS.map((name) => (
                      <NativeSelectOption key={name} value={name}>
                        {t(`filter.${name}`)}
                      </NativeSelectOption>
                    ))}
                  </NativeSelect>
                  {filter === "missed" || filter === "regressed" ? (
                    <Button variant="outline" asChild>
                      <Link href="/closed-loop/">
                        {t("filter.improve")}
                        <ArrowUpRightIcon />
                      </Link>
                    </Button>
                  ) : null}
                  <Button disabled={!selected.size} onClick={() => setVerifying(true)}>
                    <PlayIcon />
                    {selected.size ? t("batch.open", { count: selected.size }) : t("batch.pick")}
                  </Button>
                </div>
              </CardHeader>
              {data.total === 0 && data.stats.total_findings > 0 ? (
                <p className="border-t px-6 py-10 text-center text-sm text-muted-foreground">{t("filter.none")}</p>
              ) : data.total === 0 ? (
                <Empty className="border-t py-14">
                  <EmptyHeader>
                    <ShieldCheckIcon className="mx-auto mb-2 size-8 text-muted-foreground" />
                    <EmptyTitle>{t("emptyTitle")}</EmptyTitle>
                    <EmptyDescription>{t("emptyDescription")}</EmptyDescription>
                  </EmptyHeader>
                  <Button variant="outline" asChild>
                    <Link href="/function/tasks">
                      {t("viewTasks")}
                      <ArrowUpRightIcon />
                    </Link>
                  </Button>
                </Empty>
              ) : (
                <>
                  {/* Too narrow for eight columns, a row is no table row: the finding has the
                      first line, the rest follows with what each result is of. */}
                  <Table aria-busy={loading} className="max-xl:block">
                    <TableHeader className="max-xl:block">
                      <TableRow className="max-xl:flex max-xl:items-center">
                        <TableHead className="w-8 pl-6 max-xl:flex max-xl:w-auto max-xl:items-center">
                          <Checkbox
                            aria-label={t("batch.selectPage")}
                            checked={picked === pageIds.length || (picked > 0 && "indeterminate")}
                            onCheckedChange={(on) => toggle(pageIds, on === true)}
                          />
                        </TableHead>
                        <TableHead className="max-xl:flex max-xl:items-center">{t("finding")}</TableHead>
                        <TableHead className="max-xl:hidden">{t("severity")}</TableHead>
                        <TableHead className="max-xl:hidden">{t("execution.tableTitle")}</TableHead>
                        <TableHead className="max-xl:hidden">{t("execution.manualState")}</TableHead>
                        <TableHead className="max-xl:hidden">{t("execution.manualDetection")}</TableHead>
                        <TableHead className="max-xl:hidden">{t("execution.manualPrevention")}</TableHead>
                        <TableHead className="pr-6 text-right max-xl:hidden">{t("action")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody className="max-xl:block">
                      {data.items.map((item) => (
                        <TableRow
                          key={item.finding_id}
                          className="max-xl:flex max-xl:flex-wrap max-xl:items-center max-xl:px-4"
                        >
                          <TableCell className="max-xl:self-start xl:pl-6">
                            <Checkbox
                              aria-label={t("batch.selectOne", { id: item.finding_id })}
                              checked={selected.has(item.finding_id)}
                              onCheckedChange={(on) => toggle([item.finding_id], on === true)}
                            />
                          </TableCell>
                          <TableCell className="whitespace-normal max-xl:min-w-0 max-xl:flex-1 max-xl:basis-[calc(100%-3rem)] xl:min-w-48 xl:max-w-xs">
                            <Link
                              className="block break-words font-medium hover:underline"
                              href={`/function/findings/detail?id=${encodeURIComponent(item.finding_id)}&tab=defense`}
                            >
                              {item.name || item.vulnclass || t("unnamedFinding")}
                            </Link>
                            <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                              <span>#{item.finding_id}</span>
                              <StatusBadge domain="finding" value={item.finding_status} />
                              {item.basis ? (
                                <Badge variant="outline">
                                  {t(`basis.${item.basis}`, { result: t(`detectionResult.${item.result}`) })}
                                </Badge>
                              ) : null}
                              <RegressionBadge value={item.regression} />
                            </div>
                          </TableCell>
                          <TableCell>
                            <StatusBadge domain="severity" value={item.severity} dot />
                          </TableCell>
                          <TableCell className="max-w-64 whitespace-normal">
                            {item.execution_state !== "none" && item.execution_id ? (
                              <Link
                                className="flex flex-col gap-1 text-xs hover:underline"
                                href={`/function/findings/detail?id=${encodeURIComponent(item.finding_id)}&tab=defense`}
                              >
                                <span className="font-medium">
                                  #{item.execution_id} ·{" "}
                                  {item.execution_status
                                    ? t(`execution.status.${item.execution_status}`)
                                    : t("execution.tableTitle")}
                                </span>
                                {item.execution_state === "stale" ? (
                                  <span className="text-muted-foreground">{t("execution.stale")}</span>
                                ) : (
                                  <span className="text-muted-foreground">
                                    {item.execution_detection
                                      ? `${t(`execution.detection.${item.execution_detection}`)} · ${item.execution_prevention ? t(`execution.prevention.${item.execution_prevention}`) : t("execution.waitingEvidence")}`
                                      : t("execution.waitingEvidence")}
                                  </span>
                                )}
                              </Link>
                            ) : (
                              <span className="text-xs text-muted-foreground">{t("execution.notStarted")}</span>
                            )}
                          </TableCell>
                          <TableCell>
                            <DefenseStateBadge state={item.state} />
                            {item.plan_revision > 0 ? (
                              <p className="mt-1 text-xs text-muted-foreground">
                                {t("revision", { n: item.plan_revision })}
                              </p>
                            ) : null}
                          </TableCell>
                          <TableCell
                            className={cn(
                              item.state !== "current" && "max-xl:hidden",
                              item.state === "current" && item.detection === "missed" && "text-destructive",
                            )}
                          >
                            <span className="text-muted-foreground text-xs xl:hidden">
                              {t("execution.manualDetection")}{" "}
                            </span>
                            {item.state === "current" ? t(`detectionResult.${item.detection}`) : "—"}
                          </TableCell>
                          <TableCell className={cn(item.state !== "current" && "max-xl:hidden")}>
                            <span className="text-muted-foreground text-xs xl:hidden">
                              {t("execution.manualPrevention")}{" "}
                            </span>
                            {item.state === "current" ? t(`preventionResult.${item.prevention}`) : "—"}
                          </TableCell>
                          <TableCell className="text-right max-xl:ml-auto xl:pr-6">
                            <Button variant="ghost" size="sm" asChild>
                              <Link
                                href={`/function/findings/detail?id=${encodeURIComponent(item.finding_id)}&tab=defense`}
                              >
                                {t("openFinding")}
                                <ArrowUpRightIcon />
                              </Link>
                            </Button>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                  <TablePagination
                    page={page}
                    pageSize={limit}
                    total={data.total}
                    onPageChange={setPage}
                    onPageSizeChange={(size) => {
                      setLimit(size);
                      setPage(1);
                    }}
                  />
                </>
              )}
            </Card>
          </>
        ) : null}
      </div>
      {verifying ? (
        <FindingDefenseBatchDialog
          findingIds={[...selected]}
          onClose={() => setVerifying(false)}
          onStarted={() => {
            setSelected(new Set());
            setRefresh((value) => value + 1);
          }}
        />
      ) : null}
    </div>
  );
}

// useSearchParams (useAddressQuery) must sit under a Suspense boundary for static export.
export default function PurplePage() {
  return (
    <React.Suspense fallback={null}>
      <PurpleBoard />
    </React.Suspense>
  );
}
