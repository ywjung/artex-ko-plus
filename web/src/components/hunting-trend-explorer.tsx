"use client";

import * as React from "react";

import { ArrowUpIcon, PlayIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import type { HuntingTrendCollection, HuntingTrendInventory, HuntingTrendReport } from "@/lib/hunting-api";

type PriorityFilter = "all" | HuntingTrendReport["priority"];

const PRIORITY_LABEL_KEYS = { high: "priority.high", medium: "priority.medium", review: "priority.review" } as const;

interface HuntingTrendExplorerProps {
  reports: HuntingTrendReport[];
  collection: HuntingTrendCollection | null;
  inventory: HuntingTrendInventory | null;
  error: string;
  starting: boolean;
  huntBusy: boolean;
  onCollect: () => void;
  onHunt: (report: HuntingTrendReport, assetTarget?: string) => void;
}

export function HuntingTrendExplorer({
  reports,
  collection,
  inventory,
  error,
  starting,
  huntBusy,
  onCollect,
  onHunt,
}: HuntingTrendExplorerProps) {
  const t = useTranslations("hunting.trend");
  const [query, setQuery] = React.useState("");
  const [priority, setPriority] = React.useState<PriorityFilter>("all");
  const [selectedKey, setSelectedKey] = React.useState("");
  const listRef = React.useRef<HTMLElement>(null);
  const detailRef = React.useRef<HTMLElement>(null);
  const counts = React.useMemo(
    () => ({
      all: reports.length,
      high: reports.filter((report) => report.priority === "high").length,
      medium: reports.filter((report) => report.priority === "medium").length,
      review: reports.filter((report) => report.priority === "review").length,
    }),
    [reports],
  );
  const filtered = React.useMemo(() => {
    const term = query.trim().toLocaleLowerCase();
    return reports.filter((report) => {
      if (priority !== "all" && report.priority !== priority) return false;
      return (
        !term ||
        [report.title, report.term, report.summary, report.vendor, report.product].some((value) =>
          value?.toLocaleLowerCase().includes(term),
        )
      );
    });
  }, [reports, priority, query]);
  const selected = filtered.find((report) => report.topic_key === selectedKey) ?? filtered[0];

  React.useEffect(() => {
    if (!selectedKey || window.matchMedia("(min-width: 1024px)").matches) return;
    detailRef.current?.scrollIntoView({
      behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
      block: "start",
    });
  }, [selectedKey]);

  return (
    <Card className="gap-0 py-0">
      <CardHeader className="flex flex-row items-start justify-between gap-3 py-4">
        <div className="space-y-1">
          <CardTitle className="text-base">{t("title")}</CardTitle>
          <CardDescription>{t("description")}</CardDescription>
        </div>
        <Button variant="outline" size="sm" onClick={onCollect} disabled={starting || collection?.busy}>
          {starting || collection?.busy ? <Spinner /> : <RefreshCwIcon />}
          {t("collectNow")}
        </Button>
      </CardHeader>
      <CardContent className="space-y-3 pb-4">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted-foreground text-xs">
          <span>
            {t.rich("reportCount", {
              count: reports.length,
              b: (chunks) => <strong className="text-foreground">{chunks}</strong>,
            })}
          </span>
          {collection?.last_success ? (
            <span>{t("lastCollected", { time: new Date(collection.last_success).toLocaleString() })}</span>
          ) : null}
          {inventory?.available ? (
            <span>
              {inventory.truncated
                ? t("inventoryComparedTruncated", { count: inventory.scanned_assets })
                : t("inventoryCompared", { count: inventory.scanned_assets })}
            </span>
          ) : null}
          {collection?.busy ? <span>{t("collecting")}</span> : null}
        </div>
        {collection?.last_error ? (
          <p className="text-amber-700 text-xs dark:text-amber-500">
            {t("collectionError", { error: collection.last_error })}
          </p>
        ) : null}
        {inventory && !inventory.available ? (
          <p className="text-amber-700 text-xs dark:text-amber-500">{t("inventoryUnavailable")}</p>
        ) : null}
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
          <div className="relative min-w-0 flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              aria-label={t("searchLabel")}
              type="search"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder={t("searchPlaceholder")}
              className="pl-9"
            />
          </div>
          <fieldset className="flex max-w-full gap-1 overflow-x-auto">
            <legend className="sr-only">{t("filterLegend")}</legend>
            {(["all", "high", "medium", "review"] as const).map((value) => (
              <Button
                key={value}
                type="button"
                variant={priority === value ? "secondary" : "ghost"}
                size="sm"
                aria-pressed={priority === value}
                className="shrink-0"
                onClick={() => setPriority(value)}
              >
                {value === "all" ? t("priority.all") : t(PRIORITY_LABEL_KEYS[value])} {counts[value]}
              </Button>
            ))}
          </fieldset>
        </div>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
          <section
            ref={listRef}
            className="flex flex-col overflow-hidden rounded-lg border lg:h-[calc(100vh-390px)] lg:max-h-[540px] lg:min-h-[320px]"
            aria-label={t("listLabel")}
          >
            <div className="flex items-center justify-between border-b px-3 py-2 text-muted-foreground text-xs">
              <span>{t("listHeading")}</span>
              <span>{t("itemCount", { count: filtered.length })}</span>
            </div>
            <div className="h-64 overflow-y-auto lg:h-auto lg:min-h-0 lg:flex-1">
              {filtered.length ? (
                filtered.map((report) => (
                  <button
                    key={report.topic_key}
                    type="button"
                    aria-pressed={selected?.topic_key === report.topic_key}
                    onClick={() => setSelectedKey(report.topic_key)}
                    className={`w-full border-b px-3 py-2.5 text-left transition-colors last:border-b-0 hover:bg-muted/60 ${
                      selected?.topic_key === report.topic_key
                        ? "bg-primary/5 shadow-[inset_3px_0_0_var(--primary)]"
                        : ""
                    }`}
                  >
                    <span className="flex items-center gap-2 text-muted-foreground text-xs">
                      <Badge
                        variant={report.priority === "high" ? "destructive" : "outline"}
                        className="px-1.5 py-0 text-[10px]"
                      >
                        {t(PRIORITY_LABEL_KEYS[report.priority])}
                      </Badge>
                      <span>{new Date(report.published_at).toLocaleDateString()}</span>
                      {(report.asset_match_count ?? 0) > 0 ? (
                        <span className="ml-auto text-amber-700 dark:text-amber-500">
                          {t("assetClue", { count: report.asset_match_count ?? 0 })}
                        </span>
                      ) : null}
                    </span>
                    <span className="mt-1 line-clamp-2 block font-medium text-sm leading-snug">{report.title}</span>
                  </button>
                ))
              ) : (
                <p className="p-4 text-muted-foreground text-sm">{t("noMatch")}</p>
              )}
            </div>
          </section>
          <article
            ref={detailRef}
            key={selected?.topic_key ?? "empty"}
            className="flex h-[440px] min-h-64 flex-col overflow-hidden rounded-lg border lg:h-[calc(100vh-390px)] lg:max-h-[540px] lg:min-h-[320px]"
            aria-label={t("detailLabel")}
          >
            {selected ? (
              <>
                <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-4">
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant={selected.priority === "high" ? "destructive" : "outline"}>
                        {t(PRIORITY_LABEL_KEYS[selected.priority])}
                      </Badge>
                      <span className="text-muted-foreground text-xs">
                        {new Date(selected.published_at).toLocaleDateString()}
                      </span>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        className="ml-auto lg:hidden"
                        onClick={() => listRef.current?.scrollIntoView({ block: "start" })}
                      >
                        <ArrowUpIcon />
                        {t("backToList")}
                      </Button>
                    </div>
                    <h3 className="font-semibold text-base leading-snug">{selected.title}</h3>
                  </div>
                  <div className="space-y-1.5">
                    <p className="font-medium text-xs">{t("summary")}</p>
                    <p className="whitespace-pre-wrap text-muted-foreground text-sm leading-relaxed">
                      {selected.summary || t("summaryFallback")}
                    </p>
                  </div>
                  {selected.product ? (
                    <div className="space-y-1.5">
                      <p className="font-medium text-xs">{t("productHeading")}</p>
                      <p className="text-sm">{[selected.vendor, selected.product].filter(Boolean).join(" ")}</p>
                    </div>
                  ) : null}
                  <div className="space-y-1.5">
                    <p className="font-medium text-xs">{t("reasonHeading")}</p>
                    <p className="text-muted-foreground text-sm leading-relaxed">{selected.reason}</p>
                  </div>
                  {(selected.asset_match_count ?? 0) > 0 ? (
                    <div className="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-xs">
                      <p className="font-medium">
                        {t("assetMatchHeading", { count: selected.asset_match_count ?? 0 })}
                      </p>
                      {selected.asset_matches?.map((match) => (
                        <div
                          key={match.asset_id}
                          className="flex flex-wrap items-center justify-between gap-2 border-amber-500/20 border-t pt-2"
                        >
                          <span>
                            {t("assetMatchLine", {
                              label: match.label,
                              observed: match.observed,
                              basis: match.basis === "kev_product" ? t("basis.kevProduct") : t("basis.articleTitle"),
                              date: new Date(match.last_seen).toLocaleDateString(),
                            })}
                          </span>
                          {match.target ? (
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={huntBusy}
                              onClick={() => onHunt(selected, match.target)}
                            >
                              {t("setAsset")}
                            </Button>
                          ) : null}
                        </div>
                      ))}
                      {(selected.asset_match_count ?? 0) > (selected.asset_matches?.length ?? 0) ? (
                        <p>{t("topShown", { count: selected.asset_matches?.length ?? 0 })}</p>
                      ) : null}
                    </div>
                  ) : null}
                  <div className="space-y-1.5">
                    <p className="font-medium text-xs">{t("sourcesHeading")}</p>
                    <div className="flex flex-wrap gap-x-3 gap-y-1">
                      {selected.references.map((reference) => (
                        <a
                          key={reference.url}
                          href={reference.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          title={reference.title}
                          className="text-primary text-xs underline underline-offset-2"
                        >
                          {reference.source}
                        </a>
                      ))}
                    </div>
                  </div>
                  <p className="text-muted-foreground text-xs">{t("productNote")}</p>
                </div>
                <div className="border-t bg-background p-3">
                  <Button size="sm" onClick={() => onHunt(selected)} disabled={huntBusy}>
                    <PlayIcon />
                    {t("huntWithReport")}
                  </Button>
                </div>
              </>
            ) : (
              <p className="p-4 text-muted-foreground text-sm">{reports.length ? t("selectPrompt") : t("empty")}</p>
            )}
          </article>
        </div>
      </CardContent>
    </Card>
  );
}
