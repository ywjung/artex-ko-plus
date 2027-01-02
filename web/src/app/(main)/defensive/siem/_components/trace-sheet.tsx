"use client";

// The overview's drill-down: the audit log requests behind one anomaly, bar
// or top-list value. Every click on a list, a bar or a source narrows the
// trace by an exact value; each step is kept so Back returns to the last one.

import * as React from "react";

import { useRouter } from "next/navigation";

import { format } from "date-fns";
import { ArrowLeftIcon, CrosshairIcon, DownloadIcon, ExternalLinkIcon, LinkIcon, XIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { HelpLink } from "@/components/help-link";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { huntTopic } from "@/lib/hunt-topics";
import { downloadSecurityJSON } from "@/lib/security-api";
import {
  SIEM_TRACE_EXPORT_MAX,
  SIEM_TRACE_ORIGINS,
  SIEM_TRACE_STATUSES,
  type SiemEvent,
  type SiemSpan,
  type SiemTrace,
  type SiemTraceExportFormat,
  type SiemTraceOrigin,
  type SiemTraceRequest,
  type SiemTraceStatus,
  siemApi,
} from "@/lib/siem-api";
import { barWindow, huntLink, pinnedTrace, siemLinkSearch, traceSpan } from "@/lib/siem-link";

import {
  errorText,
  intervalMs,
  OriginBadge,
  requestConfig,
  requestRows,
  stampLabel,
  TimelineChart,
  TopList,
} from "./parts";

export interface TraceQuery extends SiemTraceRequest {
  label?: string; // what was clicked, shown under the title
}

const VALUE_KEYS = ["source_ip", "user_agent", "user", "path", "rule"] as const;
const FIXED_KEYS = ["status", "origin", "from", "to"] as const;

// The hunting form, filled from a trace: its connection, the top asset, its
// path and window, and a question naming every other condition.
function huntHref(
  t: ReturnType<typeof useTranslations<"siem">>,
  sourceId: string,
  query: TraceQuery,
  data: SiemTrace,
): string {
  const conditions: string[] = [];
  for (const key of VALUE_KEYS) {
    const value = query[key];
    if (value) conditions.push(t(`trace.${key}`, { value }));
  }
  if (query.status) conditions.push(t(`trace.status.${query.status}`));
  if (query.origin) conditions.push(t(`trace.origins.${query.origin}`));
  const term = conditions.length
    ? t("trace.hunt.term", { conditions: conditions.join(", ") })
    : t("trace.hunt.termAll");
  const now = Date.now();
  const end = Math.min(new Date(query.to ?? data.end).getTime(), now);
  const start = Math.min(new Date(query.from ?? data.start).getTime(), end - 60_000);
  return huntLink({
    source: sourceId,
    term,
    researchTerm: huntTopic(query.rule ? [query.rule] : []),
    start,
    end,
    target: data.targets[0]?.key,
    path: query.path,
  });
}

function Chip({ label, onRemove }: { label: string; onRemove: () => void }) {
  const t = useTranslations("siem.trace");
  return (
    <Badge variant="secondary" className="h-auto max-w-full gap-1 py-1 font-normal">
      <span className="min-w-0 truncate font-mono" title={label}>
        {label}
      </span>
      <button
        type="button"
        onClick={onRemove}
        aria-label={t("remove")}
        title={t("remove")}
        className="-my-0.5 -mr-1 flex size-6 shrink-0 items-center justify-center rounded-sm hover:bg-foreground/10"
      >
        <XIcon className="size-3" />
      </button>
    </Badge>
  );
}

export function TraceSheet({
  sourceId,
  span,
  index,
  stack,
  onChange,
}: {
  sourceId: string;
  span: SiemSpan;
  index: string;
  stack: TraceQuery[];
  onChange: (stack: TraceQuery[]) => void;
}) {
  const t = useTranslations("siem");
  const router = useRouter();
  const query = stack.at(-1);
  const [data, setData] = React.useState<SiemTrace | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [exporting, setExporting] = React.useState<SiemTraceExportFormat | null>(null);
  const request = React.useRef(0);
  // The pages read after the trace's own ("더 보기"), where the next one
  // starts, and their warnings the trace did not already give.
  const [more, setMore] = React.useState<{ events: SiemEvent[]; next?: string; warnings: string[] }>({
    events: [],
    warnings: [],
  });
  const [loadingMore, setLoadingMore] = React.useState(false);

  // What the panel shows, pinned to its window, so an export or a shared link
  // reads the same requests later; an export asks in a period wide enough to
  // still hold them (a shared link is widened where it is opened).
  const shown = () => {
    if (!query || !data) return null;
    const { label: _label, ...filter } = query;
    const trace = pinnedTrace(filter, data.start, data.end);
    return { trace, span: traceSpan(span, trace, Date.now()) };
  };

  const exportAs = async (kind: SiemTraceExportFormat) => {
    const view = shown();
    if (!view || !data) return;
    setExporting(kind);
    try {
      const blob = await siemApi.exportTrace(sourceId, view.span, index, view.trace, kind);
      downloadSecurityJSON(blob, `siem-trace-${format(new Date(), "yyyyMMdd-HHmmss")}.${kind}`);
      if (data.total > SIEM_TRACE_EXPORT_MAX) {
        toast.message(
          t("trace.export.truncated", {
            max: SIEM_TRACE_EXPORT_MAX.toLocaleString(),
            total: data.total.toLocaleString(),
          }),
        );
      } else toast.success(t("trace.export.done", { n: data.total.toLocaleString() }));
    } catch (e) {
      toast.error(errorText(e));
    } finally {
      setExporting(null);
    }
  };

  const copyLink = async () => {
    const view = shown();
    if (!view) return;
    const search = siemLinkSearch({
      source: sourceId,
      ...(typeof span === "string" ? { range: span } : { custom: span }),
      index: index || undefined,
      trace: view.trace,
    });
    const link = `${window.location.origin}${window.location.pathname}?${search}`;
    try {
      await navigator.clipboard.writeText(link);
      toast.success(t("trace.share.copied"));
    } catch {
      // No clipboard outside a secure context: show it to copy by hand.
      window.prompt(t("trace.share.prompt"), link);
    }
  };

  React.useEffect(() => {
    const id = ++request.current;
    setLoadingMore(false); // what was still being read belongs to the trace left behind
    if (!query || !sourceId) {
      // Closed: the next trace starts from a blank panel, not the last one.
      setData(null);
      setError("");
      return;
    }
    const { label: _label, ...filter } = query;
    setLoading(true);
    setError("");
    setMore({ events: [], warnings: [] });
    siemApi
      .trace(sourceId, traceSpan(span, filter, Date.now()), index, filter)
      .then((trace) => {
        if (id !== request.current) return;
        setData(trace);
        setMore({ events: [], next: trace.next, warnings: [] });
      })
      .catch((e) => {
        if (id !== request.current) return;
        setData(null);
        setError(errorText(e));
      })
      .finally(() => {
        if (id === request.current) setLoading(false);
      });
  }, [query, sourceId, span, index]);

  const loadMore = () => {
    const view = shown();
    if (!view || !data || !more.next || loadingMore) return;
    const id = request.current;
    setLoadingMore(true);
    siemApi
      .traceEvents(sourceId, view.span, index, view.trace, more.next)
      .then((page) => {
        if (id !== request.current) return;
        setMore((m) => ({
          events: [...m.events, ...page.events],
          next: page.next,
          warnings: [
            ...m.warnings,
            ...page.warnings.filter((w) => !data.warnings.includes(w) && !m.warnings.includes(w)),
          ],
        }));
      })
      .catch((e) => {
        if (id === request.current) toast.error(errorText(e));
      })
      .finally(() => {
        if (id === request.current) setLoadingMore(false);
      });
  };

  // The keys scroll the requests from the start, and still do when the button that was pressed
  // is gone: the focus has fallen to what is around them then. Whatever else has it keeps it.
  const body = React.useRef<HTMLDivElement>(null);
  const opener = React.useRef<Element | null>(null);
  const steps = stack.length;
  // biome-ignore lint/correctness/useExhaustiveDependencies: each of them takes buttons away
  React.useEffect(() => {
    if (steps > 0 && document.activeElement?.contains(body.current)) body.current?.focus({ preventScroll: true });
  }, [steps, data, loadingMore]);

  const events = data ? [...data.events, ...more.events] : [];

  const pivot = (next: Partial<TraceQuery>) => {
    if (!query) return;
    const merged: TraceQuery = { ...query, ...next, label: undefined };
    if (Object.entries(next).every(([key, value]) => query[key as keyof TraceQuery] === value)) return;
    onChange([...stack, merged]);
  };
  const drop = (...keys: Array<keyof TraceQuery>) => {
    if (!query) return;
    const next: TraceQuery = { ...query, label: undefined };
    for (const key of keys) delete next[key];
    onChange([...stack, next]);
  };

  const step = data ? intervalMs(data.interval) : 0;
  const short = data ? new Date(data.end).getTime() - new Date(data.start).getTime() <= 86_400_000 : true;
  // What the trace was opened for, while it is still what is shown: without one
  // of its conditions, or with another value, the title would be untrue.
  const opened = stack.find((q) => q.label);
  const label =
    opened && query && [...VALUE_KEYS, ...FIXED_KEYS].every((key) => !opened[key] || opened[key] === query[key])
      ? opened.label
      : undefined;

  let summary = "";
  if (data && data.total === 0) summary = t("trace.none");
  else if (data) {
    summary = t("trace.summary", {
      total: data.total.toLocaleString(),
      first: data.first ? stampLabel(data.first) : "—",
      last: data.last ? stampLabel(data.last) : "—",
    });
  }

  return (
    <Sheet open={Boolean(query)} onOpenChange={(open) => (open ? undefined : onChange([]))}>
      <SheetContent
        side="right"
        className="w-full gap-0 data-[side=right]:w-full data-[side=right]:sm:max-w-5xl"
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          opener.current = document.activeElement;
          body.current?.focus({ preventScroll: true });
        }}
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          // A chart is opened from, too, and that is no HTML element.
          const from = opener.current;
          if (from instanceof HTMLElement || from instanceof SVGElement) from.focus({ preventScroll: true });
        }}
      >
        <SheetHeader className="border-b pr-12">
          <SheetTitle>{t("trace.title")}</SheetTitle>
          <SheetDescription className="text-xs">{label ?? t("trace.description")}</SheetDescription>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <HelpLink doc="opensearch-siem" section="상세-추적" className="w-fit" />
            <Button
              variant="outline"
              size="sm"
              className="h-7"
              disabled={!data || !query || loading}
              title={t("trace.hunt.title")}
              onClick={() => {
                if (data && query) router.push(huntHref(t, sourceId, query, data));
              }}
            >
              <CrosshairIcon />
              {t("trace.hunt.start")}
            </Button>
            {(["csv", "json"] as const).map((kind) => (
              <Button
                key={kind}
                variant="outline"
                size="sm"
                className="h-7"
                disabled={!data || !query || loading || exporting !== null || data.total === 0}
                title={t("trace.export.title", { max: SIEM_TRACE_EXPORT_MAX.toLocaleString() })}
                onClick={() => exportAs(kind)}
              >
                <DownloadIcon />
                {kind.toUpperCase()}
              </Button>
            ))}
            <Button
              variant="outline"
              size="sm"
              className="h-7"
              disabled={!data || !query || loading}
              title={t("trace.share.title")}
              onClick={copyLink}
            >
              <LinkIcon />
              {t("trace.share.copy")}
            </Button>
            {data && !loading
              ? data.discover.map((link) => (
                  <Button key={link.index} variant="outline" size="sm" className="h-7" asChild>
                    <a
                      href={link.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      title={query?.origin || query?.rule ? t("trace.discover.noOrigin") : t("trace.discover.title")}
                    >
                      <ExternalLinkIcon />
                      {data.discover.length > 1
                        ? t("trace.discover.openIndex", { index: link.index })
                        : t("trace.discover.open")}
                    </a>
                  </Button>
                ))
              : null}
          </div>
        </SheetHeader>

        {/* Only this part scrolls, so the button that closes the panel stays. */}
        {query ? (
          // biome-ignore lint/a11y/useSemanticElements: the sheet's own sections stay inside it
          <div
            ref={body}
            role="region"
            aria-label={t("trace.list")}
            // biome-ignore lint/a11y/noNoninteractiveTabindex: the keys scroll it
            tabIndex={0}
            className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-4 outline-none focus-visible:ring-1 focus-visible:ring-ring focus-visible:ring-inset"
          >
            <div className="flex flex-wrap items-center gap-2">
              {stack.length > 1 ? (
                <Button variant="outline" size="sm" className="h-7" onClick={() => onChange(stack.slice(0, -1))}>
                  <ArrowLeftIcon />
                  {t("trace.back")}
                </Button>
              ) : null}
              {query.from || query.to ? (
                <Chip
                  label={t("trace.window", {
                    from: query.from ? stampLabel(query.from) : "…",
                    to: query.to ? stampLabel(query.to) : "…",
                  })}
                  onRemove={() => drop("from", "to")}
                />
              ) : (
                <Badge variant="outline" className="font-normal">
                  {t("trace.allRange", {
                    range:
                      typeof span === "string"
                        ? t(`ranges.${span}`)
                        : t("trace.window", { from: stampLabel(span.start), to: stampLabel(span.end) }),
                  })}
                </Badge>
              )}
              {VALUE_KEYS.map((key) =>
                query[key] ? (
                  <Chip key={key} label={t(`trace.${key}`, { value: query[key] })} onRemove={() => drop(key)} />
                ) : null,
              )}
              <NativeSelect
                aria-label={t("trace.statusLabel")}
                value={query.status ?? ""}
                onChange={(e) => {
                  const value = e.target.value as SiemTraceStatus | "";
                  if (value) pivot({ status: value });
                  else drop("status");
                }}
                className="h-7 text-xs"
              >
                <NativeSelectOption value="">{t("trace.status.all")}</NativeSelectOption>
                {SIEM_TRACE_STATUSES.map((status) => (
                  <NativeSelectOption key={status} value={status}>
                    {t(`trace.status.${status}`)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
              {data?.fields.run || query.origin ? (
                <NativeSelect
                  aria-label={t("trace.originLabel")}
                  value={query.origin ?? ""}
                  onChange={(e) => {
                    const value = e.target.value as SiemTraceOrigin | "";
                    if (value) pivot({ origin: value });
                    else drop("origin");
                  }}
                  className="h-7 text-xs"
                >
                  <NativeSelectOption value="">{t("trace.origins.all")}</NativeSelectOption>
                  {SIEM_TRACE_ORIGINS.map((origin) => (
                    <NativeSelectOption key={origin} value={origin}>
                      {t(`trace.origins.${origin}`)}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              ) : null}
            </div>

            {error ? (
              <Alert variant="destructive">
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            ) : null}

            {loading && !data ? (
              <div className="space-y-3">
                <Skeleton className="h-5 w-64" />
                <Skeleton className="h-[220px] w-full" />
                <Skeleton className="h-40 w-full" />
              </div>
            ) : null}

            {data ? (
              <div className={loading ? "space-y-4 opacity-60 transition-opacity" : "space-y-4"}>
                <p className="font-medium text-sm tabular-nums">{summary}</p>
                {data.total > 0 && data.artex !== null && (data.artex > 0 || (data.unverified ?? 0) > 0) ? (
                  <p className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs tabular-nums">
                    {data.artex > 0 ? (
                      <button
                        type="button"
                        className="inline-flex items-center gap-1 hover:text-foreground"
                        title={t("trace.originHint")}
                        onClick={() => pivot({ origin: "artex" })}
                      >
                        <OriginBadge origin="artex" />
                        {data.artex.toLocaleString()}
                      </button>
                    ) : null}
                    {data.unverified ? (
                      <button
                        type="button"
                        className="inline-flex items-center gap-1 hover:text-foreground"
                        title={t("trace.originHint")}
                        onClick={() => pivot({ origin: "unverified" })}
                      >
                        <OriginBadge origin="unverified" />
                        {data.unverified.toLocaleString()}
                      </button>
                    ) : null}
                  </p>
                ) : null}
                {[...data.warnings, ...more.warnings].map((warning) => (
                  <Alert key={warning}>
                    <AlertDescription className="text-xs">{warning}</AlertDescription>
                  </Alert>
                ))}

                {data.total > 0 ? (
                  <>
                    <Card className="gap-3">
                      <CardHeader>
                        <CardTitle className="text-sm">{t("chart.requestsTitle")}</CardTitle>
                        <CardDescription className="text-xs">
                          {t("chart.interval", {
                            interval: t.has(`intervals.${data.interval}`)
                              ? t(`intervals.${data.interval}`)
                              : data.interval,
                          })}
                          {" · "}
                          {t("trace.chartHint")}
                        </CardDescription>
                      </CardHeader>
                      <CardContent>
                        <TimelineChart
                          name={t("chart.requestsTitle")}
                          data={requestRows(data.timeline)}
                          config={requestConfig(t)}
                          keys={data.status_classes ? ["ok", "client", "server"] : ["ok"]}
                          range={short ? "24h" : data.range}
                          onSelect={(time) => pivot(barWindow(time, step, data.start, data.end))}
                        />
                      </CardContent>
                    </Card>

                    <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                      <TopList
                        title={t("list.sources")}
                        items={data.sources}
                        missing={!data.fields.source_ip}
                        empty={t("empty")}
                        onSelect={(value) => pivot({ source_ip: value })}
                      />
                      <TopList
                        title={t("list.paths")}
                        items={data.paths}
                        missing={!data.fields.path}
                        empty={t("empty")}
                        onSelect={(value) => pivot({ path: value })}
                      />
                      <TopList
                        title={t("list.userAgents")}
                        items={data.user_agents}
                        missing={!data.fields.user_agent}
                        empty={t("empty")}
                        onSelect={(value) => pivot({ user_agent: value })}
                      />
                      {data.fields.user ? (
                        <TopList
                          title={t("list.users")}
                          items={data.users}
                          empty={t("empty")}
                          onSelect={(value) => pivot({ user: value })}
                        />
                      ) : null}
                      <TopList
                        title={t("list.status")}
                        items={data.status}
                        missing={!data.fields.status}
                        empty={t("empty")}
                      />
                      <TopList
                        title={t("list.methods")}
                        items={data.methods}
                        missing={!data.fields.method}
                        empty={t("empty")}
                      />
                      <TopList
                        title={t("list.actions")}
                        items={data.actions}
                        missing={!data.fields.action}
                        empty={t("empty")}
                      />
                    </div>
                    {data.approximate ? (
                      <p className="text-muted-foreground text-xs">{t("trace.approximate")}</p>
                    ) : null}

                    <Card className="gap-3">
                      <CardHeader>
                        <CardTitle className="text-sm">{t("trace.events")}</CardTitle>
                        <CardDescription className="text-xs">
                          {events.length < data.total
                            ? t("trace.shown", {
                                shown: events.length.toLocaleString(),
                                total: data.total.toLocaleString(),
                              })
                            : t("trace.allShown")}
                        </CardDescription>
                      </CardHeader>
                      <CardContent>
                        <Table>
                          <TableHeader>
                            <TableRow>
                              <TableHead>{t("col.time")}</TableHead>
                              <TableHead>{t("col.method")}</TableHead>
                              <TableHead>{t("col.path")}</TableHead>
                              <TableHead>{t("col.status")}</TableHead>
                              <TableHead>{t("col.source")}</TableHead>
                              {data.fields.user ? <TableHead>{t("col.user")}</TableHead> : null}
                              <TableHead>{t("col.userAgent")}</TableHead>
                              <TableHead>{t("col.action")}</TableHead>
                            </TableRow>
                          </TableHeader>
                          <TableBody>
                            {events.map((event, i) => {
                              const target = event.query ? `${event.path ?? ""}?${event.query}` : event.path;
                              return (
                                // Events have no id of their own; the position
                                // in a fixed, time-sorted page is stable.
                                // biome-ignore lint/suspicious/noArrayIndexKey: see above
                                <TableRow key={`${event.time}-${event.index}-${i}`}>
                                  <TableCell className="whitespace-nowrap text-xs">{stampLabel(event.time)}</TableCell>
                                  <TableCell className="font-mono text-xs">{event.method || "—"}</TableCell>
                                  <TableCell className="max-w-96 truncate font-mono text-xs" title={target}>
                                    {target || "—"}
                                  </TableCell>
                                  <TableCell className="font-mono text-xs">{event.status || "—"}</TableCell>
                                  <TableCell className="whitespace-nowrap font-mono text-xs">
                                    {event.source_ip && event.source_ip !== query.source_ip ? (
                                      <button
                                        type="button"
                                        className="underline decoration-dotted underline-offset-2 hover:text-foreground"
                                        title={t("trace.listHint")}
                                        onClick={() => pivot({ source_ip: event.source_ip })}
                                      >
                                        {event.source_ip}
                                      </button>
                                    ) : (
                                      event.source_ip || "—"
                                    )}
                                    <OriginBadge origin={event.origin} className="ml-1.5 font-sans" />
                                  </TableCell>
                                  {data.fields.user ? (
                                    <TableCell className="max-w-56 truncate text-xs" title={event.user}>
                                      {event.user || "—"}
                                    </TableCell>
                                  ) : null}
                                  <TableCell className="max-w-64 truncate text-xs" title={event.user_agent}>
                                    {event.user_agent || "—"}
                                  </TableCell>
                                  <TableCell className="text-xs">{event.action || "—"}</TableCell>
                                </TableRow>
                              );
                            })}
                          </TableBody>
                        </Table>
                        {more.next && events.length < data.total ? (
                          <div className="mt-3 flex justify-center">
                            <Button
                              variant="outline"
                              size="sm"
                              // Disabled, it would lose the focus while it waits.
                              aria-disabled={loadingMore}
                              className="aria-disabled:opacity-50"
                              title={t("trace.moreTitle")}
                              onClick={loadMore}
                            >
                              {loadingMore ? t("trace.moreLoading") : t("trace.more")}
                            </Button>
                          </div>
                        ) : null}
                      </CardContent>
                    </Card>
                  </>
                ) : null}

                <p className="text-muted-foreground text-xs">
                  {t("trace.scope", {
                    start: stampLabel(data.start),
                    end: stampLabel(data.end),
                    streams: data.streams.join(", ") || "—",
                  })}
                  {data.discover.length === 0 ? ` ${t("trace.discover.setup")}` : null}
                </p>
              </div>
            ) : null}
          </div>
        ) : null}
      </SheetContent>
    </Sheet>
  );
}
