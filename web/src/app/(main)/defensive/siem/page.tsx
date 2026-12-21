"use client";

import * as React from "react";

import Link from "next/link";

import { format } from "date-fns";
import { RefreshCwIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";

import { HelpLink } from "@/components/help-link";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  type ChartConfig,
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { HttpError } from "@/lib/api";
import { type SecuritySource, securityApi, securitySourceType } from "@/lib/security-api";
import {
  SIEM_ANOMALY_KINDS,
  SIEM_RANGES,
  type SiemAnomaly,
  type SiemAnomalyKind,
  type SiemBucket,
  type SiemLogs,
  type SiemOverview,
  type SiemRange,
  type SiemTerm,
  siemApi,
} from "@/lib/siem-api";
import { cn } from "@/lib/utils";

const SOURCE_KEY = "artex.siem.source";
const RANGE_KEY = "artex.siem.range";

// Series colors validated for color-vision deficiency on the light and dark
// chart surfaces; values and labels stay in text colors.
const SERIES = {
  ok: { light: "#257de0", dark: "#338ced" },
  client: { light: "#f2a600", dark: "#d28e05" },
  server: { light: "#ec4647", dark: "#d93f40" },
  detections: { light: "#f47230", dark: "#e76624" },
};

const LEVELS = ["critical", "high", "medium", "low", "informational"];
const LEVEL_BADGE: Record<string, "destructive" | "outline" | "secondary"> = {
  critical: "destructive",
  high: "destructive",
  medium: "outline",
};
const TACTICS = [
  "reconnaissance",
  "resource_development",
  "initial_access",
  "execution",
  "persistence",
  "privilege_escalation",
  "defense_evasion",
  "credential_access",
  "discovery",
  "lateral_movement",
  "collection",
  "command_and_control",
  "exfiltration",
  "impact",
];

function eligible(source: SecuritySource) {
  return securitySourceType(source.config) === "opensearch" && source.enabled && source.credential_set;
}

function errorText(error: unknown) {
  return error instanceof HttpError || error instanceof Error ? error.message : String(error);
}

function count(value: number | null | undefined) {
  return value == null ? "—" : value.toLocaleString();
}

function timeLabel(value: string, range: SiemRange) {
  return format(new Date(value), range === "1h" || range === "24h" ? "HH:mm" : "MM/dd HH:mm");
}

// Rule titles often share a prefix (e.g. "ARTEX practice - "); listing them
// without it leaves room for the part that differs. The full title stays in
// the tooltip.
function ruleNamer(names: string[]) {
  const first = names[0] ?? "";
  const cut = first.indexOf(" - ");
  const prefix = cut > 0 ? first.slice(0, cut + 3) : "";
  if (!prefix || names.length < 2 || !names.every((name) => name.startsWith(prefix) && name.length > prefix.length)) {
    return (name: string) => name;
  }
  return (name: string) => name.slice(prefix.length);
}

function stampLabel(value: string) {
  return format(new Date(value), "MM/dd HH:mm:ss");
}

// The text shown instead of a panel's content, or null when it has content.
function emptyText(t: (key: string) => string, missing: boolean | undefined, empty: boolean, emptyMessage: string) {
  if (missing) return t("fieldMissing");
  return empty ? emptyMessage : null;
}

function Kpi({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <Card className="gap-1 py-4">
      <CardContent className="px-4">
        <div className="text-muted-foreground text-xs">{label}</div>
        <div className="mt-1 font-semibold text-2xl tabular-nums">{value}</div>
        {hint ? <div className="mt-1 truncate text-muted-foreground text-xs">{hint}</div> : null}
      </CardContent>
    </Card>
  );
}

function LevelBadge({ level }: { level: string }) {
  const t = useTranslations("siem");
  const known = LEVELS.includes(level) ? level : "unknown";
  return (
    <Badge
      variant={LEVEL_BADGE[known] ?? "secondary"}
      className={cn(known === "medium" && "border-amber-500/50 text-amber-700 dark:text-amber-300")}
    >
      {t(`level.${known}`)}
    </Badge>
  );
}

function anomalyDetail(t: ReturnType<typeof useTranslations<"siem">>, a: SiemAnomaly, interval: string) {
  const n = (value: number | undefined) => (value ?? 0).toLocaleString(undefined, { maximumFractionDigits: 1 });
  switch (a.kind) {
    case "request_spike":
    case "error_spike":
      return t(`anomaly.detail.${a.kind}`, {
        time: a.time ? format(new Date(a.time), "MM/dd HH:mm") : "",
        interval,
        count: n(a.count),
        baseline: n(a.baseline),
      });
    case "path_scan":
      return t("anomaly.detail.path_scan", {
        subject: a.subject ?? "",
        paths: n(a.paths),
        count: n(a.count),
        ratio: n((a.ratio ?? 0) * 100),
      });
    case "attack_tool":
      return a.sources?.length
        ? t("anomaly.detail.attack_tool", {
            subject: a.subject ?? "",
            count: n(a.count),
            sources: a.sources.map((s) => `${s.key} (${n(s.count)})`).join(", "),
          })
        : t("anomaly.detail.attack_toolNoSource", { subject: a.subject ?? "", count: n(a.count) });
    default:
      return t("anomaly.detail.auth_failures", { subject: a.subject ?? "", count: n(a.count) });
  }
}

// Signals found in the audit logs, strongest first. The checks line says
// which ones ran, so "none" never hides a check that had no field to read.
function AnomalyCard({ logs, interval }: { logs: SiemLogs; interval: string }) {
  const t = useTranslations("siem");
  const kinds = (list: readonly SiemAnomalyKind[]) => list.map((kind) => t(`anomaly.kind.${kind}`)).join(" · ");
  const skipped = SIEM_ANOMALY_KINDS.filter((kind) => !logs.anomaly_checks.includes(kind));
  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-sm">
          {t("anomaly.title")}
          {logs.anomalies.length > 0 ? (
            <span className="ml-2 font-normal text-muted-foreground tabular-nums">{logs.anomalies.length}</span>
          ) : null}
        </CardTitle>
        <CardDescription className="text-xs">{t("anomaly.description")}</CardDescription>
        <CardAction>
          <HelpLink doc="opensearch-siem" section="이상-징후-판단-기준" />
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-3">
        {logs.anomalies.length === 0 ? (
          <p className="text-muted-foreground text-xs">{t("anomaly.none")}</p>
        ) : (
          <ul className="divide-y text-xs">
            {logs.anomalies.map((a) => (
              <li
                key={`${a.kind}-${a.time ?? ""}-${a.subject ?? ""}`}
                className="flex items-start gap-2 py-2 first:pt-0 last:pb-0"
              >
                <LevelBadge level={a.severity} />
                <div className="min-w-0 flex-1">
                  <div className="font-medium">{t(`anomaly.kind.${a.kind}`)}</div>
                  <div className="break-words text-muted-foreground">{anomalyDetail(t, a, interval)}</div>
                </div>
              </li>
            ))}
          </ul>
        )}
        <p className="text-muted-foreground text-xs">
          {t("anomaly.checked", { kinds: kinds(logs.anomaly_checks) })}
          {skipped.length > 0 ? ` · ${t("anomaly.skipped", { kinds: kinds(skipped) })}` : null}
        </p>
      </CardContent>
    </Card>
  );
}

// A ranked list with one bar per row: one series, so no legend; the count is
// always printed, so the bar is never the only carrier of the value.
function TopList({
  title,
  description,
  items,
  missing,
  empty,
  label,
}: {
  title: string;
  description?: string;
  items: SiemTerm[];
  missing?: boolean;
  empty: string;
  label?: (key: string) => React.ReactNode;
}) {
  const t = useTranslations("siem");
  const max = Math.max(1, ...items.map((item) => item.count));
  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-sm">{title}</CardTitle>
        {description ? <CardDescription className="text-xs">{description}</CardDescription> : null}
      </CardHeader>
      <CardContent>
        {emptyText(t, missing, items.length === 0, empty) !== null ? (
          <p className="text-muted-foreground text-xs">{emptyText(t, missing, items.length === 0, empty)}</p>
        ) : (
          <ul className="space-y-1.5">
            {items.map((item) => (
              <li key={item.key} className="relative overflow-hidden rounded-md px-2 py-1 text-xs" title={item.key}>
                <span
                  aria-hidden
                  className="absolute inset-y-0 left-0 rounded-md bg-[#257de0]/15 dark:bg-[#338ced]/25"
                  style={{ width: `${(item.count / max) * 100}%` }}
                />
                <span className="relative flex items-center justify-between gap-3">
                  <span className="min-w-0 truncate font-mono">{label ? label(item.key) : item.key || "—"}</span>
                  <span className="shrink-0 font-medium tabular-nums">{item.count.toLocaleString()}</span>
                </span>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

function TimelineChart({
  data,
  config,
  keys,
  range,
}: {
  data: Array<Record<string, number | string>>;
  config: ChartConfig;
  keys: string[];
  range: SiemRange;
}) {
  return (
    <ChartContainer config={config} className="h-[220px] w-full">
      <BarChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} barCategoryGap={1}>
        <CartesianGrid vertical={false} />
        <XAxis
          dataKey="time"
          tickLine={false}
          axisLine={false}
          tick={{ fontSize: 10 }}
          tickMargin={6}
          minTickGap={24}
          tickFormatter={(value) => timeLabel(String(value), range)}
        />
        <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fontSize: 10 }} width={40} />
        <ChartTooltip
          cursor={{ fillOpacity: 0.15 }}
          content={
            <ChartTooltipContent
              indicator="dot"
              labelFormatter={(_, payload) => stampLabel(String(payload?.[0]?.payload?.time ?? ""))}
            />
          }
        />
        {keys.length > 1 ? <ChartLegend itemSorter={null} content={<ChartLegendContent />} /> : null}
        {keys.map((key, i) => (
          <Bar
            key={key}
            dataKey={key}
            stackId="1"
            fill={`var(--color-${key})`}
            stroke="var(--card)"
            strokeWidth={keys.length > 1 ? 1 : 0}
            radius={i === keys.length - 1 ? [3, 3, 0, 0] : 0}
          />
        ))}
      </BarChart>
    </ChartContainer>
  );
}

function requestRows(timeline: SiemBucket[]) {
  return timeline.map((bucket) => {
    const client = bucket.client_errors ?? 0;
    const server = bucket.server_errors ?? 0;
    return { time: bucket.time, ok: Math.max(0, bucket.total - client - server), client, server };
  });
}

export default function SiemOverviewPage() {
  const t = useTranslations("siem");
  const [sources, setSources] = React.useState<SecuritySource[] | null>(null);
  const [sourceError, setSourceError] = React.useState("");
  const [sourceId, setSourceId] = React.useState("");
  const [range, setRange] = React.useState<SiemRange>("24h");
  const [index, setIndex] = React.useState("");
  const [data, setData] = React.useState<SiemOverview | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [loadedAt, setLoadedAt] = React.useState<Date | null>(null);
  const request = React.useRef(0);

  React.useEffect(() => {
    securityApi
      .sources()
      .then((result) => {
        const sources = result.sources ?? [];
        setSources(sources);
        const usable = sources.filter(eligible);
        const saved = window.localStorage.getItem(SOURCE_KEY);
        setSourceId(usable.find((s) => s.id === saved)?.id ?? usable[0]?.id ?? "");
        const savedRange = window.localStorage.getItem(RANGE_KEY);
        if (SIEM_RANGES.includes(savedRange as SiemRange)) setRange(savedRange as SiemRange);
      })
      .catch((e) => setSourceError(errorText(e)));
  }, []);

  const load = React.useCallback(() => {
    if (!sourceId) return;
    const id = ++request.current;
    setLoading(true);
    setError("");
    siemApi
      .overview(sourceId, range, index)
      .then((overview) => {
        if (id !== request.current) return;
        setData(overview);
        setLoadedAt(new Date());
      })
      .catch((e) => {
        if (id !== request.current) return;
        setData(null);
        setError(errorText(e));
      })
      .finally(() => {
        if (id === request.current) setLoading(false);
      });
  }, [sourceId, range, index]);

  React.useEffect(load, [load]);

  const usable = (sources ?? []).filter(eligible);
  const skipped = (sources ?? []).filter((s) => securitySourceType(s.config) === "opensearch" && !eligible(s)).length;
  const logs = data?.logs ?? null;
  const intervalLabel =
    data && t.has(`intervals.${data.interval}`) ? t(`intervals.${data.interval}`) : (data?.interval ?? "");
  const detections = data?.detections ?? null;
  const hasStatusClasses = logs?.client_errors != null;

  const requestConfig = {
    ok: { label: t("chart.ok"), theme: SERIES.ok },
    client: { label: t("chart.client"), theme: SERIES.client },
    server: { label: t("chart.server"), theme: SERIES.server },
  } satisfies ChartConfig;
  const detectionConfig = { total: { label: t("chart.detections"), theme: SERIES.detections } } satisfies ChartConfig;

  let detectionHint: string | undefined;
  if (data?.alerts) detectionHint = t("kpi.alertDocs", { n: count(data.alerts.total) });
  else if (data && !detections) detectionHint = t("noDetections");

  // A trend with nothing to plot shows the same message as the other panels
  // instead of an empty axis.
  let requestNote: string | undefined;
  if (!logs) requestNote = t("noAudit");
  else if (logs.total === 0) requestNote = t("empty");
  let detectionNote: string | undefined;
  if (!detections) detectionNote = t("noDetections");
  else if (detections.total === 0) detectionNote = t("detection.none");

  const ruleName = ruleNamer([
    ...(detections?.rules ?? []).map((rule) => rule.name),
    ...(detections?.recent ?? []).map((finding) => finding.rule),
  ]);

  const tacticLabel = (key: string) => (TACTICS.includes(key) ? t(`tactic.${key}`) : key);

  return (
    <main className="flex flex-col gap-4 p-4 md:p-6">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <h1 className="font-semibold text-xl">{t("title")}</h1>
          <p className="mt-1 text-muted-foreground text-sm">{t("description")}</p>
        </div>
        <HelpLink doc="opensearch-siem" section="앱-안의-siem-개요" />
      </div>

      {sourceError ? (
        <Alert variant="destructive">
          <AlertDescription>{sourceError}</AlertDescription>
        </Alert>
      ) : null}

      {sources !== null && usable.length === 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("noSource.title")}</CardTitle>
            <CardDescription>
              {skipped > 0 ? t("noSource.disabled", { n: skipped }) : t("noSource.description")}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Button asChild size="sm">
              <Link href="/function/purple/sources/">{t("noSource.action")}</Link>
            </Button>
          </CardContent>
        </Card>
      ) : null}

      {usable.length > 0 ? (
        <div className="flex flex-wrap items-end gap-3">
          <label htmlFor="siem-source" className="flex flex-col gap-1 text-muted-foreground text-xs">
            {t("source")}
            <NativeSelect
              id="siem-source"
              value={sourceId}
              onChange={(e) => {
                setSourceId(e.target.value);
                setIndex("");
                window.localStorage.setItem(SOURCE_KEY, e.target.value);
              }}
              className="min-w-56"
            >
              {usable.map((s) => (
                <NativeSelectOption key={s.id} value={s.id}>
                  {s.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </label>
          <label htmlFor="siem-index" className="flex flex-col gap-1 text-muted-foreground text-xs">
            {t("index")}
            <NativeSelect id="siem-index" value={index} onChange={(e) => setIndex(e.target.value)} className="min-w-56">
              <NativeSelectOption value="">{t("allIndexes")}</NativeSelectOption>
              {(data?.indexes ?? []).map((name) => (
                <NativeSelectOption key={name} value={name}>
                  {name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </label>
          <fieldset className="flex flex-col gap-1 text-muted-foreground text-xs">
            <legend className="mb-1">{t("range")}</legend>
            <div className="flex rounded-lg border bg-muted/30 p-0.5">
              {SIEM_RANGES.map((value) => (
                <button
                  key={value}
                  type="button"
                  aria-pressed={range === value}
                  onClick={() => {
                    setRange(value);
                    window.localStorage.setItem(RANGE_KEY, value);
                  }}
                  className={cn(
                    "rounded-md px-3 py-1 text-xs transition-colors",
                    range === value
                      ? "bg-background text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t(`ranges.${value}`)}
                </button>
              ))}
            </div>
          </fieldset>
          <Button variant="outline" size="sm" onClick={load} disabled={loading} className="mb-px">
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
            {t("refresh")}
          </Button>
          {loadedAt ? (
            <span className="mb-1.5 text-muted-foreground text-xs">
              {t("loadedAt", { time: format(loadedAt, "HH:mm:ss") })}
            </span>
          ) : null}
        </div>
      ) : null}

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      ) : null}

      {data && (data.warnings.length > 0 || data.approximate) ? (
        <Alert>
          <AlertDescription>
            <ul className="list-disc space-y-1 pl-4 text-xs">
              {data.approximate ? <li>{t("approximate")}</li> : null}
              {data.warnings.map((warning) => (
                <li key={warning}>{warning}</li>
              ))}
            </ul>
          </AlertDescription>
        </Alert>
      ) : null}

      {loading && !data ? (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          {["a", "b", "c", "d", "e", "f"].map((key) => (
            <Skeleton key={key} className="h-24" />
          ))}
        </div>
      ) : null}

      {data ? (
        <div className={cn("flex flex-col gap-4", loading && "opacity-60")}>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            <Kpi label={t("kpi.requests")} value={count(logs?.total)} hint={logs ? undefined : t("noAudit")} />
            <Kpi label={t("kpi.sources")} value={count(logs?.sources)} />
            <Kpi
              label={t("kpi.errors")}
              value={hasStatusClasses ? count((logs?.client_errors ?? 0) + (logs?.server_errors ?? 0)) : "—"}
              hint={
                hasStatusClasses
                  ? t("kpi.errorsHint", { client: count(logs?.client_errors), server: count(logs?.server_errors) })
                  : undefined
              }
            />
            <Kpi label={t("kpi.auth")} value={count(logs?.auth_failures)} hint={t("kpi.authHint")} />
            <Kpi label={t("kpi.detections")} value={detections ? count(detections.total) : "—"} hint={detectionHint} />
            <Kpi label={t("kpi.runs")} value={count(logs?.runs)} hint={t("kpi.runsHint")} />
          </div>

          {logs ? <AnomalyCard logs={logs} interval={intervalLabel} /> : null}

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2">
              <CardHeader>
                <CardTitle className="text-sm">{t("chart.requestsTitle")}</CardTitle>
                <CardDescription className="text-xs">
                  {t("chart.interval", { interval: intervalLabel })}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {requestNote || !logs ? (
                  <p className="text-muted-foreground text-xs">{requestNote}</p>
                ) : (
                  <TimelineChart
                    data={requestRows(logs.timeline)}
                    config={requestConfig}
                    keys={hasStatusClasses ? ["ok", "client", "server"] : ["ok"]}
                    range={data.range}
                  />
                )}
              </CardContent>
            </Card>
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">{t("chart.detectionsTitle")}</CardTitle>
                <CardDescription className="text-xs">{t("chart.detectionsHint")}</CardDescription>
              </CardHeader>
              <CardContent>
                {detectionNote || !detections ? (
                  <p className="text-muted-foreground text-xs">{detectionNote}</p>
                ) : (
                  <TimelineChart
                    data={detections.timeline.map((bucket) => ({ time: bucket.time, total: bucket.total }))}
                    config={detectionConfig}
                    keys={["total"]}
                    range={data.range}
                  />
                )}
              </CardContent>
            </Card>
          </div>

          {detections ? (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
              <Card className="gap-3">
                <CardHeader>
                  <CardTitle className="text-sm">{t("detection.rules")}</CardTitle>
                </CardHeader>
                <CardContent>
                  {detections.rules.length === 0 ? (
                    <p className="text-muted-foreground text-xs">{t("detection.none")}</p>
                  ) : (
                    <ul className="space-y-2 text-xs">
                      {detections.rules.map((rule) => (
                        <li key={`${rule.name}-${rule.level}`} className="flex items-center gap-2">
                          <LevelBadge level={rule.level} />
                          <span className="min-w-0 flex-1 truncate" title={rule.name}>
                            {ruleName(rule.name)}
                          </span>
                          <span className="font-medium tabular-nums">{rule.count.toLocaleString()}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </CardContent>
              </Card>
              <TopList
                title={t("detection.tactics")}
                description={
                  detections.techniques.length
                    ? detections.techniques.map((item) => `${item.key} ${item.count}`).join(" · ")
                    : undefined
                }
                items={detections.tactics}
                empty={t("detection.none")}
                label={tacticLabel}
              />
              <TopList title={t("detection.sources")} items={detections.sources} empty={t("detection.none")} />
            </div>
          ) : null}

          {logs ? (
            <>
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-4">
                <TopList
                  title={t("list.status")}
                  items={logs.status}
                  missing={!data.fields.status}
                  empty={t("empty")}
                />
                <TopList
                  title={t("list.methods")}
                  items={logs.methods}
                  missing={!data.fields.method}
                  empty={t("empty")}
                />
                <TopList
                  title={t("list.actions")}
                  items={logs.actions}
                  missing={!data.fields.action}
                  empty={t("empty")}
                />
                <TopList
                  title={t("list.authSources")}
                  description={t("kpi.authHint")}
                  items={logs.auth_sources}
                  missing={!data.fields.status || !data.fields.source_ip}
                  empty={t("empty")}
                />
              </div>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <TopList title={t("list.paths")} items={logs.paths} missing={!data.fields.path} empty={t("empty")} />
                <TopList
                  title={t("list.sources")}
                  items={logs.top_sources}
                  missing={!data.fields.source_ip}
                  empty={t("empty")}
                />
                <TopList
                  title={t("list.userAgents")}
                  items={logs.user_agents}
                  missing={!data.fields.user_agent}
                  empty={t("empty")}
                />
              </div>

              <Card className="gap-3">
                <CardHeader>
                  <CardTitle className="text-sm">{t("runs.title")}</CardTitle>
                  <CardDescription className="text-xs">{t("runs.description")}</CardDescription>
                </CardHeader>
                <CardContent>
                  {emptyText(t, !data.fields.run, logs.run_list.length === 0, t("runs.none")) !== null ? (
                    <p className="text-muted-foreground text-xs">
                      {emptyText(t, !data.fields.run, logs.run_list.length === 0, t("runs.none"))}
                    </p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>{t("runs.id")}</TableHead>
                          <TableHead className="text-right">{t("runs.events")}</TableHead>
                          <TableHead>{t("runs.actions")}</TableHead>
                          <TableHead>{t("runs.first")}</TableHead>
                          <TableHead>{t("runs.last")}</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {logs.run_list.map((run) => (
                          <TableRow key={run.id}>
                            <TableCell className="font-mono text-xs">{run.id}</TableCell>
                            <TableCell className="text-right tabular-nums">{run.events.toLocaleString()}</TableCell>
                            <TableCell className="text-xs">
                              {run.actions.map((action) => `${action.key} ${action.count}`).join(" · ") || "—"}
                            </TableCell>
                            <TableCell className="text-xs">{stampLabel(run.first)}</TableCell>
                            <TableCell className="text-xs">{stampLabel(run.last)}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </>
          ) : null}

          {detections && detections.recent.length > 0 ? (
            <Card className="gap-3">
              <CardHeader>
                <CardTitle className="text-sm">{t("recentDetections")}</CardTitle>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>{t("col.time")}</TableHead>
                      <TableHead>{t("col.level")}</TableHead>
                      <TableHead>{t("col.rule")}</TableHead>
                      <TableHead>{t("col.source")}</TableHead>
                      <TableHead>{t("col.path")}</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {detections.recent.map((finding) => (
                      <TableRow
                        key={`${finding.time}-${finding.index}-${finding.rule}-${finding.source_ip}-${finding.path}`}
                      >
                        <TableCell className="whitespace-nowrap text-xs">{stampLabel(finding.time)}</TableCell>
                        <TableCell>
                          <LevelBadge level={finding.level} />
                        </TableCell>
                        <TableCell className="max-w-72 truncate text-xs" title={finding.rule}>
                          {ruleName(finding.rule)}
                        </TableCell>
                        <TableCell className="font-mono text-xs">{finding.source_ip || "—"}</TableCell>
                        <TableCell className="max-w-96 truncate font-mono text-xs" title={finding.path}>
                          {finding.path || "—"}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          ) : null}

          {logs ? (
            <Card className="gap-3">
              <CardHeader>
                <CardTitle className="text-sm">{t("recentEvents")}</CardTitle>
              </CardHeader>
              <CardContent>
                {logs.recent.length === 0 ? (
                  <p className="text-muted-foreground text-xs">{t("empty")}</p>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>{t("col.time")}</TableHead>
                        <TableHead>{t("col.method")}</TableHead>
                        <TableHead>{t("col.path")}</TableHead>
                        <TableHead>{t("col.status")}</TableHead>
                        <TableHead>{t("col.source")}</TableHead>
                        <TableHead>{t("col.userAgent")}</TableHead>
                        <TableHead>{t("col.action")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {logs.recent.map((event) => (
                        <TableRow key={`${event.time}-${event.index}-${event.source_ip}-${event.method}-${event.path}`}>
                          <TableCell className="whitespace-nowrap text-xs">{stampLabel(event.time)}</TableCell>
                          <TableCell className="font-mono text-xs">{event.method || "—"}</TableCell>
                          <TableCell className="max-w-80 truncate font-mono text-xs" title={event.path}>
                            {event.path || "—"}
                          </TableCell>
                          <TableCell className="text-xs tabular-nums">{event.status || "—"}</TableCell>
                          <TableCell className="font-mono text-xs">{event.source_ip || "—"}</TableCell>
                          <TableCell className="max-w-64 truncate text-xs" title={event.user_agent}>
                            {event.user_agent || "—"}
                          </TableCell>
                          <TableCell className="text-xs">{event.action || "—"}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
              </CardContent>
            </Card>
          ) : null}

          <Collapsible>
            <CollapsibleTrigger className="text-muted-foreground text-xs underline-offset-2 hover:underline">
              {t("scope.toggle")}
            </CollapsibleTrigger>
            <CollapsibleContent className="mt-2 space-y-1 text-muted-foreground text-xs">
              <p>{t("scope.window", { start: stampLabel(data.start), end: stampLabel(data.end) })}</p>
              {logs ? <p>{t("scope.audit", { streams: logs.streams.join(", ") })}</p> : null}
              {data.alerts ? <p>{t("scope.alerts", { streams: data.alerts.streams.join(", ") })}</p> : null}
              {detections ? <p>{t("scope.findings", { streams: detections.streams.join(", ") })}</p> : null}
              <p>
                {t("scope.fields", {
                  fields: Object.entries(data.fields)
                    .map(([key, value]) => `${key}=${value || "—"}`)
                    .join(" · "),
                })}
              </p>
            </CollapsibleContent>
          </Collapsible>
        </div>
      ) : null}
    </main>
  );
}
