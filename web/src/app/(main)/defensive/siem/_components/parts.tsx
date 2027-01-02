"use client";

// Pieces shared by the SIEM overview and its drill-down.

import * as React from "react";

import { format } from "date-fns";
import { useTranslations } from "next-intl";
import { Bar, BarChart, CartesianGrid, useActiveTooltipLabel, XAxis, YAxis } from "recharts";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  type ChartConfig,
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import { HttpError } from "@/lib/api";
import type { SiemBucket, SiemOrigin, SiemRange, SiemTerm } from "@/lib/siem-api";
import { cn } from "@/lib/utils";

// Series colors validated for color-vision deficiency on the light and dark
// chart surfaces; values and labels stay in text colors.
export const SERIES = {
  ok: { light: "#257de0", dark: "#338ced" },
  client: { light: "#f2a600", dark: "#d28e05" },
  server: { light: "#ec4647", dark: "#d93f40" },
  detections: { light: "#f47230", dark: "#e76624" },
  retro: { light: "#4a3aa7", dark: "#9085e9" },
};

export const LEVELS = ["critical", "high", "medium", "low", "informational"];
const LEVEL_BADGE: Record<string, "destructive" | "outline" | "secondary"> = {
  critical: "destructive",
  high: "destructive",
  medium: "outline",
};

// A card's header on a phone: its buttons below the description, which had room for a word or two a line beside them.
export const HEADER_STACKED = "max-sm:flex max-sm:flex-col";

export function errorText(error: unknown) {
  return error instanceof HttpError || error instanceof Error ? error.message : String(error);
}

export function count(value: number | null | undefined) {
  return value == null ? "—" : value.toLocaleString();
}

export function timeLabel(value: string, range: SiemRange) {
  return format(new Date(value), range === "1h" || range === "24h" ? "HH:mm" : "MM/dd HH:mm");
}

export function stampLabel(value: string) {
  return format(new Date(value), "MM/dd HH:mm:ss");
}

// A bar's length from the server's interval label (1m, 30m, 3h, ...).
export function intervalMs(interval: string) {
  const match = /^(\d+)([mh])$/.exec(interval);
  if (!match) return 0;
  return Number(match[1]) * (match[2] === "h" ? 3_600_000 : 60_000);
}

export function addMs(value: string, ms: number) {
  return new Date(new Date(value).getTime() + ms).toISOString();
}

// The text shown instead of a panel's content, or null when it has content.
export function emptyText(
  t: (key: string) => string,
  missing: boolean | undefined,
  empty: boolean,
  emptyMessage: string,
) {
  if (missing) return t("fieldMissing");
  return empty ? emptyMessage : null;
}

export function LevelBadge({ level }: { level: string }) {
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

// Whose request it was, by its verification ID: ARTEX's own diagnosis, or an
// ID ARTEX did not issue (which may be traffic dressed up as a diagnosis). The
// label carries the meaning; color only repeats it.
export function OriginBadge({ origin, className }: { origin?: SiemOrigin; className?: string }) {
  const t = useTranslations("siem.origin");
  if (!origin) return null;
  return (
    <Badge
      variant={origin === "artex" ? "secondary" : "outline"}
      title={t(`${origin}Title`)}
      className={cn(
        "font-normal",
        origin === "unverified" && "border-amber-500/50 text-amber-700 dark:text-amber-300",
        className,
      )}
    >
      {t(origin)}
    </Badge>
  );
}

// A ranked list with one bar per row: one series, so no legend; the count is
// always printed, so the bar is never the only carrier of the value. With
// onSelect each row is a button that opens or narrows a trace.
export function TopList({
  title,
  description,
  items,
  missing,
  empty,
  label,
  onSelect,
  fresh,
  freshTitle,
}: {
  title: string;
  description?: string;
  items: SiemTerm[];
  missing?: boolean;
  empty: string;
  label?: (key: string) => React.ReactNode;
  onSelect?: (key: string) => void;
  // Values seen for the first time, marked with freshTitle as explanation.
  fresh?: readonly string[];
  freshTitle?: string;
}) {
  const t = useTranslations("siem");
  const max = Math.max(1, ...items.map((item) => item.count));
  const note = emptyText(t, missing, items.length === 0, empty);
  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-sm">{title}</CardTitle>
        {description ? <CardDescription className="text-xs">{description}</CardDescription> : null}
      </CardHeader>
      <CardContent>
        {note !== null ? (
          <p className="text-muted-foreground text-xs">{note}</p>
        ) : (
          <ul className="space-y-1.5">
            {items.map((item) => {
              const row = (
                <>
                  <span
                    aria-hidden
                    className="absolute inset-y-0 left-0 rounded-md bg-[#257de0]/15 dark:bg-[#338ced]/25"
                    style={{ width: `${(item.count / max) * 100}%` }}
                  />
                  <span className="relative flex items-center justify-between gap-3">
                    <span className="flex min-w-0 items-center gap-1.5">
                      <span className="min-w-0 truncate font-mono">{label ? label(item.key) : item.key || "—"}</span>
                      {fresh?.includes(item.key) ? (
                        <Badge variant="outline" className="h-4 shrink-0 px-1 text-[11px]" title={freshTitle}>
                          {t("baseline.new")}
                        </Badge>
                      ) : null}
                    </span>
                    <span className="shrink-0 font-medium tabular-nums">{item.count.toLocaleString()}</span>
                  </span>
                </>
              );
              return (
                <li key={item.key} className="relative overflow-hidden rounded-md text-xs">
                  {onSelect && item.key ? (
                    <button
                      type="button"
                      title={`${item.key}\n${t("trace.listHint")}`}
                      onClick={() => onSelect(item.key)}
                      className="block w-full rounded-md px-2 py-1 text-left hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      {row}
                    </button>
                  ) : (
                    <div className="px-2 py-1" title={item.key}>
                      {row}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

// Keeps the bar the chart points at, which the arrow keys move too, where the key handler can read it.
function PointedBar({ bar }: { bar: React.RefObject<string> }) {
  const label = useActiveTooltipLabel();
  React.useEffect(() => {
    bar.current = label == null ? "" : String(label);
  }, [bar, label]);
  return null;
}

// Stacked bars over time. With onSelect a click anywhere in a bar's column
// hands back that bar's start, and so does Enter on the bar the arrow keys chose.
export function TimelineChart({
  name,
  data,
  config,
  keys,
  range,
  onSelect,
}: {
  name: string;
  data: Array<Record<string, number | string>>;
  config: ChartConfig;
  keys: string[];
  range: SiemRange;
  onSelect?: (time: string) => void;
}) {
  const pointed = React.useRef("");
  return (
    <ChartContainer
      config={config}
      className={cn("h-[220px] w-full", onSelect && "cursor-pointer")}
      onKeyDown={(event) => {
        if (event.key === "Enter" && pointed.current) onSelect?.(pointed.current);
      }}
    >
      <BarChart
        aria-label={name}
        data={data}
        margin={{ top: 4, right: 4, bottom: 0, left: 0 }}
        barCategoryGap={1}
        onClick={
          onSelect
            ? (state) => {
                if (state.activeLabel != null) onSelect(String(state.activeLabel));
              }
            : undefined
        }
      >
        <PointedBar bar={pointed} />
        <CartesianGrid vertical={false} />
        <XAxis
          dataKey="time"
          tickLine={false}
          axisLine={false}
          tick={{ fontSize: 11 }}
          tickMargin={6}
          minTickGap={24}
          tickFormatter={(value) => timeLabel(String(value), range)}
        />
        <YAxis allowDecimals={false} tickLine={false} axisLine={false} tick={{ fontSize: 11 }} width={40} />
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

export function requestRows(timeline: SiemBucket[]) {
  return timeline.map((bucket) => {
    const client = bucket.client_errors ?? 0;
    const server = bucket.server_errors ?? 0;
    return { time: bucket.time, ok: Math.max(0, bucket.total - client - server), client, server };
  });
}

export function requestConfig(t: (key: string) => string) {
  return {
    ok: { label: t("chart.ok"), theme: SERIES.ok },
    client: { label: t("chart.client"), theme: SERIES.client },
    server: { label: t("chart.server"), theme: SERIES.server },
  } satisfies ChartConfig;
}
