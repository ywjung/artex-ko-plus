"use client";

import * as React from "react";

import { HistoryIcon, RefreshCwIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { AccessEvent } from "@/lib/types";

const FILTERS = ["all", "auth", "access", "api"] as const;
type Filter = (typeof FILTERS)[number];

export default function AccessLogPage() {
  const t = useTranslations("accessLogPage");
  const [filter, setFilter] = React.useState<Filter>("all");
  const [events, setEvents] = React.useState<AccessEvent[] | null>(null);
  const [more, setMore] = React.useState(false);
  const [keep, setKeep] = React.useState(5000);
  const [loading, setLoading] = React.useState(false);

  // before 가 있으면 그보다 오래된 것을 이어 붙이고, 없으면 처음부터 다시 읽는다.
  const load = React.useCallback(
    async (kind: Filter, before?: number) => {
      setLoading(true);
      try {
        const page = await api.accessLog(kind === "all" ? "" : kind, before);
        setEvents((current) => (before && current ? [...current, ...page.events] : page.events));
        setMore(page.more);
        setKeep(page.keep);
      } catch {
        toast.error(t("loadFailed"));
      } finally {
        setLoading(false);
      }
    },
    [t],
  );

  React.useEffect(() => {
    void load(filter);
  }, [load, filter]);

  function actionLabel(event: AccessEvent): string {
    const key = `action.${event.action.replaceAll(".", "_")}`;
    return t.has(key) ? t(key) : event.action;
  }

  function fromLabel(event: AccessEvent): React.ReactNode {
    if (event.via === "remote" && event.addr) {
      return <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{event.addr}</code>;
    }
    return <span className="text-muted-foreground">{t(event.via === "cli" ? "from.cli" : "from.local")}</span>;
  }

  function resultLabel(event: AccessEvent): React.ReactNode {
    if (event.status === 0) return <span className="text-muted-foreground">{t("result.system")}</span>;
    if (event.status < 400) return <span className="text-emerald-700 dark:text-emerald-500">{t("result.ok")}</span>;
    return <span className="text-destructive">{t("result.fail", { status: event.status })}</span>;
  }

  function renderRows() {
    if (!events) {
      return <p className="text-muted-foreground text-sm">{t("loading")}</p>;
    }
    if (events.length === 0) {
      return (
        <p className="rounded-md border border-dashed px-4 py-8 text-center text-muted-foreground text-sm">
          {t("empty")}
        </p>
      );
    }
    return (
      <Table className="table-fixed">
        <TableHeader>
          <TableRow className="hover:bg-transparent">
            <TableHead className="w-24 xl:w-[190px]">{t("col.at")}</TableHead>
            <TableHead className="hidden w-[170px] xl:table-cell">{t("col.from")}</TableHead>
            <TableHead>{t("col.action")}</TableHead>
            <TableHead className="w-20 sm:w-[90px]">{t("col.result")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {events.map((event) => (
            <TableRow key={event.id}>
              <TableCell className="whitespace-normal text-muted-foreground text-xs tabular-nums xl:whitespace-nowrap xl:text-sm">
                {new Date(event.at).toLocaleString()}
              </TableCell>
              <TableCell className="hidden whitespace-normal text-sm [overflow-wrap:anywhere] xl:table-cell">
                {fromLabel(event)}
              </TableCell>
              <TableCell className="whitespace-normal text-sm">
                {event.action === "api" ? null : <span className="break-words font-medium">{actionLabel(event)}</span>}
                {event.detail ? (
                  <span
                    className={
                      event.action === "api"
                        ? "font-mono text-xs [overflow-wrap:anywhere]"
                        : "ml-2 text-muted-foreground text-xs [overflow-wrap:anywhere]"
                    }
                  >
                    {event.detail}
                  </span>
                ) : null}
                <div className="mt-1 break-all text-muted-foreground text-xs xl:hidden">{fromLabel(event)}</div>
              </TableCell>
              <TableCell className="whitespace-normal text-sm">{resultLabel(event)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-5 p-6">
      <div className="flex items-center gap-2.5">
        <HistoryIcon className="h-5 w-5 shrink-0" />
        <div className="min-w-0 flex-1">
          <h1 className="font-semibold text-lg leading-tight">{t("title")}</h1>
          <p className="mt-0.5 text-muted-foreground text-sm">{t("subtitle")}</p>
        </div>
        <Button size="sm" variant="outline" disabled={loading} onClick={() => void load(filter)}>
          <RefreshCwIcon className="h-3.5 w-3.5" />
          {t("refresh")}
        </Button>
      </div>

      <Card>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap gap-2">
            {FILTERS.map((item) => (
              <Button
                key={item}
                size="sm"
                variant={filter === item ? "default" : "outline"}
                aria-pressed={filter === item}
                onClick={() => setFilter(item)}
              >
                {t(`filter.${item}`)}
              </Button>
            ))}
          </div>
          {renderRows()}
          {more && events && events.length > 0 ? (
            <div className="flex justify-center">
              <Button
                size="sm"
                variant="outline"
                disabled={loading}
                onClick={() => void load(filter, events[events.length - 1].id)}
              >
                {t("more")}
              </Button>
            </div>
          ) : null}
          <p className="text-muted-foreground text-xs leading-relaxed">{t("note", { keep })}</p>
        </CardContent>
      </Card>
    </div>
  );
}
