"use client";

import { useTranslations } from "next-intl";

import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { SiemEvent } from "@/lib/siem-api";

import { OriginBadge, stampLabel } from "./parts";

// The requests of a period, newest first: the overview's last few and a trace's.
// The columns have fixed widths, so a long path or User-Agent is cut instead of
// pushing the rest out of sight. The request has several lines: an attack is often
// at the end of its query. The User-Agent is a column only where the table is very
// wide; where it is narrow, only the time, the request and its status are, and the
// rest stands under the request.
export function EventTable({
  events,
  user,
  sourceTitle,
  onSource,
}: {
  events: SiemEvent[];
  user?: boolean; // the logs name the account of a request
  sourceTitle: string;
  // What choosing the event's source address does, when that leads anywhere.
  onSource: (event: SiemEvent) => (() => void) | undefined;
}) {
  const t = useTranslations("siem");
  const source = (event: SiemEvent) => {
    const open = event.source_ip ? onSource(event) : undefined;
    return (
      <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
        {open ? (
          <button
            type="button"
            className="break-all text-left font-mono underline decoration-dotted underline-offset-2 hover:text-foreground"
            title={sourceTitle}
            onClick={open}
          >
            {event.source_ip}
          </button>
        ) : (
          <span className="break-all font-mono">{event.source_ip || "—"}</span>
        )}
        <OriginBadge origin={event.origin} />
      </span>
    );
  };
  return (
    <div className="@container">
      <Table className="table-fixed text-xs">
        <TableHeader>
          <TableRow>
            <TableHead className="w-[6.75rem] @3xl:w-28">{t("col.time")}</TableHead>
            <TableHead className="w-20 @max-3xl:hidden">{t("col.method")}</TableHead>
            <TableHead>{t("col.path")}</TableHead>
            <TableHead className="w-12 @3xl:w-14">{t("col.status")}</TableHead>
            <TableHead className="w-44 @max-3xl:hidden">{t("col.source")}</TableHead>
            {user ? <TableHead className="w-32 @max-3xl:hidden">{t("col.user")}</TableHead> : null}
            <TableHead className="w-1/4 @max-6xl:hidden">{t("col.userAgent")}</TableHead>
            <TableHead className="w-20 @max-3xl:hidden">{t("col.action")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {events.map((event, i) => {
            const target = event.query ? `${event.path ?? ""}?${event.query}` : event.path;
            return (
              // Events have no id of their own; the position in a fixed,
              // time-sorted page is stable.
              // biome-ignore lint/suspicious/noArrayIndexKey: see above
              <TableRow key={`${event.time}-${event.index}-${i}`}>
                <TableCell className="align-top tabular-nums">{stampLabel(event.time)}</TableCell>
                <TableCell className="truncate align-top font-mono @max-3xl:hidden">{event.method || "—"}</TableCell>
                <TableCell className="whitespace-normal align-top">
                  <p className="line-clamp-6 break-all font-mono @3xl:line-clamp-3" title={target}>
                    <span className="@3xl:hidden">{event.method ? `${event.method} ` : null}</span>
                    {target || "—"}
                  </p>
                  <div className="mt-1 space-y-0.5 text-muted-foreground @6xl:hidden">
                    <div className="space-y-0.5 @3xl:hidden">
                      {source(event)}
                      {user && event.user ? <p className="break-all">{event.user}</p> : null}
                      {event.action ? <p className="break-words">{event.action}</p> : null}
                    </div>
                    {event.user_agent ? (
                      <p className="truncate" title={event.user_agent}>
                        {event.user_agent}
                      </p>
                    ) : null}
                  </div>
                </TableCell>
                <TableCell className="align-top font-mono">{event.status || "—"}</TableCell>
                <TableCell className="whitespace-normal align-top @max-3xl:hidden">{source(event)}</TableCell>
                {user ? (
                  <TableCell className="truncate align-top @max-3xl:hidden" title={event.user}>
                    {event.user || "—"}
                  </TableCell>
                ) : null}
                <TableCell className="truncate align-top @max-6xl:hidden" title={event.user_agent}>
                  {event.user_agent || "—"}
                </TableCell>
                <TableCell className="truncate align-top @max-3xl:hidden" title={event.action}>
                  {event.action || "—"}
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </div>
  );
}
