"use client";

import * as React from "react";

import Link from "next/link";

import { ChevronRightIcon, GitCompareArrowsIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import type { ComparedFinding, TaskComparison as Comparison } from "@/lib/types";
import { cn } from "@/lib/utils";

// This diagnosis next to an earlier one of the same target: what is still there, what is
// new, and what did not show up. Shown only when there is an earlier one.
export function TaskComparison({ taskId, refreshKey }: { taskId: string; refreshKey?: unknown }) {
  const t = useTranslations("taskComparison");
  const tStatus = useTranslations("status");
  const [data, setData] = React.useState<Comparison | null>(null);
  const [base, setBase] = React.useState("");
  const [open, setOpen] = React.useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey only says when to read again
  React.useEffect(() => {
    let current = true;
    api
      .taskComparison(taskId, base)
      .then((next) => {
        if (current) setData(next);
      })
      .catch(() => {
        // The findings below are complete without the comparison.
      });
    return () => {
      current = false;
    };
  }, [taskId, base, refreshKey]);

  if (!data?.base) return null;

  const detailHref = (id: number) => `/function/findings/detail?id=${id}`;
  const row = (finding: ComparedFinding, note?: React.ReactNode, below?: React.ReactNode) => (
    <li key={finding.id} className="text-sm">
      <div className="flex min-w-0 items-center gap-2">
        <StatusBadge domain="severity" value={finding.severity} dot />
        <span className="shrink-0 text-muted-foreground tabular-nums">#{finding.id}</span>
        <Link href={detailHref(finding.id)} className="min-w-0 truncate hover:text-primary">
          {finding.name}
        </Link>
        <span className="ml-auto flex shrink-0 items-center gap-2 text-xs text-muted-foreground">
          {note}
          {tStatus(`finding.${finding.status}`)}
        </span>
      </div>
      {below}
    </li>
  );
  const sections = [
    { key: "added", rows: data.added.map((finding) => row(finding)) },
    {
      key: "remaining",
      rows: data.remaining.map(({ current, previous, others, returned, unsure }) =>
        row(
          current,
          <>
            {returned ? <Badge variant="destructive">{t("returned")}</Badge> : null}
            {unsure ? <Badge variant="outline">{t("unsure")}</Badge> : null}
            {others.length ? null : (
              <Link href={detailHref(previous.id)} className="hover:text-primary">
                {t("previous", { id: previous.id })}
              </Link>
            )}
          </>,
          others.length ? (
            <ul aria-label={t("candidates", { id: current.id })} className="mt-1 ml-6 text-xs text-muted-foreground">
              {[previous, ...others].map((candidate) => (
                <li key={candidate.id} className="flex min-w-0 gap-2">
                  <Link href={detailHref(candidate.id)} className="min-w-0 truncate hover:text-primary">
                    {t("previous", { id: candidate.id })} {candidate.name}
                  </Link>
                  <span className="shrink-0">{tStatus(`finding.${candidate.status}`)}</span>
                </li>
              ))}
            </ul>
          ) : null,
        ),
      ),
    },
    { key: "missing", rows: data.missing.map((finding) => row(finding)) },
  ];

  return (
    <Card className="gap-0 py-0">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((current) => !current)}
        className="flex w-full items-center gap-2 px-4 py-3 text-left text-sm hover:bg-accent/40"
      >
        <ChevronRightIcon
          className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
        />
        <GitCompareArrowsIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <span className="font-medium">
          {t("title", {
            id: data.base.id,
            added: data.added.length,
            remaining: data.remaining.length,
            missing: data.missing.length,
          })}
        </span>
      </button>
      {open && (
        <CardContent className="flex flex-col gap-4 border-t px-4 py-3">
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span>{t("base")}</span>
            <Select value={String(data.base.id)} onValueChange={setBase}>
              <SelectTrigger size="sm" aria-label={t("base")} className="max-w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {data.candidates.map((task) => (
                    <SelectItem key={task.id} value={String(task.id)}>
                      #{task.id} {task.name}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </div>
          {sections.map(({ key, rows }) => (
            <section key={key} aria-label={t(`${key}.title`, { count: rows.length })} className="flex flex-col gap-2">
              <div>
                <h3 className="text-sm font-medium">{t(`${key}.title`, { count: rows.length })}</h3>
                <p className="text-xs text-muted-foreground">{t(`${key}.hint`)}</p>
              </div>
              {rows.length ? <ul className="flex flex-col gap-1.5">{rows}</ul> : null}
            </section>
          ))}
          <p className="text-xs text-muted-foreground">{t("boundary")}</p>
        </CardContent>
      )}
    </Card>
  );
}
