"use client";

import * as React from "react";

import Link from "next/link";

import { ArrowDownIcon, ArrowUpIcon, ArrowUpRightIcon, ChevronRightIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { AcceptRiskDialog, type RiskDecision } from "@/components/accept-risk-dialog";
import { DuplicateCandidates } from "@/components/duplicate-candidates";
import { DueBadge } from "@/components/finding-badges";
import { StatusBadge } from "@/components/status-badge";
import { TaskComparison } from "@/components/task-comparison";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { api } from "@/lib/api";
import { pollWhileVisible } from "@/lib/poll";
import { useStoredSortPreference } from "@/lib/sort-preference";
import type { Finding, FindingStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

type FindingSortField = "time";

const FINDING_SORT_FIELDS: readonly FindingSortField[] = ["time"];
const FINDING_SORT_PREFERENCE_KEY = "artex_task_findings_sort";

function findingLabel(finding: Finding, unclassified: string): string {
  if (finding.name?.trim()) return finding.name;
  if (finding.vulnclass?.trim()) return finding.vulnclass;
  return unclassified;
}

const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function Row({
  f,
  contextTaskId,
  onStatus,
}: {
  f: Finding;
  contextTaskId: string;
  onStatus: (f: Finding, next: FindingStatus) => void;
}) {
  const t = useTranslations("taskDetail.findings");
  const tStatus = useTranslations("status");
  const [open, setOpen] = React.useState(false);
  return (
    // The row follows its own width, not the screen's: the sidebar and the page's padding
    // take a different share of each screen. Narrow, the name gets a line of its own.
    <div className="@container border-b last:border-b-0">
      <div className="flex w-full flex-wrap items-center justify-end gap-x-3 gap-y-2 px-4 py-3 text-sm hover:bg-muted/40">
        <button
          type="button"
          onClick={() => setOpen((o) => !o)}
          aria-expanded={open}
          className="flex min-w-0 flex-1 @2xl:basis-0 basis-full items-center gap-3 text-left"
        >
          <ChevronRightIcon
            className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
          />
          <StatusBadge domain="severity" value={f.severity} dot />
          <div className="flex min-w-0 flex-1 flex-col gap-1">
            <div className="flex min-w-0 flex-wrap @2xl:flex-nowrap items-center gap-x-2 gap-y-1">
              <span className="@2xl:basis-auto basis-full truncate font-medium">
                {findingLabel(f, t("unclassified"))}
              </span>
              {f.inherited && f.source_task_id && (
                <Badge variant="outline" className="shrink-0">
                  {t("sourceReadonly", { id: f.source_task_id })}
                </Badge>
              )}
              <DueBadge due={f.due_at} />
            </div>
            <span className="truncate text-xs text-muted-foreground">{f.summary}</span>
          </div>
        </button>
        <Badge variant="outline" className="shrink-0">
          {t("trafficEvidence", { count: f.traffic_count ?? 0 })}
        </Badge>
        {f.assets && f.assets.length > 0 && (
          <div className="@5xl:flex hidden shrink-0 flex-wrap justify-end gap-1">
            {f.assets.slice(0, 2).map((a) => (
              <code
                key={a.id}
                className="max-w-[10rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                title={`${a.type} · ${a.label}`}
              >
                {a.label}
              </code>
            ))}
            {f.assets.length > 2 && <span className="text-xs text-muted-foreground">+{f.assets.length - 2}</span>}
          </div>
        )}
        {f.finding_id && !f.inherited ? (
          <Select value={f.status} onValueChange={(v) => onStatus(f, v as FindingStatus)}>
            <SelectTrigger
              aria-label={t("status")}
              size="sm"
              className="h-7 w-28 shrink-0 border-none px-1 shadow-none focus-visible:ring-2 focus-visible:ring-ring dark:bg-transparent dark:hover:bg-muted/50"
            >
              <StatusBadge domain="finding" value={f.status} dot />
            </SelectTrigger>
            <SelectContent position="popper" align="end">
              <SelectGroup>
                {FINDING_STATUSES.map((st) => (
                  <SelectItem key={st} value={st}>
                    {tStatus(`finding.${st}`)}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        ) : (
          <StatusBadge domain="finding" value={f.status} dot />
        )}
        <span className="@3xl:block hidden shrink-0 text-muted-foreground text-xs">
          {new Date(f.ts).toLocaleString("ko-KR")}
        </span>
        {f.finding_id && (
          <Link
            href={
              f.inherited
                ? `/function/findings/detail?id=${f.finding_id}&context_task=${contextTaskId}`
                : `/function/findings/detail?id=${f.finding_id}`
            }
            className="text-muted-foreground hover:text-primary inline-flex shrink-0 items-center gap-0.5 text-xs"
            title={t("viewDetail")}
          >
            {t("detail")}
            <ArrowUpRightIcon className="size-3" />
          </Link>
        )}
      </div>
      {open && (
        <div className="bg-muted/30 px-4 pb-4 pl-11">
          <div className="mb-1 text-xs font-medium text-muted-foreground">{t("evidencePoc")}</div>
          <pre className="overflow-auto rounded-md border bg-background p-3 font-mono text-xs whitespace-pre-wrap">
            {f.evidence}
          </pre>
        </div>
      )}
    </div>
  );
}

export function FindingsTab({ taskId }: { taskId: string }) {
  const t = useTranslations("taskDetail.findings");
  const tStatus = useTranslations("status");
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [accepting, setAccepting] = React.useState<Finding | null>(null);
  const [sortPreference, setSortPreference] = useStoredSortPreference(
    FINDING_SORT_PREFERENCE_KEY,
    FINDING_SORT_FIELDS,
    "time",
    "desc",
  );

  const current = React.useRef(taskId);
  current.current = taskId;
  const load = React.useCallback(() => {
    api
      .findings(taskId)
      .then((fs) => {
        if (current.current === taskId) setFindings(fs);
      })
      .catch(() => {
        // Keep the last successful snapshot during transient refresh failures.
      });
  }, [taskId]);

  React.useEffect(() => {
    load();
    const timer = pollWhileVisible(load, 3000);
    return () => timer();
  }, [load]);

  const onStatus = React.useCallback(
    async (f: Finding, next: FindingStatus, decision?: RiskDecision) => {
      if (f.inherited || !f.finding_id || next === f.status) return;
      if (next === "risk_accepted" && !decision) {
        setAccepting(f);
        return;
      }
      const prev = f.status;
      setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: next } : x)));
      try {
        await api.setFindingStatus(f.finding_id, next, decision);
        toast.success(t("markedAs", { label: tStatus(`finding.${next}`) }));
      } catch (e) {
        setFindings((cur) => cur.map((x) => (x.id === f.id ? { ...x, status: prev } : x)));
        if (decision) throw e; // the dialog says so, and keeps what was written
        toast.error(t("updateFailed", { message: (e as Error).message }));
      }
    },
    [t, tStatus],
  );

  const items = findings
    .filter((f) => f.task_id === taskId || f.inherited)
    .sort((a, b) => {
      const compared = Date.parse(a.ts) - Date.parse(b.ts);
      if (compared !== 0) return sortPreference.direction === "asc" ? compared : -compared;
      return b.id.localeCompare(a.id, undefined, { numeric: true });
    });

  const own = findings.filter((f) => !f.inherited);
  const fingerprint = own.map((f) => `${f.finding_id}:${f.status}`).join(",");

  return (
    <div className="flex flex-col gap-4">
      {accepting ? (
        <AcceptRiskDialog
          name={findingLabel(accepting, t("unclassified"))}
          onAccept={(decision) => onStatus(accepting, "risk_accepted", decision)}
          onClose={() => setAccepting(null)}
        />
      ) : null}
      <TaskComparison taskId={taskId} refreshKey={fingerprint} />
      <DuplicateCandidates taskId={taskId} refreshKey={fingerprint} onChanged={load} />
      <Card className="overflow-hidden py-0">
        <CardContent className="px-0">
          <div className="flex items-center border-b px-4 py-2 text-xs text-muted-foreground">
            <span className="min-w-0 flex-1">{t("columnFinding")}</span>
            <button
              type="button"
              className="inline-flex items-center gap-1 outline-none focus-visible:underline"
              aria-label={t("sortAria", {
                order: sortPreference.direction === "asc" ? t("orderAsc") : t("orderDesc"),
              })}
              onClick={() =>
                setSortPreference((current) => ({
                  field: "time",
                  direction: current.direction === "asc" ? "desc" : "asc",
                }))
              }
            >
              <span>{t("sortTime")}</span>
              {sortPreference.direction === "asc" ? (
                <ArrowUpIcon className="size-3.5" />
              ) : (
                <ArrowDownIcon className="size-3.5" />
              )}
            </button>
          </div>
          {items.map((f) => (
            <Row key={f.id} f={f} contextTaskId={taskId} onStatus={onStatus} />
          ))}
          {items.length === 0 && <p className="px-4 py-8 text-center text-sm text-muted-foreground">{t("empty")}</p>}
        </CardContent>
      </Card>
    </div>
  );
}
