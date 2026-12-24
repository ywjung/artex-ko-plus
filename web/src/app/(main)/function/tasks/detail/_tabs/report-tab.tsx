"use client";

import * as React from "react";

import Link from "next/link";

import { CopyIcon, DownloadIcon, FileCodeIcon, FileTextIcon, PrinterIcon, Share2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { RetestFlagBadge } from "@/components/finding-badges";
import { HelpLink } from "@/components/help-link";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import { dropPrintPage, printPage } from "@/lib/print-page";
import { downloadSecurityJSON } from "@/lib/security-api";
import { proofCounts, type ReportCve, reportFileName, severityCounts, type TaskReport } from "@/lib/task-report";
import { copyText } from "@/lib/utils";

import { stamp } from "./cve-parts";
import { reportPage } from "./report-document";
import { ReportFindings } from "./report-findings";
import { ReportScopeCard } from "./report-scope";

type Output = "html" | "md" | "print" | "copy";

function DownloadMenu({ taskId, report }: { taskId: string; report: TaskReport }) {
  const t = useTranslations("taskDetail.report");
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => dropPrintPage, []);

  // Each is made anew, so it holds what was found since the screen was opened.
  async function make(output: Output, shared = false) {
    setBusy(true);
    try {
      const markdown = await api.taskReportMarkdown(taskId, shared);
      const title = t("documentTitle", { title: report.title });
      if (output === "copy") {
        if (await copyText(markdown)) toast.success(t("copied"));
        else toast.error(t("copyError"));
      } else if (output === "print") {
        printPage(await reportPage(markdown, title), title);
      } else {
        const text = output === "html" ? await reportPage(markdown, title) : markdown;
        const type = output === "html" ? "text/html" : "text/markdown";
        downloadSecurityJSON(
          new Blob([text], { type: `${type};charset=utf-8` }),
          reportFileName(report, new Date(), output, shared),
        );
        if (shared) toast.success(t("downloaded"), { description: t("shareReadFirst") });
        else toast.success(t("downloaded"));
      }
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button size="sm" disabled={busy}>
          {busy ? <Spinner /> : <DownloadIcon />}
          {t("download")}
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-72">
        <DropdownMenuItem onSelect={() => void make("html")}>
          <FileCodeIcon />
          {t("asHTML")}
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => void make("md")}>
          <FileTextIcon />
          {t("asMarkdown")}
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => void make("print")}>
          <PrinterIcon />
          {t("print")}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => void make("copy")}>
          <CopyIcon />
          {t("copy")}
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuLabel className="flex items-center gap-2">
          <Share2Icon className="size-4" />
          {t("share")}
        </DropdownMenuLabel>
        <p className="px-2 pb-1.5 text-muted-foreground text-xs">{t("shareHint")}</p>
        <DropdownMenuItem onSelect={() => void make("html", true)}>
          <FileCodeIcon />
          {t("shareAsHTML")}
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => void make("md", true)}>
          <FileTextIcon />
          {t("shareAsMarkdown")}
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => void make("print", true)}>
          <PrinterIcon />
          {t("sharePrint")}
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function Fact({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-0.5">
      <dt className="text-muted-foreground text-xs">{label}</dt>
      <dd className="text-sm tabular-nums">{children}</dd>
    </div>
  );
}

function Count({ label, total, handled }: { label: React.ReactNode; total: number; handled: number }) {
  const t = useTranslations("taskDetail.report");
  return (
    <li className="flex grow basis-24 flex-col gap-1 bg-card px-4 py-3">
      <span className="flex h-6 items-center">{label}</span>
      <span className={`font-semibold text-2xl tabular-nums ${total === 0 ? "text-muted-foreground/60" : ""}`}>
        {total}
      </span>
      <span className="text-muted-foreground text-xs">{total > 0 ? t("handled", { n: handled }) : t("none")}</span>
    </li>
  );
}

function Overview({ taskId, report }: { taskId: string; report: TaskReport }) {
  const t = useTranslations("taskDetail.report");
  const counts = severityCounts(report.findings);
  const handled = counts.reduce((sum, count) => sum + count.handled, 0);
  const proof = proofCounts(report.findings);
  return (
    <Card>
      <CardHeader>
        <CardDescription className="flex items-center gap-2">
          {t("title")}
          <HelpLink doc="screens" section="작업-보고서" />
        </CardDescription>
        <CardTitle className="text-xl leading-snug [overflow-wrap:anywhere]">{report.title}</CardTitle>
        <CardAction>
          <DownloadMenu taskId={taskId} report={report} />
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        {report.goal ? (
          <p className="max-w-4xl whitespace-pre-line text-muted-foreground text-sm leading-relaxed [overflow-wrap:anywhere]">
            {report.goal}
          </p>
        ) : null}
        <dl className="flex flex-wrap gap-x-10 gap-y-3">
          <Fact label={t("period")}>
            {stamp(report.started_at)} ~ {report.finished_at ? stamp(report.finished_at) : t("running")}
          </Fact>
          {report.assets > 0 ? <Fact label={t("scope")}>{t("assets", { n: report.assets })}</Fact> : null}
          <Fact label={t("generatedAt")}>{stamp(report.generated_at)}</Fact>
        </dl>
        <ul className="flex flex-wrap gap-px overflow-hidden rounded-lg border bg-border" data-testid="report-counts">
          <Count
            label={<span className="font-medium text-sm">{t("total")}</span>}
            total={report.findings.length}
            handled={handled}
          />
          {counts.map((count) => (
            <Count
              key={count.severity}
              label={<StatusBadge domain="severity" value={count.severity} dot />}
              total={count.total}
              handled={count.handled}
            />
          ))}
        </ul>
        {report.findings.length > 0 ? (
          <dl className="flex flex-wrap gap-x-10 gap-y-3" data-testid="report-proof">
            <Fact label={t("confidence")}>{t("confidenceCounts", proof)}</Fact>
            <Fact label={t("retest")}>{proof.retested > 0 ? t("retestCounts", proof) : t("retestNone")}</Fact>
            {proof.stale > 0 ? <Fact label={t("staleLabel")}>{t("staleCount", { n: proof.stale })}</Fact> : null}
            {proof.unversioned > 0 ? (
              <Fact label={t("unversionedLabel")}>{t("staleCount", { n: proof.unversioned })}</Fact>
            ) : null}
          </dl>
        ) : null}
      </CardContent>
    </Card>
  );
}

function Cve({ cve, onOpen }: { cve: ReportCve[]; onOpen: () => void }) {
  const t = useTranslations("taskDetail.report");
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("cve")}</CardTitle>
        <CardDescription>{t("cveHint")}</CardDescription>
        <CardAction>
          <Button size="sm" variant="outline" onClick={onOpen}>
            {t("cveOpen")}
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent>
        <ul className="divide-y border-t">
          {cve.map((c) => (
            <li key={c.target} className="flex flex-wrap items-baseline gap-x-6 gap-y-1 px-2 py-3 text-sm">
              <span className="min-w-0 basis-60 font-medium [overflow-wrap:anywhere]">
                {c.target} <span className="font-normal text-muted-foreground">{c.version}</span>
              </span>
              <span className="tabular-nums">
                {c.rounds > 1
                  ? t("cveChange", { first: c.first.toLocaleString(), now: c.now.toLocaleString() })
                  : t("cveNow", { now: c.now.toLocaleString() })}
              </span>
              <span className="text-muted-foreground text-xs tabular-nums">
                {t("cveRounds", { n: c.rounds, at: stamp(c.scanned_at) })}
              </span>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}

// A task's report to read here or to take along: what was found, the worst
// first, and what each finding is.
export function ReportTab({ taskId, onOpenCve }: { taskId: string; onOpenCve: () => void }) {
  const t = useTranslations("taskDetail.report");
  const [report, setReport] = React.useState<TaskReport | null>(null);
  const [error, setError] = React.useState("");
  const asked = React.useRef(0);

  const load = React.useCallback(() => {
    const id = ++asked.current;
    setError("");
    setReport(null);
    api.taskReport(taskId).then(
      (next) => {
        if (id === asked.current) setReport(next);
      },
      (e) => {
        if (id === asked.current) setError((e as Error).message);
      },
    );
  }, [taskId]);
  // After a small change the report stays on the screen while it is read again.
  const refresh = React.useCallback(() => {
    const id = ++asked.current;
    api.taskReport(taskId).then(
      (next) => {
        if (id === asked.current) setReport(next);
      },
      (e) => {
        if (id === asked.current) toast.error((e as Error).message);
      },
    );
  }, [taskId]);
  React.useEffect(() => {
    load();
    return () => {
      asked.current++;
    };
  }, [load]);

  if (error)
    return (
      <Alert variant="destructive">
        <AlertTitle>{t("loadError")}</AlertTitle>
        <AlertDescription>
          <p>{error}</p>
          <Button size="sm" variant="outline" className="mt-2" onClick={load}>
            {t("retry")}
          </Button>
        </AlertDescription>
      </Alert>
    );
  if (!report)
    return (
      <div className="flex flex-col gap-4" role="status" aria-label={t("loading")}>
        <Skeleton className="h-64" />
        <Skeleton className="h-96" />
      </div>
    );
  return (
    <div className="flex flex-col gap-4">
      <Overview taskId={taskId} report={report} />
      {report.findings.length > 0 ? (
        <ReportFindings findings={report.findings} />
      ) : (
        <Card>
          <CardContent className="py-10 text-center text-muted-foreground text-sm">{t("noFindings")}</CardContent>
        </Card>
      )}
      <ReportScopeCard taskId={taskId} scope={report.scope} onSaved={refresh} />
      {report.cve.length > 0 ? <Cve cve={report.cve} onOpen={onOpenCve} /> : null}
      {report.excluded.length > 0 ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("excluded", { n: report.excluded.length })}</CardTitle>
            <CardDescription>{t("excludedHint")}</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="flex flex-col gap-2 text-sm">
              {report.excluded.map((f) => (
                <li key={f.id} className="flex items-center gap-2">
                  <StatusBadge domain="finding" value={f.status} />
                  <RetestFlagBadge value={f.retest_flag} />
                  <Link
                    href={`/function/findings/detail?id=${f.id}`}
                    className="[overflow-wrap:anywhere] hover:underline"
                  >
                    {f.name}
                  </Link>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      ) : null}
    </div>
  );
}
