"use client";

// The report's findings: a list that opens each one in place.

import * as React from "react";

import Link from "next/link";

import { ArrowUpRightIcon, ChevronRightIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import type { Components } from "react-markdown";

import { ConfidenceBadge, DueBadge, RetestFlagBadge } from "@/components/finding-badges";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { dayOf } from "@/lib/finding-triage";
import { type ReportFinding, severityOf, withoutTitle } from "@/lib/task-report";

import { stamp } from "./cve-parts";

// A detail report is read at length here: its headings stand out, and its
// commands wrap instead of scrolling sideways.
const PRE =
  "my-2 whitespace-pre-wrap rounded-md bg-muted/70 p-3 font-mono text-xs leading-relaxed [overflow-wrap:anywhere]";
const HEADING = "mt-5 font-semibold text-base";
const components: Components = {
  h1: ({ node, ...p }) => <h4 className={HEADING} {...p} />,
  h2: ({ node, ...p }) => <h4 className={HEADING} {...p} />,
  h3: ({ node, ...p }) => <h5 className="mt-3 font-semibold text-sm" {...p} />,
  h4: ({ node, ...p }) => <h6 className="mt-3 font-medium text-sm" {...p} />,
  pre: ({ node, ...p }) => <pre className={PRE} {...p} />,
};

// The app's --font-mono is set above where the font's own variable is, so it
// comes out empty; commands here need a font of fixed width.
const MONO = "[--font-mono:var(--font-geist-mono)]";

function Finding({ finding }: { finding: ReportFinding }) {
  const t = useTranslations("taskDetail.report");
  const tVerdict = useTranslations("retest.panel.verdict");
  const detail = withoutTitle(finding.report);
  return (
    <div className={`flex max-w-4xl flex-col gap-4 ${MONO}`}>
      <dl className="flex flex-wrap gap-x-6 gap-y-1 text-muted-foreground text-xs">
        {finding.vulnclass ? (
          <div className="flex gap-1.5">
            <dt>{t("class")}</dt>
            <dd className="text-foreground">{finding.vulnclass}</dd>
          </div>
        ) : null}
        {finding.cwe ? (
          <div className="flex gap-1.5">
            <dt>CWE</dt>
            <dd className="text-foreground">{finding.cwe.replace("CWE-", "")}</dd>
          </div>
        ) : null}
        {finding.cvss_score === undefined ? null : (
          <div className="flex gap-1.5">
            <dt>CVSS 3.1</dt>
            <dd className="text-foreground tabular-nums" title={finding.cvss}>
              {finding.cvss_score.toFixed(1)}
            </dd>
          </div>
        )}
        {finding.due_at ? (
          <div className="flex gap-1.5">
            <dt>{t("due")}</dt>
            <dd className="text-foreground tabular-nums">{dayOf(finding.due_at)}</dd>
          </div>
        ) : null}
        <div className="flex gap-1.5">
          <dt>{t("foundAt")}</dt>
          <dd className="text-foreground tabular-nums">{stamp(finding.found_at)}</dd>
        </div>
        {finding.retest ? (
          <div className="flex gap-1.5">
            <dt>{t("lastRetest")}</dt>
            <dd className="text-foreground tabular-nums">
              {tVerdict(finding.retest.verdict)} ({stamp(finding.retest.at)})
            </dd>
          </div>
        ) : null}
        <Link
          href={`/function/findings/detail?id=${finding.id}`}
          className="inline-flex items-center gap-0.5 text-foreground"
        >
          {t("open", { id: finding.id })}
          <ArrowUpRightIcon className="size-3.5" />
        </Link>
      </dl>
      {finding.status === "risk_accepted" ? (
        <p className="whitespace-pre-line text-sm [overflow-wrap:anywhere]">
          <span className="font-medium">{t("accepted")}</span> {finding.accepted_reason ?? t("acceptedNoReason")}
          {finding.accepted_until ? ` (${t("acceptedUntil", { day: dayOf(finding.accepted_until) })})` : null}
        </p>
      ) : null}
      {finding.summary ? (
        <p className="whitespace-pre-line border-primary/40 border-l-2 pl-3 text-sm leading-relaxed [overflow-wrap:anywhere]">
          {finding.summary}
        </p>
      ) : null}
      {detail ? (
        <div className="[overflow-wrap:anywhere]">
          {finding.report_stale || finding.report_unversioned ? (
            <Alert>
              <AlertDescription>{t(finding.report_stale ? "stale" : "unversioned")}</AlertDescription>
            </Alert>
          ) : null}
          <Markdown text={detail} components={components} />
        </div>
      ) : (
        <p className="text-muted-foreground text-sm">{t("noDetail")}</p>
      )}
      {finding.evidence ? (
        <details className="group/evidence" open={!detail}>
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 rounded-sm text-muted-foreground text-sm outline-none hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/50 [&::-webkit-details-marker]:hidden">
            <ChevronRightIcon className="size-4 transition-transform group-open/evidence:rotate-90" />
            {t("evidence")}
          </summary>
          <pre className={PRE}>{finding.evidence}</pre>
        </details>
      ) : null}
    </div>
  );
}

export function ReportFindings({ findings }: { findings: ReportFinding[] }) {
  const t = useTranslations("taskDetail.report");
  const [open, setOpen] = React.useState<string[]>([]);
  const all = open.length === findings.length;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">{t("findings", { n: findings.length })}</CardTitle>
        <CardDescription>{t("findingsHint")}</CardDescription>
        <CardAction>
          <Button size="sm" variant="outline" onClick={() => setOpen(all ? [] : findings.map((f) => String(f.id)))}>
            {all ? t("collapseAll") : t("expandAll")}
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent>
        <Accordion type="multiple" value={open} onValueChange={setOpen} className="border-t">
          {findings.map((finding, i) => (
            <AccordionItem key={finding.id} value={String(finding.id)} data-testid="report-finding">
              <AccordionTrigger className="items-center gap-3 rounded-none px-2 py-3 hover:bg-muted/50 hover:no-underline">
                <span className="w-5 shrink-0 self-start pt-0.5 text-right text-muted-foreground text-xs tabular-nums sm:self-center sm:pt-0">
                  {i + 1}
                </span>
                <span className="flex min-w-0 flex-1 flex-col items-start gap-1.5 sm:flex-row sm:items-center sm:gap-3">
                  <span className="shrink-0 sm:w-14">
                    <StatusBadge domain="severity" value={severityOf(finding)} dot />
                  </span>
                  <span className="min-w-0 flex-1 leading-snug [overflow-wrap:anywhere]">{finding.name}</span>
                  <DueBadge due={finding.due_at} />
                  <RetestFlagBadge value={finding.retest_flag} />
                  <ConfidenceBadge value={finding.confidence} showNone />
                  <StatusBadge domain="finding" value={finding.status} className="font-normal" />
                </span>
              </AccordionTrigger>
              <AccordionContent className="h-auto px-2 pt-1 pb-6 sm:pl-10">
                <Finding finding={finding} />
              </AccordionContent>
            </AccordionItem>
          ))}
        </Accordion>
      </CardContent>
    </Card>
  );
}
