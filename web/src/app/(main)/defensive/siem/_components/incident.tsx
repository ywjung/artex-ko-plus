"use client";

import * as React from "react";

import Link from "next/link";

import { format } from "date-fns";
import { ChevronDownIcon, ChevronRightIcon, CrosshairIcon, ScanSearchIcon, SirenIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { HelpLink } from "@/components/help-link";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { huntTopic } from "@/lib/hunt-topics";
import type {
  SiemIncident,
  SiemPracticeBlock,
  SiemPracticeBlockRequest,
  SiemPracticeProxy,
  SiemRuleAbout,
  SiemSignIn,
  SiemTriageStatus,
  SiemVerdict,
} from "@/lib/siem-api";
import { practiceBlockFor } from "@/lib/siem-block";
import {
  incidentBar,
  incidentCounts,
  incidentKey,
  incidentShown,
  incidentTail,
  incidentWindow,
  spanParts,
} from "@/lib/siem-incident";
import { huntLink } from "@/lib/siem-link";
import { TRIAGE_FILTERS, type TriageFilter } from "@/lib/siem-triage";
import { cn } from "@/lib/utils";

import { untilLabel } from "./anomaly-mute";
import { OutcomeLine, RiskBadge, Step, SuccessBadge } from "./outcome";
import { HEADER_STACKED, LevelBadge, stampLabel } from "./parts";
import { BlockButton, BlockStatusBadge } from "./practice-block";
import { RetroBadge } from "./retro";
import { IncidentGuides } from "./rule-guide";
import { SignInBadge, SignInLines } from "./sign-in";
import { ReviewDialog } from "./triage";

// Incidents: what one source address did in one sitting, as one piece of work
// (securitysource/opensearch_incident.go). Its review also sets its rules'
// groups in the triage queue.

const PAGE = 10;

function when(incident: SiemIncident) {
  const start = new Date(incident.start);
  const end = new Date(incident.end);
  const sameDay = format(start, "MM/dd") === format(end, "MM/dd");
  return `${format(start, "MM/dd HH:mm")} ~ ${format(end, sameDay ? "HH:mm" : "MM/dd HH:mm")}`;
}

function StateBadge({ incident }: { incident: SiemIncident }) {
  const t = useTranslations("siem.incident");
  const tt = useTranslations("siem.triage");
  const { state, review } = incident;
  let label = t(`state.${state}`);
  if (state === "closed" && review?.verdict) label = `${label} · ${tt(`verdict.${review.verdict}`)}`;
  const title = [
    incident.by_groups ? t("byGroups") : undefined,
    state === "reopened" && review?.verdict
      ? t("reopenedTitle", { verdict: tt(`verdict.${review.verdict}`) })
      : undefined,
    review ? tt("stateTitle.updated", { time: format(new Date(review.updated_at), "MM/dd HH:mm") }) : undefined,
  ]
    .filter(Boolean)
    .join("\n");
  return (
    <Badge
      variant={state === "closed" ? "secondary" : "outline"}
      title={title || undefined}
      className={cn(
        "font-normal",
        state === "reopened" && "border-red-500/50 text-red-700 dark:text-red-300",
        state === "new" && "border-amber-500/50 text-amber-700 dark:text-amber-300",
      )}
    >
      {label}
      {incident.new ? ` · ${tt("newCount", { n: incident.new.toLocaleString() })}` : null}
    </Badge>
  );
}

// Each rule's matches along the incident: a bar from its first to its last,
// with a mark where an attempt was first answered 2xx. Times and counts are
// printed, so neither is carried by the drawing alone.
function RuleTimeline({
  incident,
  ruleName,
  onTraceRule,
}: {
  incident: SiemIncident;
  ruleName: (name: string) => string;
  onTraceRule: (incident: SiemIncident, rule: string) => void;
}) {
  const t = useTranslations("siem.incident");
  return (
    <ul className="space-y-1.5" aria-label={t("timeline")}>
      {incident.rules.map((rule) => {
        const bar = incidentBar(incident, rule.first, rule.last);
        return (
          <li key={rule.rule}>
            <button
              type="button"
              title={`${rule.rule}\n${t("ruleHint")}`}
              onClick={() => onTraceRule(incident, rule.rule)}
              className="block w-full rounded-md px-2 py-1 text-left hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                <LevelBadge level={rule.level} />
                <span className="min-w-0 break-words">{ruleName(rule.rule)}</span>
                <span className="text-[11px] text-muted-foreground tabular-nums">
                  {t("ruleSpan", {
                    first: format(new Date(rule.first), "HH:mm:ss"),
                    last: format(new Date(rule.last), "HH:mm:ss"),
                    n: rule.count.toLocaleString(),
                  })}
                </span>
                <OutcomeLine outcomes={rule.outcomes} />
                <SuccessBadge outcomes={rule.outcomes} />
              </span>
              <span aria-hidden className="relative mt-1 block h-1.5 rounded-full bg-muted">
                <span
                  className="absolute inset-y-0 rounded-full bg-[#257de0] dark:bg-[#338ced]"
                  style={{ left: `${bar.left}%`, width: `${bar.width}%` }}
                />
                {rule.success ? (
                  <span
                    className="absolute -inset-y-1 w-0.5 bg-red-600 ring-1 ring-card dark:bg-red-400"
                    style={{ left: `${incidentBar(incident, rule.success, rule.success, 0.5).left}%` }}
                  />
                ) : null}
              </span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}

// How long the incident took to be taken up and closed, from its first
// detection; closing it at once is one step.
function handlingText(
  t: ReturnType<typeof useTranslations<"siem.incident">>,
  span: (from: string, to: string) => string,
  handling: SiemIncident["handling"],
) {
  if (!handling) return "";
  const { detected, started, closed } = handling;
  return [
    started && started !== closed ? t("handling.started", { span: span(detected, started) }) : undefined,
    closed ? t("handling.closed", { span: span(detected, closed) }) : undefined,
  ]
    .filter(Boolean)
    .join(" · ");
}

// Every save of the incident's review, the latest first.
function ReviewHistory({ incident }: { incident: SiemIncident }) {
  const t = useTranslations("siem.incident");
  const tt = useTranslations("siem.triage");
  if (!incident.history?.length) return null;
  return (
    <div className="text-[11px]">
      <p className="text-muted-foreground">{t("history")}</p>
      <ol className="mt-1 space-y-1" aria-label={t("history")}>
        {incident.history.toReversed().map((change) => (
          <li key={change.at} className="flex flex-wrap gap-x-2">
            <time dateTime={change.at} className="text-muted-foreground tabular-nums">
              {format(new Date(change.at), "MM/dd HH:mm")}
            </time>
            <span>
              {t(`change.${change.status}`)}
              {change.verdict ? ` · ${tt(`verdict.${change.verdict}`)}` : null}
            </span>
            {change.note ? (
              <span className="min-w-0 whitespace-pre-wrap break-words text-muted-foreground">{change.note}</span>
            ) : null}
          </li>
        ))}
      </ol>
    </div>
  );
}

export function IncidentCard({
  incidents,
  total,
  sourceId,
  ruleName,
  about,
  anomalies,
  onTrace,
  onTraceSignIn,
  onSave,
  blocking,
}: {
  incidents: SiemIncident[];
  total: number;
  sourceId: string;
  ruleName: (name: string) => string;
  about?: Record<string, SiemRuleAbout>;
  // The range's anomalies naming an address, already labeled: they have no
  // time that would place them in one incident.
  anomalies: (ip: string) => string[];
  onTrace: (incident: SiemIncident, rule?: string) => void;
  onTraceSignIn: (incident: SiemIncident, signIn: SiemSignIn) => void;
  onSave: (incident: SiemIncident, status: SiemTriageStatus, verdict: SiemVerdict | "", note: string) => Promise<void>;
  blocking?: {
    blocks: SiemPracticeBlock[];
    proxy?: SiemPracticeProxy;
    onBlock: (request: Omit<SiemPracticeBlockRequest, "source_id">) => Promise<void>;
  };
}) {
  const t = useTranslations("siem.incident");
  const tt = useTranslations("siem.triage");
  const ta = useTranslations("siem.attack");
  const tb = useTranslations("siem.block");
  const [filter, setFilter] = React.useState<TriageFilter>("todo");
  const [limit, setLimit] = React.useState(PAGE);
  const [open, setOpen] = React.useState<Set<string>>(() => new Set());
  const [editing, setEditing] = React.useState<SiemIncident | null>(null);
  const counts = incidentCounts(incidents);
  const chains = incidents.filter((i) => i.chain && i.state !== "closed").length;
  const signedIn = incidents.filter((i) => i.sign_ins?.length && i.state !== "closed").length;
  const shown = incidents.filter((i) => incidentShown(i, filter));
  const page = shown.slice(0, limit);
  const span = (from: string, to: string) => {
    const { unit, n } = spanParts(from, to);
    return t(`span.${unit}`, { n: n.toLocaleString() });
  };
  const hunt = (i: SiemIncident) => {
    const { from, to } = incidentWindow(i);
    return huntLink({
      source: sourceId,
      term: t("hunt.term", { ip: i.source_ip, rules: i.rules.map((r) => ruleName(r.rule)).join(", ") }),
      researchTerm: huntTopic(i.rules.map((r) => r.rule)),
      start: Date.parse(from),
      end: Date.parse(to),
      target: i.target,
    });
  };

  return (
    <Card className="gap-3" data-testid="siem-incidents">
      <CardHeader className={HEADER_STACKED}>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <SirenIcon className="size-4" />
          {t("title")}
          <Badge variant={counts.todo > 0 ? "default" : "secondary"} className="tabular-nums">
            {counts.todo.toLocaleString()}
          </Badge>
          {signedIn > 0 ? <Badge variant="destructive">{t("signInCount", { n: signedIn })}</Badge> : null}
          {chains > 0 ? <Badge variant="destructive">{t("chainCount", { n: chains })}</Badge> : null}
          <HelpLink doc="opensearch-siem" section="출발지별-사건" />
        </CardTitle>
        <CardDescription className="text-xs">{t("description")}</CardDescription>
        <CardAction className="flex flex-wrap gap-1">
          {TRIAGE_FILTERS.map((f) => (
            <Button
              key={f}
              size="sm"
              variant={filter === f ? "secondary" : "ghost"}
              aria-pressed={filter === f}
              className="h-7 text-xs"
              onClick={() => {
                setFilter(f);
                setLimit(PAGE);
              }}
            >
              {tt(`filter.${f}`)} <span className="tabular-nums">{counts[f].toLocaleString()}</span>
            </Button>
          ))}
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-2 text-xs">
        {shown.length === 0 ? <p className="text-muted-foreground">{t(`empty.${filter}`)}</p> : null}
        <ul className="divide-y">
          {page.map((i) => {
            const key = incidentKey(i);
            const expanded = open.has(key);
            const blocked = blocking ? practiceBlockFor(blocking.blocks, i.source_ip) : undefined;
            const named = anomalies(i.source_ip);
            const tail = incidentTail(i, Date.now());
            // Nobody could take up at the time what no detector reported.
            const took = i.late ? "" : handlingText(t, span, i.handling);
            return (
              <li
                key={key}
                data-state={i.state}
                data-chain={i.chain ? "" : undefined}
                className="flex flex-col gap-1.5 py-3 first:pt-0 last:pb-0"
              >
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    variant="ghost"
                    size="icon"
                    className="-ml-1 size-6"
                    aria-expanded={expanded}
                    aria-label={t(expanded ? "collapse" : "expand")}
                    title={t(expanded ? "collapse" : "expand")}
                    onClick={() =>
                      setOpen((prev) => {
                        const next = new Set(prev);
                        if (!next.delete(key)) next.add(key);
                        return next;
                      })
                    }
                  >
                    {expanded ? <ChevronDownIcon /> : <ChevronRightIcon />}
                  </Button>
                  <span className="font-medium font-mono">{i.source_ip}</span>
                  <span className="text-muted-foreground tabular-nums">
                    {when(i)} ({span(i.start, i.end)})
                  </span>
                  <StateBadge incident={i} />
                  <SignInBadge signIns={i.sign_ins} />
                  {i.chain ? (
                    <Badge
                      variant="destructive"
                      title={t("chainTitle", {
                        recon: stampLabel(i.chain.recon),
                        attempt: stampLabel(i.chain.attempt),
                        success: stampLabel(i.chain.success),
                      })}
                    >
                      {t("chain", { span: span(i.chain.recon, i.chain.success) })}
                    </Badge>
                  ) : null}
                  <RiskBadge risk={i.risk} />
                  <RetroBadge count={i.retro} total={i.count} />
                  {tail === "ongoing" && i.state !== "closed" ? (
                    <Badge variant="outline" className="font-normal" title={t("ongoingTitle")}>
                      {t("ongoing")}
                    </Badge>
                  ) : null}
                  {i.cut ? (
                    <Badge variant="outline" className="font-normal text-muted-foreground" title={t("cutTitle")}>
                      {t("cut")}
                    </Badge>
                  ) : null}
                  {tail === "after" ? (
                    <Badge variant="outline" className="font-normal text-muted-foreground" title={t("afterTitle")}>
                      {t("after")}
                    </Badge>
                  ) : null}
                </div>
                <div className="flex flex-wrap items-center gap-1 pl-6">
                  {(["recon", "attempt", "success"] as const).map((stage, n) => (
                    <React.Fragment key={stage}>
                      {n > 0 ? <ChevronRightIcon className="size-3 shrink-0 text-muted-foreground" /> : null}
                      <Step
                        label={ta(`stage.${stage}`)}
                        reached={Boolean(i[stage])}
                        time={i[stage]}
                        byAnomaly=""
                        danger={stage === "success"}
                      />
                    </React.Fragment>
                  ))}
                  <span className="ml-1 flex flex-wrap items-center gap-1">
                    <SuccessBadge outcomes={i.outcomes} />
                    <OutcomeLine outcomes={i.outcomes} />
                  </span>
                </div>
                {i.sign_ins?.length ? (
                  <div className="pl-6 text-[11px]">
                    <SignInLines signIns={i.sign_ins} onTrace={(s) => onTraceSignIn(i, s)} />
                  </div>
                ) : null}
                {expanded ? (
                  <div className="flex flex-col gap-2 pl-6">
                    <RuleTimeline incident={i} ruleName={ruleName} onTraceRule={onTrace} />
                    <IncidentGuides incident={i} about={about} ruleName={ruleName} />
                    {i.paths.length ? (
                      <p className="break-all text-[11px] text-muted-foreground">
                        {t("paths")}{" "}
                        <span className="font-mono">
                          {i.paths.map((p) => `${p.key} (${p.count.toLocaleString()})`).join(", ")}
                        </span>
                      </p>
                    ) : null}
                    {named.length ? (
                      <p className="text-[11px] text-muted-foreground">{t("anomalies", { kinds: named.join(", ") })}</p>
                    ) : null}
                    <ReviewHistory incident={i} />
                  </div>
                ) : (
                  <p
                    className="break-words pl-6 text-[11px] text-muted-foreground"
                    title={i.rules.map((r) => r.rule).join("\n")}
                  >
                    {i.rules.map((r) => `${ruleName(r.rule)} (${r.count.toLocaleString()})`).join(" → ")}
                  </p>
                )}
                {took ? (
                  <p className="pl-6 text-[11px] text-muted-foreground" title={t("handling.title")}>
                    {took}
                  </p>
                ) : null}
                {i.review?.note ? (
                  <p className="whitespace-pre-wrap break-words pl-6 text-[11px]">
                    <span className="text-muted-foreground">{t("note")}</span> {i.review.note}
                  </p>
                ) : null}
                <div className="flex flex-wrap items-center gap-1 pl-5">
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-7 text-xs"
                    title={tt("reviewTitle")}
                    onClick={() => setEditing(i)}
                  >
                    {t("review")}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-7 text-xs"
                    title={t("traceTitle")}
                    onClick={() => onTrace(i)}
                  >
                    <ScanSearchIcon />
                    {t("trace")}
                  </Button>
                  <Button variant="ghost" size="sm" className="h-7 text-xs" title={t("hunt.title")} asChild>
                    <Link href={hunt(i)}>
                      <CrosshairIcon />
                      {t("hunt.start")}
                    </Link>
                  </Button>
                  {blocked ? (
                    <span className="flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                      {tb("blockedUntil", { until: untilLabel(blocked.until) })}
                      <BlockStatusBadge block={blocked} proxy={blocking?.proxy} />
                    </span>
                  ) : null}
                  {blocking && !blocked ? (
                    <BlockButton ip={i.source_ip} gateway={blocking.proxy?.gateway} onBlock={blocking.onBlock} />
                  ) : null}
                </div>
              </li>
            );
          })}
        </ul>
        {shown.length > page.length ? (
          <Button variant="ghost" size="sm" className="self-start text-xs" onClick={() => setLimit(limit + PAGE)}>
            {tt("more", { n: (shown.length - page.length).toLocaleString() })}
          </Button>
        ) : null}
        {total > incidents.length ? (
          <p className="text-muted-foreground">
            {t("truncated", { total: total.toLocaleString(), n: incidents.length })}
          </p>
        ) : null}
      </CardContent>
      <ReviewDialog
        subject={editing}
        title={t("dialog.title")}
        description={
          editing
            ? t("dialog.description", {
                source: editing.source_ip,
                time: when(editing),
                count: editing.count.toLocaleString(),
              })
            : ""
        }
        initial={{ status: "closed", ...editing?.review }}
        onClose={() => setEditing(null)}
        onSave={(status, verdict, note) =>
          editing ? onSave(editing, status, verdict, note).then(() => setEditing(null)) : Promise.resolve()
        }
      />
    </Card>
  );
}
