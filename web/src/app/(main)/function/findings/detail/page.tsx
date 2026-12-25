"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, RotateCcwIcon, ShieldAlertIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { AcceptRiskDialog, type RiskDecision } from "@/components/accept-risk-dialog";
import { CopyButton } from "@/components/copy-button";
import { CweLink } from "@/components/cwe-link";
import { FindingDefensePanel } from "@/components/finding-defense-panel";
import { FindingInvestigationPanel } from "@/components/finding-investigation-panel";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { ItemTitle } from "@/components/screen-title";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, saysNo } from "@/lib/api";
import { dayOf } from "@/lib/finding-triage";
import type { Finding, FindingStatus, Severity } from "@/lib/types";

import { CvssValue, DueValue, FindingHistory } from "./decision";
import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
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

// The states a finding is still to be handled in, as openFindingStatusSQL has them.
const OPEN_STATUSES = new Set<FindingStatus>(["pending", "in_progress", "confirmed"]);

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("ko-KR");
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-1 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const [accepting, setAccepting] = React.useState(false);
  const [tab, setTab] = React.useState(
    ["defense", "investigation"].includes(searchParams.get("tab") ?? "")
      ? (searchParams.get("tab") ?? "overview")
      : "overview",
  );
  const t = useTranslations("findings");
  const tPurple = useTranslations("purple");
  const tInvestigation = useTranslations("investigation");
  const tStatus = useTranslations("status");
  const tFailure = useTranslations("loadFailure");

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch((e) => {
        setFinding(null);
        setFailed(!saysNo(e));
      })
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(t("detail.severityChanged", { label: tStatus(`severity.${next}`) }));
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error(t("toast.updateFailed", { error: (e as Error).message }));
      }
    },
    [finding, id, t, tStatus],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      if (next === "risk_accepted") {
        setAccepting(true);
        return;
      }
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(t("detail.statusChanged", { label: tStatus(`finding.${next}`) }));
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error(t("toast.updateFailed", { error: (e as Error).message }));
      }
    },
    [finding, id, t, tStatus],
  );

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <h1 className="text-muted-foreground">
          {failed ? tFailure("here") : loaded ? t("detail.notFound", { id }) : t("common.loading")}
        </h1>
        {loaded && (
          <Button asChild variant="outline">
            <Link href="/function/findings">
              <ArrowLeftIcon /> {t("detail.back")}
            </Link>
          </Button>
        )}
      </div>
    );
  }

  // Setting the state as it is settles the retest that contradicts it.
  async function keepStatus() {
    if (!finding) return;
    try {
      setFinding(await api.setFindingStatus(id, finding.status));
      toast.success(t("retestFlag.conflict.kept"));
    } catch (e) {
      toast.error(t("toast.updateFailed", { error: (e as Error).message }));
    }
  }

  async function acceptRisk(decision: RiskDecision) {
    setFinding(await api.setFindingStatus(id, "risk_accepted", decision));
    toast.success(t("detail.statusChanged", { label: tStatus("finding.risk_accepted") }));
  }

  const title = finding.name || finding.vulnclass || t("table.unclassified");

  return (
    <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href="/function/findings" aria-label={t("detail.back")} title={t("detail.back")}>
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          <ItemTitle name={title} />
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">{t("detail.sourceTask", { id: finding.source_task_id })}</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">{t("detail.tab.overview")}</TabsTrigger>
          <TabsTrigger value="defense">{tPurple("title")}</TabsTrigger>
          <TabsTrigger value="investigation">{tInvestigation("title")}</TabsTrigger>
          <TabsTrigger value="lineage">{t("detail.tab.lineage")}</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        <TabsContent value="defense" className="mt-0">
          <FindingDefensePanel
            key={id}
            findingId={id}
            readOnly={finding.inherited}
            onOpenRetest={() => setTab("overview")}
          />
        </TabsContent>
        <TabsContent value="investigation" className="mt-0">
          <FindingInvestigationPanel
            key={id}
            findingId={id}
            readOnly={finding.inherited}
            onOpenDefense={() => setTab("defense")}
          />
        </TabsContent>
        {/* 概览：左（摘要 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          {finding.retest_flag ? (
            <Alert
              variant={finding.retest_flag === "recurred" ? "destructive" : "default"}
              className="mb-4"
              data-testid="finding-retest-flag"
            >
              <RotateCcwIcon />
              <AlertTitle>{t(`retestFlag.${finding.retest_flag}.label`)}</AlertTitle>
              <AlertDescription>
                <p>{t(`retestFlag.${finding.retest_flag}.detail`, { status: tStatus(`finding.${finding.status}`) })}</p>
                {finding.retest_flag === "conflict" && !finding.inherited ? (
                  <Button size="sm" variant="outline" className="mt-1" onClick={() => void keepStatus()}>
                    {t("retestFlag.conflict.keep")}
                  </Button>
                ) : null}
              </AlertDescription>
            </Alert>
          ) : null}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
            {/* 左栏 */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{t("detail.summary")}</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">
                    {finding.summary || t("detail.summaryEmpty")}
                  </p>
                </CardContent>
              </Card>
              <FindingRetestPanel key={id} findingId={id} readOnly={finding.inherited} onCompleted={load} />
              <FindingHistory
                findingId={id}
                version={[
                  finding.status,
                  finding.severity,
                  finding.cvss,
                  finding.due_at,
                  finding.accepted_until,
                ].join()}
              />
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">{t("detail.evidence")}</CardTitle>
                </CardHeader>
                <CardContent>
                  {finding.evidence ? (
                    <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                      {finding.evidence}
                    </pre>
                  ) : (
                    <p className="text-sm text-muted-foreground">{t("detail.evidenceEmpty")}</p>
                  )}
                </CardContent>
              </Card>
              <FindingTrafficPanel
                key={id}
                findingId={id}
                contextTask={contextTaskId || undefined}
                readOnly={finding.inherited}
                onChanged={load}
              />
              {/* 证据下方：详细报告(Markdown 渲染) */}
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <CardTitle className="text-sm">{t("table.detailReport")}</CardTitle>
                  {finding.report && <CopyButton text={finding.report} successMessage={t("table.reportCopied")} />}
                </CardHeader>
                <CardContent>
                  {finding.report_stale || finding.report_unversioned ? (
                    <Alert>
                      <AlertDescription>
                        {t(finding.report_stale ? "detail.reportStale" : "detail.reportUnversioned")}
                      </AlertDescription>
                    </Alert>
                  ) : null}
                  {finding.report ? (
                    <Markdown text={finding.report} />
                  ) : (
                    <p className="text-sm text-muted-foreground">{t("table.reportEmpty")}</p>
                  )}
                </CardContent>
              </Card>
            </div>

            {/* 右栏：状态区 */}
            <Card className="h-fit lg:sticky lg:top-24">
              <CardHeader>
                <CardTitle className="text-sm">{t("detail.statusTitle")}</CardTitle>
              </CardHeader>
              <CardContent className="divide-y">
                {/* 漏洞 ID */}
                <FieldRow label={t("detail.fieldId")}>
                  <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                    #{finding.id}
                  </code>
                </FieldRow>

                {/* 严重等级 */}
                <FieldRow label={t("detail.fieldSeverity")}>
                  {finding.inherited ? (
                    <StatusBadge domain="severity" value={finding.severity} dot />
                  ) : (
                    <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                      <SelectTrigger
                        aria-label={t("detail.fieldSeverity")}
                        size="sm"
                        className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-2 focus-visible:ring-ring dark:bg-transparent dark:hover:bg-muted/50"
                      >
                        <StatusBadge domain="severity" value={finding.severity} dot />
                      </SelectTrigger>
                      <SelectContent position="popper" align="end">
                        <SelectGroup>
                          {SEVERITIES.map((sv) => (
                            <SelectItem key={sv} value={sv}>
                              {tStatus(`severity.${sv}`)}
                            </SelectItem>
                          ))}
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                  )}
                </FieldRow>

                {/* 处理状态 */}
                <FieldRow label={t("detail.fieldStatus")}>
                  {finding.inherited ? (
                    <StatusBadge domain="finding" value={finding.status} dot />
                  ) : (
                    <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                      <SelectTrigger
                        aria-label={t("detail.fieldStatus")}
                        size="sm"
                        className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-2 focus-visible:ring-ring dark:bg-transparent dark:hover:bg-muted/50"
                      >
                        <StatusBadge domain="finding" value={finding.status} dot />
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
                  )}
                </FieldRow>

                {finding.status === "risk_accepted" ? (
                  <FieldRow label={t("accept.field")}>
                    <span className="whitespace-pre-line [overflow-wrap:anywhere]">
                      {finding.accepted_reason || t("accept.noReason")}
                    </span>
                    <span className="text-muted-foreground text-xs">
                      {finding.accepted_until
                        ? t("accept.reopens", { day: dayOf(finding.accepted_until) })
                        : t("accept.neverReopens")}
                    </span>
                  </FieldRow>
                ) : null}

                {OPEN_STATUSES.has(finding.status) ? (
                  <FieldRow label={t("due.field")}>
                    <DueValue finding={finding} onChanged={setFinding} />
                  </FieldRow>
                ) : null}

                {/* 漏洞类型 */}
                <FieldRow label={t("detail.fieldType")}>
                  {finding.vulnclass ? (
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                <FieldRow label="CWE">
                  {finding.cwe ? <CweLink cwe={finding.cwe} /> : <span className="text-muted-foreground">—</span>}
                </FieldRow>

                <FieldRow label="CVSS 3.1">
                  <CvssValue finding={finding} onChanged={setFinding} />
                </FieldRow>

                {/* 涉及资产 */}
                <FieldRow label={t("detail.fieldAssets")}>
                  {finding.assets && finding.assets.length > 0 ? (
                    <div className="flex flex-wrap justify-end gap-1">
                      {finding.assets.map((a) => (
                        <code
                          key={a.id}
                          className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                          title={`${a.type} · ${a.label}`}
                        >
                          {a.label}
                        </code>
                      ))}
                    </div>
                  ) : (
                    <span className="text-muted-foreground">—</span>
                  )}
                </FieldRow>

                {/* 所属任务 */}
                <FieldRow label={t("detail.fieldTask")}>
                  {finding.task_id ? (
                    <Link
                      href={`/function/tasks/detail?id=${finding.task_id}`}
                      className="inline-flex min-w-0 max-w-full items-center gap-1 text-primary hover:underline"
                      title={finding.task_description}
                    >
                      <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                      <ArrowUpRightIcon className="size-3 shrink-0" />
                    </Link>
                  ) : (
                    <span className="text-muted-foreground">{t("detail.taskDeleted")}</span>
                  )}
                </FieldRow>

                {/* 发现时间 */}
                <FieldRow label={t("detail.fieldTime")}>
                  <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                </FieldRow>
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>
      </div>
      {accepting ? <AcceptRiskDialog name={title} onAccept={acceptRisk} onClose={() => setAccepting(false)} /> : null}
    </Tabs>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
