"use client";

import * as React from "react";

import Link from "next/link";

import { format } from "date-fns";
import { BellOffIcon, RefreshCwIcon, ScanSearchIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { HelpLink } from "@/components/help-link";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { ChartConfig } from "@/components/ui/chart";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useAutoRefresh } from "@/hooks/use-auto-refresh";
import { parseRefresh, REFRESH_DEFAULT, REFRESH_SECONDS, type RefreshSeconds, refreshDelay } from "@/lib/auto-refresh";
import { type SecuritySource, securityApi, securitySourceType } from "@/lib/security-api";
import {
  anomalyMute,
  ruleMute,
  SIEM_ANOMALY_KINDS,
  SIEM_MUTE_DETECTION,
  SIEM_MUTE_KINDS,
  SIEM_MUTE_RISK,
  SIEM_RANGES,
  SIEM_VERDICTS,
  type SiemAnomaly,
  type SiemAnomalyKind,
  type SiemAnomalyMute,
  type SiemAnomalyMuteRequest,
  type SiemIncident,
  type SiemLogs,
  type SiemOverview,
  type SiemPracticeBlock,
  type SiemPracticeBlockRequest,
  type SiemPracticeBlocks,
  type SiemRange,
  type SiemTriageStatus,
  type SiemVerdict,
  type SiemWindow,
  siemApi,
} from "@/lib/siem-api";
import { SIEM_TACTICS } from "@/lib/siem-coverage";
import { applyIncident, incidentKey, incidentRequest, incidentWindow, spanParts } from "@/lib/siem-incident";
import { barWindow, parseSiemLink, rangeCovering, siemLinkSearch } from "@/lib/siem-link";
import { applySaved, triageRequest, verdictSummary } from "@/lib/siem-triage";
import { cn } from "@/lib/utils";

import { canMute, MuteButton, MuteRules, untilLabel } from "./_components/anomaly-mute";
import { CoverageCard } from "./_components/coverage";
import { IncidentCard } from "./_components/incident";
import { IngestCard } from "./_components/ingest";
import { AttackerCard, OutcomeLine, SuccessBadge } from "./_components/outcome";
import {
  addMs,
  count,
  emptyText,
  errorText,
  intervalMs,
  LEVELS,
  LevelBadge,
  OriginBadge,
  requestConfig,
  requestRows,
  SERIES,
  stampLabel,
  TimelineChart,
  TopList,
} from "./_components/parts";
import { PracticeBlockCard } from "./_components/practice-block";
import { ReportButton } from "./_components/report";
import { DetectorAlert, LostDetectorsAlerts, RetroBadge, RetroNote } from "./_components/retro";
import { RuleExamplesButton } from "./_components/rule-examples";
import { AnomalyGuide } from "./_components/rule-guide";
import { type TraceQuery, TraceSheet } from "./_components/trace-sheet";
import { TriageCard, type TriageSave } from "./_components/triage";

const SOURCE_KEY = "artex.siem.source";
const RANGE_KEY = "artex.siem.range";
const REFRESH_KEY = "artex.siem.refresh";
// Rules shown before "더 보기"; the server sends every rule that matched.
const RULES_SHOWN = 10;

function eligible(source: SecuritySource) {
  return securitySourceType(source.config) === "opensearch" && source.enabled && source.credential_set;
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

function Kpi({ label, value, hint, compare }: { label: string; value: string; hint?: string; compare?: string }) {
  return (
    <Card className="gap-1 py-4">
      <CardContent className="px-4">
        <div className="text-muted-foreground text-xs">{label}</div>
        <div className="mt-1 font-semibold text-2xl tabular-nums">{value}</div>
        {hint ? <div className="mt-1 truncate text-muted-foreground text-xs">{hint}</div> : null}
        {compare ? (
          <div className="mt-0.5 truncate text-muted-foreground text-xs tabular-nums" title={compare}>
            {compare}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

// changeText says how a count moved from the previous period.
function changeText(t: ReturnType<typeof useTranslations<"siem">>, current: number, previous: number) {
  if (previous === 0) return current === 0 ? t("baseline.flat") : t("baseline.fromZero");
  const pct = Math.round(((current - previous) / previous) * 100);
  if (pct === 0) return t("baseline.flat");
  return `${pct > 0 ? "+" : "−"}${Math.abs(pct).toLocaleString()}%`;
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
    case "account_attack":
    case "password_spray": {
      const detail = t(`anomaly.detail.${a.kind}`, {
        subject: a.subject ?? "",
        count: n(a.count),
        spread: n(a.kind === "account_attack" ? a.source_count : a.accounts),
      });
      if (!a.succeeded) return detail;
      const by = (a.succeeded_by ?? []).map((s) => s.key).join(", ");
      return `${detail} · ${t(`anomaly.succeeded.${a.kind}`, { count: n(a.succeeded), by })}`;
    }
    default:
      return t("anomaly.detail.auth_failures", { subject: a.subject ?? "", count: n(a.count) });
  }
}

// The requests behind an anomaly: its bar for a spike, its subject otherwise.
// bar gives a bar's window inside the period the chart counted.
function anomalyTrace(a: SiemAnomaly, bar: (time: string) => { from: string; to: string }): TraceQuery {
  switch (a.kind) {
    case "request_spike":
      return a.time ? bar(a.time) : {};
    case "error_spike":
      return a.time ? { ...bar(a.time), status: "5xx" } : { status: "5xx" };
    case "auth_failures":
      return { source_ip: a.subject, status: "auth" };
    // Every answer, not only the failures: what the attack got is among them.
    case "account_attack":
      return { user: a.subject };
    case "password_spray":
    case "path_scan":
      return { source_ip: a.subject };
    default:
      return { user_agent: a.subject };
  }
}

// How much of an anomaly ARTEX's own diagnosis explains, and how much carried a
// verification ID ARTEX did not issue: the first eases it, the second is a
// reason to look closer.
function AnomalyOrigin({ anomaly: a }: { anomaly: SiemAnomaly }) {
  const t = useTranslations("siem.anomaly");
  const n = (v: number) => v.toLocaleString();
  const parts: React.ReactNode[] = [];
  if (a.artex && a.artex >= a.count) parts.push(t("artexAll"));
  else if (a.artex) parts.push(t("artexSome", { count: n(a.artex), total: n(a.count) }));
  if (a.unverified) {
    parts.push(
      <span key="unverified" className="text-amber-700 dark:text-amber-300">
        {t("unverified", { count: n(a.unverified) })}
      </span>,
    );
  }
  if (parts.length === 0) return null;
  return (
    <div className="text-muted-foreground">
      {parts.map((part, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: at most two fixed parts
        <React.Fragment key={i}>
          {i > 0 ? " · " : null}
          {part}
        </React.Fragment>
      ))}
    </div>
  );
}

// Signals found in the audit logs, strongest first. The checks line says
// which ones ran, so "none" never hides a check that had no field to read.
// Muted ones move under their rules.
function AnomalyCard({
  logs,
  interval,
  lookbackDays,
  mutes,
  mutesError,
  onTrace,
  onMute,
  onUnmute,
}: {
  logs: SiemLogs;
  interval: string;
  lookbackDays: number;
  mutes: SiemAnomalyMute[];
  mutesError: string;
  onTrace: (a: SiemAnomaly, detail: string) => void;
  onMute: (request: SiemAnomalyMuteRequest) => Promise<void>;
  onUnmute: (mute: SiemAnomalyMute) => Promise<void>;
}) {
  const t = useTranslations("siem");
  const kinds = (list: readonly SiemAnomalyKind[]) => list.map((kind) => t(`anomaly.kind.${kind}`)).join(" · ");
  const skipped = SIEM_ANOMALY_KINDS.filter((kind) => !logs.anomaly_checks.includes(kind));
  // Detection rule and risk mutes are listed with the rules and the sources.
  const anomalyMutes = mutes.filter((m) => (SIEM_MUTE_KINDS as readonly string[]).includes(m.kind));
  const active = logs.anomalies.filter((a) => !anomalyMute(anomalyMutes, a));
  return (
    <Card className="gap-3">
      <CardHeader>
        <CardTitle className="text-sm">
          {t("anomaly.title")}
          {active.length > 0 ? (
            <span className="ml-2 font-normal text-muted-foreground tabular-nums">{active.length}</span>
          ) : null}
        </CardTitle>
        <CardDescription className="text-xs">{t("anomaly.description")}</CardDescription>
        <CardAction>
          <HelpLink doc="opensearch-siem" section="이상-징후-판단-기준" />
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-3">
        {active.length === 0 ? (
          <p className="text-muted-foreground text-xs">
            {logs.anomalies.length > 0 ? t("anomaly.mute.allMuted") : t("anomaly.none")}
          </p>
        ) : (
          <ul className="divide-y text-xs">
            {active.map((a) => (
              <li
                key={`${a.kind}-${a.time ?? ""}-${a.subject ?? ""}`}
                className="flex items-start gap-2 py-2 first:pt-0 last:pb-0"
              >
                <LevelBadge level={a.severity} />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5 font-medium">
                    {t(`anomaly.kind.${a.kind}`)}
                    {a.artex && a.artex >= a.count ? <OriginBadge origin="artex" /> : null}
                    {a.new ? (
                      <Badge variant="outline" title={t("baseline.newTitle", { days: lookbackDays })}>
                        {a.kind === "attack_tool" ? t("baseline.newAgent") : t("baseline.newSource")}
                      </Badge>
                    ) : null}
                  </div>
                  <div className="break-words text-muted-foreground">{anomalyDetail(t, a, interval)}</div>
                  <AnomalyOrigin anomaly={a} />
                  <AnomalyGuide kind={a.kind} />
                </div>
                {canMute(a) ? (
                  <MuteButton
                    kind={a.kind}
                    subject={a.subject ?? ""}
                    title={t("anomaly.mute.title")}
                    description={t("anomaly.mute.description", {
                      kind: t(`anomaly.kind.${a.kind}`),
                      subject: a.subject ?? "",
                    })}
                    onMute={onMute}
                  />
                ) : null}
                <Button
                  variant="ghost"
                  size="sm"
                  className="-my-1 h-7 shrink-0 text-xs"
                  title={t("trace.openTitle")}
                  onClick={() => onTrace(a, anomalyDetail(t, a, interval))}
                >
                  <ScanSearchIcon />
                  {t("trace.open")}
                </Button>
              </li>
            ))}
          </ul>
        )}
        <MuteRules
          mutes={anomalyMutes}
          label={(m) => `${t(`anomaly.kind.${m.kind as SiemAnomalyKind}`)} · ${m.subject}`}
          hit={(m) => {
            const a = logs.anomalies.find((x) => anomalyMute([m], x));
            return a ? anomalyDetail(t, a, interval) : undefined;
          }}
          matched={t("anomaly.mute.matched", {
            n: logs.anomalies.filter((a) => anomalyMute(anomalyMutes, a)).length,
          })}
          hint={t("anomaly.mute.rulesHint")}
          noMatch={t("anomaly.mute.noMatch")}
          onUnmute={onUnmute}
        />
        {mutesError ? (
          <p className="text-destructive text-xs">{t("anomaly.mute.loadError", { error: mutesError })}</p>
        ) : null}
        <p className="text-muted-foreground text-xs">
          {t("anomaly.checked", { kinds: kinds(logs.anomaly_checks) })}
          {skipped.length > 0 ? ` · ${t("anomaly.skipped", { kinds: kinds(skipped) })}` : null}
        </p>
      </CardContent>
    </Card>
  );
}

export default function SiemOverviewPage() {
  const t = useTranslations("siem");
  const [sources, setSources] = React.useState<SecuritySource[] | null>(null);
  const [sourceError, setSourceError] = React.useState("");
  const [sourceId, setSourceId] = React.useState("");
  const [range, setRange] = React.useState<SiemRange>("24h");
  // A directly-chosen window, when the viewer sets one; the preset buttons
  // clear it. customOpen shows the pickers; customDraft holds their raw
  // datetime-local text until applied.
  const [custom, setCustom] = React.useState<SiemWindow | null>(null);
  const [customOpen, setCustomOpen] = React.useState(false);
  const [customDraft, setCustomDraft] = React.useState({ start: "", end: "" });
  const [customError, setCustomError] = React.useState("");
  // What every panel, trace and example reads.
  const span = custom ?? range;
  const [index, setIndex] = React.useState("");
  const [data, setData] = React.useState<SiemOverview | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [loadedAt, setLoadedAt] = React.useState<Date | null>(null);
  const [every, setEvery] = React.useState<RefreshSeconds>(REFRESH_DEFAULT);
  // The load going on started by itself, and how many of those failed in a row.
  const [quiet, setQuiet] = React.useState(false);
  const [failures, setFailures] = React.useState(0);
  // Whether the rules past the first few are shown too.
  const [allRules, setAllRules] = React.useState(false);
  // Drill-down steps; empty means the trace is closed.
  const [trace, setTrace] = React.useState<TraceQuery[]>([]);
  // The address holds the view once the one it was opened with is applied.
  const [linked, setLinked] = React.useState(false);
  // The address named a period that cannot be used; choosing one settles it.
  const [badPeriod, setBadPeriod] = React.useState(false);
  const [linkError, setLinkError] = React.useState(false);
  // The kept report a notice's link asked for.
  const [report, setReport] = React.useState<number>();
  const request = React.useRef(0);
  // The connection's anomaly mute rules; they do not depend on the range.
  const [mutes, setMutes] = React.useState<SiemAnomalyMute[]>([]);
  const [mutesError, setMutesError] = React.useState("");
  // Blocks at the practice proxy; they do not depend on the range either.
  const [blocks, setBlocks] = React.useState<SiemPracticeBlocks | null>(null);

  React.useEffect(() => {
    securityApi
      .sources()
      .then((result) => {
        const sources = result.sources ?? [];
        setSources(sources);
        const usable = sources.filter(eligible);
        // A link opened from elsewhere wins over this browser's last choice,
        // and is not saved as one.
        const link = parseSiemLink(window.location.search);
        const shared = link.source ? usable.find((s) => s.id === link.source) : undefined;
        if (link.source && !shared) setLinkError(true);
        const saved = window.localStorage.getItem(SOURCE_KEY);
        setSourceId(shared?.id ?? usable.find((s) => s.id === saved)?.id ?? usable[0]?.id ?? "");
        setEvery(parseRefresh(window.localStorage.getItem(REFRESH_KEY)));
        const savedRange = window.localStorage.getItem(RANGE_KEY);
        let next: SiemRange = SIEM_RANGES.includes(savedRange as SiemRange) ? (savedRange as SiemRange) : "24h";
        if (shared && link.range) next = link.range;
        if (shared && link.trace) next = rangeCovering(next, link.trace.from, Date.now());
        setBadPeriod(Boolean(shared && link.badPeriod));
        setRange(next);
        if (shared) {
          setIndex(link.index ?? "");
          if (link.trace) setTrace([link.trace]);
          if (link.report) setReport(Number(link.report));
          if (link.custom) {
            setCustom(link.custom);
            setCustomOpen(true); // the pickers tell which period it is
            setCustomDraft({
              start: format(new Date(link.custom.start), "yyyy-MM-dd'T'HH:mm"),
              end: format(new Date(link.custom.end), "yyyy-MM-dd'T'HH:mm"),
            });
          }
        }
        setLinked(true);
      })
      .catch((e) => setSourceError(errorText(e)));
  }, []);

  React.useEffect(() => {
    if (!linked) return;
    const query = trace.at(-1);
    let open: TraceQuery | undefined;
    if (query) {
      const { label: _label, ...conditions } = query;
      open = conditions;
    }
    const search = siemLinkSearch({
      source: sourceId || undefined,
      range,
      custom: custom ?? undefined,
      index: index || undefined,
      trace: open,
    });
    const next = `${window.location.pathname}${search ? `?${search}` : ""}`;
    if (next !== `${window.location.pathname}${window.location.search}`) {
      window.history.replaceState(window.history.state, "", next);
    }
  }, [linked, sourceId, range, custom, index, trace]);

  // A load that starts by itself leaves the view as it is until the answer is
  // here, and when it fails too: the message then says how old the view is.
  const load = React.useCallback(
    (auto = false) => {
      if (!sourceId) return;
      const id = ++request.current;
      setLoading(true);
      setQuiet(auto);
      if (!auto) setError("");
      siemApi
        .overview(sourceId, span, index)
        .then((overview) => {
          if (id !== request.current) return;
          setData(overview);
          setLoadedAt(new Date());
          setError("");
          setFailures(0);
        })
        .catch((e) => {
          if (id !== request.current) return;
          if (!auto) setData(null);
          setError(errorText(e));
          setFailures((n) => n + 1);
        })
        .finally(() => {
          if (id === request.current) setLoading(false);
        });
    },
    [sourceId, span, index],
  );

  React.useEffect(() => load(), [load]);
  useAutoRefresh(sourceId ? refreshDelay(every, failures) : 0, loading, () => load(true));

  // As with the view, only the last answer asked for counts: the one before may be of another
  // connection.
  const mutesRequest = React.useRef(0);
  const loadMutes = React.useCallback(() => {
    if (!sourceId) return;
    const id = ++mutesRequest.current;
    siemApi
      .mutes(sourceId)
      .then((list) => {
        if (id !== mutesRequest.current) return;
        setMutes(list);
        setMutesError("");
      })
      .catch((e) => {
        if (id !== mutesRequest.current) return;
        setMutes([]);
        setMutesError(errorText(e));
      });
  }, [sourceId]);

  React.useEffect(loadMutes, [loadMutes]);

  // Read with each load of the view, so the logs since each block are fresh.
  const blocksRequest = React.useRef(0);
  const loadBlocks = React.useCallback(() => {
    if (!sourceId) return;
    const id = ++blocksRequest.current;
    const show = (found: SiemPracticeBlocks | null) => {
      if (id === blocksRequest.current) setBlocks(found);
    };
    siemApi.practiceBlocks(sourceId).then(show, () => show(null));
  }, [sourceId]);

  React.useEffect(() => {
    if (loadedAt) loadBlocks();
  }, [loadBlocks, loadedAt]);

  // A change may be saved only after another connection was chosen. What is read again then is
  // the view of now.
  const now = React.useRef({ sourceId, load, loadMutes, loadBlocks });
  React.useEffect(() => {
    now.current = { sourceId, load, loadMutes, loadBlocks };
  });

  const mute = (request: SiemAnomalyMuteRequest) =>
    siemApi.mute(sourceId, request).then(
      (saved) => {
        toast.success(t("anomaly.mute.saved", { until: untilLabel(saved.until) }));
        now.current.loadMutes();
      },
      (e) => {
        toast.error(errorText(e));
        throw e;
      },
    );
  const unmute = (rule: SiemAnomalyMute) =>
    siemApi.unmute(sourceId, rule.id).then(
      () => {
        toast.success(t("anomaly.mute.unmuted"));
        now.current.loadMutes();
      },
      (e) => {
        toast.error(errorText(e));
        throw e;
      },
    );

  const block = (request: Omit<SiemPracticeBlockRequest, "source_id">) =>
    siemApi.block({ ...request, source_id: Number(sourceId) }).then(
      ({ block: saved, proxy }) => {
        if (saved.applied) toast.success(t("block.saved", { ip: saved.ip, until: untilLabel(saved.until) }));
        else toast.warning(t("block.savedPending", { reason: proxy.error || t("block.notYet") }));
        now.current.loadBlocks();
      },
      (e) => {
        toast.error(errorText(e));
        throw e;
      },
    );
  const unblock = (saved: SiemPracticeBlock) =>
    siemApi.unblock(saved.id).then(
      () => {
        toast.success(t("block.lifted", { ip: saved.ip }));
        now.current.loadBlocks();
      },
      (e) => {
        toast.error(errorText(e));
        throw e;
      },
    );

  const saveTriage: TriageSave = (groups, status, verdict, note) =>
    siemApi.triage(sourceId, triageRequest(groups, status, verdict, note)).then(
      (saved) => {
        setData((d) =>
          d?.detections && now.current.sourceId === sourceId
            ? { ...d, detections: { ...d.detections, groups: applySaved(d.detections.groups, saved) } }
            : d,
        );
        toast.success(t("triage.saved", { n: saved.length }));
        // The queue order and each rule's verdict counts come from the server.
        now.current.load();
      },
      (e) => {
        toast.error(errorText(e));
        throw e;
      },
    );

  const saveIncident = (incident: SiemIncident, status: SiemTriageStatus, verdict: SiemVerdict | "", note: string) =>
    siemApi.reviewIncident(sourceId, incidentRequest(incident, status, verdict, note)).then(
      (saved) => {
        setData((d) =>
          d?.detections?.incidents && now.current.sourceId === sourceId
            ? {
                ...d,
                detections: {
                  ...d.detections,
                  incidents: applyIncident(d.detections.incidents, incidentKey(incident), saved),
                },
              }
            : d,
        );
        toast.success(t("incident.saved"));
        // The order, and the triage groups it set, come from the server.
        now.current.load();
      },
      (e) => {
        toast.error(errorText(e));
        throw e;
      },
    );

  const usable = (sources ?? []).filter(eligible);
  const skipped = (sources ?? []).filter((s) => securitySourceType(s.config) === "opensearch" && !eligible(s)).length;
  const logs = data?.logs ?? null;
  const intervalLabel =
    data && t.has(`intervals.${data.interval}`) ? t(`intervals.${data.interval}`) : (data?.interval ?? "");
  const detections = data?.detections ?? null;
  const hasStatusClasses = logs?.client_errors != null;
  // The previous period of the same length, and the lookback window that
  // "first seen" is measured against.
  const base = logs?.baseline;
  // The preceding-period label. A preset names itself; a custom window reports
  // its own length (data.range is only the closest preset, for tick labels), so
  // "직전 …" matches the window the viewer actually chose.
  const length = custom && data ? spanParts(data.start, data.end) : null;
  const period = length ? t(`incident.span.${length.unit}`, { n: length.n }) : t(`ranges.${data?.range ?? range}`);
  const lookbackDays =
    base && data ? Math.max(1, Math.round((Date.parse(data.start) - Date.parse(base.since)) / 86_400_000)) : 7;
  const compare = (current: number | null | undefined, previous: number | null | undefined) =>
    base && current != null && previous != null
      ? t("baseline.compare", { period, value: count(previous), change: changeText(t, current, previous) })
      : undefined;
  const freshTitle = t("baseline.newTitle", { days: lookbackDays });

  const requestChart = requestConfig(t);
  const step = data ? intervalMs(data.interval) : 0;
  const bar = (time: string) =>
    data ? barWindow(time, step, data.start, data.end) : { from: time, to: addMs(time, step) };
  const startTrace = (label: string, query: TraceQuery) => setTrace([{ ...query, label }]);
  const startBarTrace = (time: string) => {
    const { from, to } = bar(time);
    const cut = Date.parse(to) - Date.parse(from) < step ? spanParts(from, to) : null;
    const interval = cut ? t(`incident.span.${cut.unit}`, { n: cut.n }) : intervalLabel;
    startTrace(t("trace.fromBar", { time: stampLabel(from), interval }), { from, to });
  };
  const detectionConfig = {
    found: { label: t("chart.detections"), theme: SERIES.detections },
    retro: { label: t("detection.retro.badge"), theme: SERIES.retro },
  } satisfies ChartConfig;
  const retro = detections?.retro?.count ?? 0;

  let detectionHint: string | undefined;
  if (retro > 0) detectionHint = t("detection.retro.hint", { n: count(retro) });
  else if (data?.alerts) detectionHint = t("kpi.alertDocs", { n: count(data.alerts.total) });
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

  const anomalyName = (kind: string) =>
    (SIEM_ANOMALY_KINDS as readonly string[]).includes(kind) ? t(`anomaly.kind.${kind as SiemAnomalyKind}`) : kind;
  const verdictLabel = (v: SiemVerdict) => t(`triage.verdict.${v}`);
  const tacticLabel = (key: string) => (SIEM_TACTICS.includes(key) ? t(`tactic.${key}`) : key);
  const levelLabel = (level: string) => (LEVELS.includes(level) ? t(`level.${level}`) : level);

  return (
    <div className="flex flex-col gap-4 p-4 md:p-6">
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
      {linkError ? (
        <Alert>
          <AlertDescription>{t("linkMissingSource")}</AlertDescription>
        </Alert>
      {badPeriod ? (
        <Alert>
          <AlertDescription>{t("linkBadPeriod", { range: t(`ranges.${range}`) })}</AlertDescription>
        </Alert>
      ) : null}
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
                // What is shown is of the connection before, and what is saved goes to this one.
                setData(null);
                setLoadedAt(null);
                setMutes([]);
                setMutesError("");
                setBlocks(null);
                blocksRequest.current++; // the answer for the connection before may still come
                setIndex("");
                setTrace([]);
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
            <NativeSelect
              id="siem-index"
              value={index}
              onChange={(e) => {
                setIndex(e.target.value);
                setTrace([]);
              }}
              className="min-w-56"
            >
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
                  aria-pressed={!custom && range === value}
                    setBadPeriod(false);
                  onClick={() => {
                    setRange(value);
                    setCustom(null);
                    setCustomOpen(false);
                    setTrace([]);
                    window.localStorage.setItem(RANGE_KEY, value);
                  }}
                  className={cn(
                    "rounded-md px-3 py-1 text-xs transition-colors",
                    !custom && range === value
                      ? "bg-background text-foreground shadow-sm"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t(`ranges.${value}`)}
                </button>
              ))}
              <button
                type="button"
                aria-pressed={!!custom}
                onClick={() => {
                  setCustomOpen((open) => {
                    const next = !open;
                    if (next && !customDraft.start && !customDraft.end) {
                      const now = new Date();
                      setCustomDraft({
                        start: format(new Date(now.getTime() - 24 * 3_600_000), "yyyy-MM-dd'T'HH:mm"),
                        end: format(now, "yyyy-MM-dd'T'HH:mm"),
                      });
                    }
                    return next;
                  });
                }}
                className={cn(
                  "rounded-md px-3 py-1 text-xs transition-colors",
                  custom ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground",
                )}
              >
                {t("custom.label")}
              </button>
            </div>
            {customOpen ? (
              <div className="mt-1 flex flex-wrap items-end gap-2 rounded-lg border bg-muted/20 p-2">
                <label className="flex flex-col gap-1">
                  {t("custom.start")}
                  <input
                    type="datetime-local"
                    value={customDraft.start}
                    onChange={(e) => setCustomDraft((d) => ({ ...d, start: e.target.value }))}
                    className="rounded-md border bg-background px-2 py-1 text-foreground text-xs"
                  />
                </label>
                <label className="flex flex-col gap-1">
                  {t("custom.end")}
                  <input
                    type="datetime-local"
                    value={customDraft.end}
                    onChange={(e) => setCustomDraft((d) => ({ ...d, end: e.target.value }))}
                    className="rounded-md border bg-background px-2 py-1 text-foreground text-xs"
                  />
                </label>
                <Button
                  size="sm"
                  onClick={() => {
                    const { start, end } = customDraft;
                    const startAt = new Date(start);
                    const endAt = new Date(end);
                    if (!start || !end || Number.isNaN(startAt.getTime()) || Number.isNaN(endAt.getTime())) {
                      setCustomError(t("custom.missing"));
                      return;
                    }
                    if (endAt.getTime() <= startAt.getTime()) {
                      setCustomError(t("custom.order"));
                      return;
                    }
                    if (endAt.getTime() - startAt.getTime() > 31 * 24 * 3_600_000) {
                      setCustomError(t("custom.tooLong"));
                      return;
                    }
                    setBadPeriod(false);
                    setCustomError("");
                    setTrace([]);
                    setCustom({ start: startAt.toISOString(), end: endAt.toISOString() });
                  }}
                >
                  {t("custom.apply")}
                </Button>
                {custom ? (
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={() => {
                      setCustom(null);
                      setCustomOpen(false);
                      setCustomError("");
                    }}
                  >
                    {t("custom.clear")}
                  </Button>
                ) : null}
                <p className={cn("w-full text-xs", customError ? "text-destructive" : "text-muted-foreground")}>
                  {customError || t("custom.hint")}
                </p>
              </div>
            ) : null}
          </fieldset>
          <label htmlFor="siem-refresh" className="flex flex-col gap-1 text-muted-foreground text-xs">
            {t("auto.label")}
            <NativeSelect
              id="siem-refresh"
              value={String(every)}
              title={t("auto.hint")}
              onChange={(e) => {
                setEvery(parseRefresh(e.target.value));
                window.localStorage.setItem(REFRESH_KEY, e.target.value);
              }}
            >
              {REFRESH_SECONDS.map((seconds) => (
                <NativeSelectOption key={seconds} value={String(seconds)}>
                  {t(`auto.every.${seconds}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </label>
          <Button variant="outline" size="sm" onClick={() => load()} disabled={loading && !quiet} className="mb-px">
            <RefreshCwIcon className={cn("size-4", loading && "animate-spin")} />
            {t("refresh")}
          </Button>
          <ReportButton sourceId={sourceId} range={range} custom={custom} index={index} shown={report} />
          {loadedAt ? (
            <span className="mb-1.5 text-muted-foreground text-xs">
              {t("loadedAt", { time: format(loadedAt, "HH:mm:ss") })}
            </span>
          ) : null}
        </div>
      ) : null}

      {error ? (
        <Alert variant="destructive">
          <AlertDescription>
            {data && loadedAt ? t("auto.failed", { time: format(loadedAt, "HH:mm:ss"), error }) : error}
          </AlertDescription>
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

      <DetectorAlert watch={data?.detections?.watch} />
      <LostDetectorsAlerts watch={data?.detections?.watch} />

      {loading && !data ? (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          {["a", "b", "c", "d", "e", "f"].map((key) => (
            <Skeleton key={key} className="h-24" />
          ))}
        </div>
      ) : null}

      {data ? (
        <div className={cn("flex flex-col gap-4", loading && !quiet && "opacity-60")}>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            <Kpi
              label={t("kpi.requests")}
              value={count(logs?.total)}
              hint={logs ? undefined : t("noAudit")}
              compare={compare(logs?.total, base?.previous.total)}
            />
            <Kpi
              label={t("kpi.sources")}
              value={count(logs?.sources)}
              compare={compare(logs?.sources, base?.previous.sources)}
            />
            <Kpi
              label={t("kpi.errors")}
              value={hasStatusClasses ? count((logs?.client_errors ?? 0) + (logs?.server_errors ?? 0)) : "—"}
              hint={
                hasStatusClasses
                  ? t("kpi.errorsHint", { client: count(logs?.client_errors), server: count(logs?.server_errors) })
                  : undefined
              }
              compare={
                hasStatusClasses && base?.previous.client_errors != null
                  ? compare(
                      (logs?.client_errors ?? 0) + (logs?.server_errors ?? 0),
                      base.previous.client_errors + (base.previous.server_errors ?? 0),
                    )
                  : undefined
              }
            />
            <Kpi
              label={t("kpi.auth")}
              value={count(logs?.auth_failures)}
              hint={t("kpi.authHint")}
              compare={compare(logs?.auth_failures, base?.previous.auth_failures)}
            />
            <Kpi label={t("kpi.detections")} value={detections ? count(detections.total) : "—"} hint={detectionHint} />
            <Kpi label={t("kpi.runs")} value={count(logs?.runs)} hint={t("kpi.runsHint")} />
          </div>
          {base ? (
            <p className="-mt-2 text-muted-foreground text-xs">
              {t("baseline.note", {
                period,
                from: format(new Date(base.previous.start), "MM/dd HH:mm"),
                to: format(new Date(base.previous.end), "MM/dd HH:mm"),
                days: lookbackDays,
              })}
              {base.requests === 0 ? ` ${t("baseline.noHistory", { days: lookbackDays })}` : null}
            </p>
          ) : null}

          {data.ingest?.length ? (
            <IngestCard streams={data.ingest} now={Date.parse(data.ingest_at ?? data.end)} />
          ) : null}

          {logs ? (
            <AnomalyCard
              logs={logs}
              interval={intervalLabel}
              lookbackDays={lookbackDays}
              mutes={mutes}
              mutesError={mutesError}
              onTrace={(a, detail) => startTrace(`${t(`anomaly.kind.${a.kind}`)} · ${detail}`, anomalyTrace(a, bar))}
              onMute={mute}
              onUnmute={unmute}
            />
          ) : null}

          {detections?.incidents?.length ? (
            <IncidentCard
              incidents={detections.incidents}
              total={detections.incident_total ?? detections.incidents.length}
              sourceId={sourceId}
              ruleName={ruleName}
              about={detections.about}
              anomalies={(ip) =>
                (detections.attackers?.find((a) => a.source_ip === ip)?.anomalies ?? []).map(anomalyName)
              }
              onTrace={(i, rule) =>
                startTrace([t("incident.title"), i.source_ip, rule ? ruleName(rule) : ""].filter(Boolean).join(" · "), {
                  source_ip: i.source_ip,
                  ...(rule ? { rule } : {}),
                  ...incidentWindow(i),
                })
              }
              onTraceSignIn={(i, s) =>
                startTrace(`${t("signIn.traceName", { account: s.account })} · ${i.source_ip}`, {
                  source_ip: i.source_ip,
                  from: s.at,
                })
              }
              onSave={saveIncident}
              blocking={blocks?.enabled ? { blocks: blocks.blocks, proxy: blocks.proxy, onBlock: block } : undefined}
            />
          ) : null}

          {detections?.attackers?.length ? (
            <AttackerCard
              attackers={detections.attackers}
              total={detections.attacker_total ?? detections.attackers.length}
              sizeField={detections.size_field}
              ruleName={ruleName}
              anomalyName={anomalyName}
              onTrace={(a) => startTrace(`${t("attack.title")} · ${a.source_ip}`, { source_ip: a.source_ip })}
              mutes={mutes.filter((m) => m.kind === SIEM_MUTE_RISK)}
              onMute={mute}
              onUnmute={unmute}
              blocking={blocks?.enabled ? { blocks: blocks.blocks, proxy: blocks.proxy, onBlock: block } : undefined}
            />
          ) : null}

          {blocks?.enabled && blocks.blocks.length ? (
            <PracticeBlockCard
              blocks={blocks.blocks}
              proxy={blocks.proxy}
              onTrace={(b) => startTrace(`${t("block.card.title")} · ${b.ip}`, { source_ip: b.ip })}
              onUnblock={unblock}
            />
          ) : null}

          {detections ? (
            <TriageCard
              groups={detections.groups ?? []}
              truncated={detections.groups_truncated}
              ruleName={ruleName}
              onTrace={(g) =>
                startTrace(
                  `${t("triage.title")} · ${ruleName(g.rule)} · ${g.source_ip || t("triage.noSource")}`,
                  g.source_ip ? { rule: g.rule, source_ip: g.source_ip } : { rule: g.rule },
                )
              }
              onSave={saveTriage}
            />
          ) : null}

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2">
              <CardHeader>
                <CardTitle className="text-sm">{t("chart.requestsTitle")}</CardTitle>
                <CardDescription className="text-xs">
                  {t("chart.interval", { interval: intervalLabel })}
                  {logs && logs.total > 0 ? ` · ${t("trace.chartOpenHint")}` : null}
                </CardDescription>
              </CardHeader>
              <CardContent>
                {requestNote || !logs ? (
                  <p className="text-muted-foreground text-xs">{requestNote}</p>
                ) : (
                  <TimelineChart
                    name={t("chart.requestsTitle")}
                    data={requestRows(logs.timeline)}
                    config={requestChart}
                    keys={hasStatusClasses ? ["ok", "client", "server"] : ["ok"]}
                    range={data.range}
                    onSelect={startBarTrace}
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
                    name={t("chart.detectionsTitle")}
                    data={detections.timeline.map((bucket) => ({
                      time: bucket.time,
                      found: bucket.total - (bucket.retro ?? 0),
                      retro: bucket.retro ?? 0,
                    }))}
                    config={detectionConfig}
                    keys={retro > 0 ? ["found", "retro"] : ["found"]}
                    range={data.range}
                  />
                )}
                {detections && detections.missing > 0 ? (
                  <p className="mt-2 text-muted-foreground text-xs">
                    {t("detection.missing", { n: detections.missing.toLocaleString() })}
                  </p>
                ) : null}
                <RetroNote retro={detections?.retro} />
              </CardContent>
            </Card>
          </div>

          {detections ? (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 2xl:grid-cols-3">
              {/* A third of a narrow window is too little for the rules' names. */}
              <Card className="gap-3 lg:col-span-2 2xl:col-span-1">
                <CardHeader>
                  <CardTitle className="text-sm">{t("detection.rules")}</CardTitle>
                </CardHeader>
                <CardContent>
                  {detections.rules.length === 0 ? (
                    <p className="text-muted-foreground text-xs">{t("detection.none")}</p>
                  ) : (
                    <ul className="grid grid-cols-1 gap-x-4 gap-y-1 text-xs lg:grid-cols-2 2xl:grid-cols-1">
                      {detections.rules.slice(0, allRules ? undefined : RULES_SHOWN).map((rule) => {
                        const muted = ruleMute(mutes, rule.name);
                        return (
                          <li key={`${rule.name}-${rule.level}`} className="flex min-w-0 items-start gap-1">
                            <button
                              type="button"
                              title={`${rule.name}\n${t("detection.ruleHint")}`}
                              onClick={() =>
                                startTrace(`${t("detection.rules")} · ${ruleName(rule.name)}`, { rule: rule.name })
                              }
                              className="block min-w-0 flex-1 rounded-md px-2 py-1 text-left hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                            >
                              <span className="flex items-start gap-2">
                                <LevelBadge level={rule.level} />
                                <span className="min-w-0 flex-1 break-words">{ruleName(rule.name)}</span>
                                <span className="font-medium tabular-nums">{rule.count.toLocaleString()}</span>
                              </span>
                              <span className="mt-0.5 flex flex-wrap gap-x-2 text-[11px] text-muted-foreground">
                                {rule.last ? (
                                  <span>{t("detection.ruleLast", { time: stampLabel(rule.last) })}</span>
                                ) : null}
                                {rule.sources?.length ? (
                                  <span className="font-mono">
                                    {rule.sources.map((s) => `${s.key} (${s.count.toLocaleString()})`).join(", ")}
                                  </span>
                                ) : null}
                                {rule.retro ? (
                                  <span title={t("detection.retro.title")}>
                                    {t("detection.retro.badgeSome", { n: rule.retro.toLocaleString() })}
                                  </span>
                                ) : null}
                                {rule.artex ? (
                                  <span>{t("detection.ruleArtex", { n: rule.artex.toLocaleString() })}</span>
                                ) : null}
                                {rule.unverified ? (
                                  <span className="text-amber-700 dark:text-amber-300">
                                    {t("detection.ruleUnverified", { n: rule.unverified.toLocaleString() })}
                                  </span>
                                ) : null}
                                <OutcomeLine outcomes={rule.outcomes} />
                                <SuccessBadge outcomes={rule.outcomes} />
                                {verdictSummary(rule.verdicts, verdictLabel, SIEM_VERDICTS) ? (
                                  <span>
                                    {t("detection.ruleVerdicts", {
                                      summary: verdictSummary(rule.verdicts, verdictLabel, SIEM_VERDICTS),
                                    })}
                                  </span>
                                ) : null}
                                {muted ? (
                                  <span className="inline-flex items-center gap-1">
                                    <BellOffIcon className="size-3" />
                                    {t("detection.mute.muted", { until: untilLabel(muted.until) })}
                                  </span>
                                ) : null}
                              </span>
                            </button>
                            {/* One above the other: side by side they leave the name no room. */}
                            <div className="flex shrink-0 flex-col items-end">
                              {muted ? null : (
                                <MuteButton
                                  kind={SIEM_MUTE_DETECTION}
                                  subject={rule.name}
                                  title={t("detection.mute.title")}
                                  description={t("detection.mute.description", { rule: rule.name })}
                                  onMute={mute}
                                />
                              )}
                              {rule.verdicts?.false_positive ? (
                                <RuleExamplesButton sourceId={sourceId} span={span} index={index} rule={rule.name} />
                              ) : null}
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                  {detections.rules.length > RULES_SHOWN ? (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="mt-1 text-xs"
                      aria-expanded={allRules}
                      onClick={() => setAllRules(!allRules)}
                    >
                      {allRules
                        ? t("detection.rulesLess")
                        : t("detection.rulesMore", { n: (detections.rules.length - RULES_SHOWN).toLocaleString() })}
                    </Button>
                  ) : null}
                  <MuteRules
                    mutes={mutes.filter((m) => m.kind === SIEM_MUTE_DETECTION)}
                    label={(m) => t("detection.mute.label", { rule: ruleName(m.subject) })}
                    hit={(m) => {
                      const rule = detections.rules.find((r) => r.name === m.subject);
                      return rule ? t("detection.mute.hit", { n: rule.count.toLocaleString() }) : undefined;
                    }}
                    matched={t("detection.mute.matched", {
                      n: detections.rules.filter((r) => ruleMute(mutes, r.name)).length,
                    })}
                    hint={t("detection.mute.rulesHint")}
                    noMatch={t("detection.mute.noMatch")}
                    onUnmute={unmute}
                  />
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
              <TopList
                title={t("detection.sources")}
                items={detections.sources}
                empty={t("detection.none")}
                onSelect={(value) => startTrace(t("detection.sources"), { source_ip: value })}
              />
            </div>
          ) : null}

          {detections?.coverage ? (
            <CoverageCard
              coverage={detections.coverage}
              ruleName={ruleName}
              tacticLabel={tacticLabel}
              levelLabel={levelLabel}
            />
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
                  fresh={base?.new_sources}
                  freshTitle={freshTitle}
                  onSelect={(value) => startTrace(t("list.authSources"), { source_ip: value, status: "auth" })}
                />
              </div>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                <TopList
                  title={t("list.paths")}
                  items={logs.paths}
                  missing={!data.fields.path}
                  empty={t("empty")}
                  fresh={base?.new_paths}
                  freshTitle={freshTitle}
                  onSelect={(value) => startTrace(t("list.paths"), { path: value })}
                />
                <TopList
                  title={t("list.sources")}
                  items={logs.top_sources}
                  missing={!data.fields.source_ip}
                  empty={t("empty")}
                  fresh={base?.new_sources}
                  freshTitle={freshTitle}
                  onSelect={(value) => startTrace(t("list.sources"), { source_ip: value })}
                />
                <TopList
                  title={t("list.userAgents")}
                  items={logs.user_agents}
                  missing={!data.fields.user_agent}
                  empty={t("empty")}
                  fresh={base?.new_user_agents}
                  freshTitle={freshTitle}
                  onSelect={(value) => startTrace(t("list.userAgents"), { user_agent: value })}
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
                            <TableCell className="whitespace-nowrap font-mono text-xs">
                              {run.id}
                              <OriginBadge origin={run.origin} className="ml-1.5 font-sans" />
                            </TableCell>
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
                          {ruleName(finding.rule)} {finding.retro ? <RetroBadge count={1} /> : null}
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
                          <TableCell className="whitespace-nowrap font-mono text-xs">
                            {event.source_ip ? (
                              <button
                                type="button"
                                className="underline decoration-dotted underline-offset-2 hover:text-foreground"
                                title={t("trace.openTitle")}
                                onClick={() => startTrace(t("recentEvents"), { source_ip: event.source_ip })}
                              >
                                {event.source_ip}
                              </button>
                            ) : (
                              "—"
                            )}
                            <OriginBadge origin={event.origin} className="ml-1.5 font-sans" />
                          </TableCell>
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

      <TraceSheet sourceId={sourceId} span={span} index={index} stack={trace} onChange={setTrace} />
    </div>
  );
}
