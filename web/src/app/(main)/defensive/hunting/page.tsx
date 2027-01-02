"use client";

import * as React from "react";

import Link from "next/link";

import { ChevronDownIcon, DownloadIcon, PlayIcon, PlusIcon, RefreshCwIcon, SquareIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { HelpLink } from "@/components/help-link";
import { HuntingProgress } from "@/components/hunting-progress";
import { HuntingResultView } from "@/components/hunting-result-view";
import { HuntingTrendExplorer } from "@/components/hunting-trend-explorer";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useHuntingStatusLabel } from "@/hooks/use-hunting-status-label";
import { HttpError } from "@/lib/api";
import { huntTopicURL } from "@/lib/hunt-topics";
import {
  type HuntingRequest,
  type HuntingRun,
  type HuntingRunSummary,
  type HuntingTrendCollection,
  type HuntingTrendInventory,
  type HuntingTrendReport,
  huntingApi,
  huntingRunActive,
} from "@/lib/hunting-api";
import { keepHuntingDraft, readHuntingDraft } from "@/lib/hunting-draft";
import type { HuntingPhaseId } from "@/lib/hunting-progress";
import { DEFAULT_INVESTIGATION_MAPPING, type InvestigationMapping } from "@/lib/investigation-api";
import { investigationMappingForSource } from "@/lib/investigation-mapping";
import { pollWhileVisible } from "@/lib/poll";
import {
  downloadSecurityJSON,
  type SecuritySource,
  type SecuritySourceType,
  securityApi,
  securitySourceDefaultScope,
  securitySourceSourcetypes,
  securitySourceType,
} from "@/lib/security-api";

const SELECT_CLASS = "h-9 w-full rounded-md border border-input bg-background px-3 text-sm disabled:opacity-50";
function localTime(time: number) {
  const date = new Date(time);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60000).toISOString().slice(0, 19);
}

function upsertRun(items: HuntingRunSummary[], run: HuntingRun): HuntingRunSummary[] {
  const summary: HuntingRunSummary = {
    id: run.id,
    status: run.status,
    term: run.request.term,
    request: run.request,
    error: run.error,
    created_at: run.created_at,
    updated_at: run.updated_at,
  };
  return [summary, ...items.filter((item) => item.id !== run.id)];
}

function mergeHistory(current: HuntingRunSummary[], loaded: HuntingRunSummary[]) {
  const merged = new Map(current.map((item) => [item.id, item]));
  for (const item of loaded) {
    const existing = merged.get(item.id);
    if (!existing || Date.parse(item.updated_at) >= Date.parse(existing.updated_at)) merged.set(item.id, item);
  }
  return [...merged.values()]
    .sort((left, right) => Date.parse(right.created_at) - Date.parse(left.created_at))
    .slice(0, 50);
}

// A hunt opened from the SIEM trace (siem/_components/trace-sheet.tsx): its
// connection, asset, path, window and question. It only fills the form; the
// scope is still confirmed here before anything runs.
interface SiemPrefill {
  source: string;
  term: string;
  researchTerm: string;
  target: string;
  path: string;
  start: number;
  end: number;
}

const SIEM_PREFILL_KEYS = ["from", "source", "term", "research_term", "target", "path", "start", "end"] as const;

function readSiemPrefill(): SiemPrefill | null {
  const params = new URLSearchParams(window.location.search);
  if (params.get("from") !== "siem") return null;
  const end = Date.parse(params.get("end") ?? "");
  const start = Date.parse(params.get("start") ?? "");
  const until = Number.isFinite(end) ? Math.min(end, Date.now()) : Date.now();
  return {
    source: params.get("source") ?? "",
    term: params.get("term") ?? "",
    researchTerm: params.get("research_term") ?? "",
    target: params.get("target") ?? "",
    path: params.get("path") ?? "",
    start: Number.isFinite(start) && start < until ? start : until - 86400000,
    end: until,
  };
}

function clearSiemPrefill() {
  const url = new URL(window.location.href);
  for (const key of SIEM_PREFILL_KEYS) url.searchParams.delete(key);
  window.history.replaceState(window.history.state, "", `${url.pathname}${url.search}${url.hash}`);
}

function updateRunQuery(id: string) {
  const url = new URL(window.location.href);
  if (id) url.searchParams.set("run", id);
  else url.searchParams.delete("run");
  window.history.replaceState(window.history.state, "", `${url.pathname}${url.search}${url.hash}`);
}

// What is wrong with the period of a hunt, by the name of its message.
function periodError(from: Date, until: Date) {
  const [start, end] = [from.getTime(), until.getTime()];
  if (!Number.isFinite(start) || !Number.isFinite(end) || from.getUTCFullYear() < 1970) return "periodMissing" as const;
  if (end <= start) return "periodOrder" as const;
  if (end > Date.now()) return "periodFuture" as const;
  return end - start > 31 * 86400000 ? ("periodLong" as const) : undefined;
}

export default function HuntingPage() {
  const t = useTranslations("hunting.page");
  const huntingStatusLabel = useHuntingStatusLabel();
  const fieldId = React.useId();
  const [sources, setSources] = React.useState<SecuritySource[]>([]);
  const [runs, setRuns] = React.useState<HuntingRunSummary[]>([]);
  const [trendReports, setTrendReports] = React.useState<HuntingTrendReport[]>([]);
  const [trendCollection, setTrendCollection] = React.useState<HuntingTrendCollection | null>(null);
  const [trendInventory, setTrendInventory] = React.useState<HuntingTrendInventory | null>(null);
  const [trendError, setTrendError] = React.useState("");
  const [trendStarting, setTrendStarting] = React.useState(false);
  const [view, setView] = React.useState<"trends" | "hunt">("trends");
  const [historyTruncated, setHistoryTruncated] = React.useState(false);
  const [sourceError, setSourceError] = React.useState("");
  const [historyError, setHistoryError] = React.useState("");
  const [error, setError] = React.useState("");
  const [detailError, setDetailError] = React.useState("");
  const [actionError, setActionError] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [detailLoading, setDetailLoading] = React.useState(false);
  const [busy, setBusy] = React.useState<"start" | "cancel" | "export" | null>(null);
  const [term, setTerm] = React.useState("");
  const [researchTerm, setResearchTerm] = React.useState("");
  const [researchURLs, setResearchURLs] = React.useState("");
  const [sourceId, setSourceId] = React.useState("");
  const [sourcetypes, setSourcetypes] = React.useState<string[]>([]);
  const [lostKinds, setLostKinds] = React.useState<string[]>([]); // chosen, and gone from the connection since
  const [target, setTarget] = React.useState("");
  const [pathPrefix, setPathPrefix] = React.useState("");
  const [start, setStart] = React.useState(() => localTime(Date.now() - 86400000));
  const [end, setEnd] = React.useState(() => localTime(Date.now()));
  const [mapping, setMapping] = React.useState<InvestigationMapping>(() =>
    investigationMappingForSource({ ...DEFAULT_INVESTIGATION_MAPPING }, "file", "splunk"),
  );
  const [confirmedScope, setConfirmedScope] = React.useState<string | null>(null);
  const [selectedId, setSelectedId] = React.useState("");
  const [activePhase, setActivePhase] = React.useState<HuntingPhaseId>("research");
  const [run, setRun] = React.useState<HuntingRun | null>(null);
  const [refreshKey, setRefreshKey] = React.useState(0);
  const [formOpen, setFormOpen] = React.useState(true);
  const [fromSiem, setFromSiem] = React.useState(false);
  const siemPrefill = React.useRef<SiemPrefill | null>(null);
  // Whether the form holds what this tab kept of it; until then there is nothing to keep.
  const [restored, setRestored] = React.useState(false);
  const [startedForm, setStartedForm] = React.useState(""); // the form as the last hunt took it
  const mounted = React.useRef(true);
  const metadataSeq = React.useRef(0);
  const detailEpoch = React.useRef(0);
  const selectedRef = React.useRef("");
  const initialSelection = React.useRef(false);
  const resultTabsRef = React.useRef<HTMLDivElement>(null);
  const resultTabsId = `${fieldId}-result-tabs`;
  const selectedSource = sources.find((source) => source.id === sourceId);
  const scopeKey = JSON.stringify({
    sourceId,
    revision: selectedSource?.revision,
    sourcetypes,
    target,
    pathPrefix,
    start,
    end,
    mapping,
  });
  const scopeConfirmed = confirmedScope === scopeKey;
  // The backend whose default field names the mapping currently starts from.
  const mappingSource = React.useRef<SecuritySourceType>("splunk");
  const chooseSource = React.useCallback((source: SecuritySource | undefined) => {
    setSourceId(source?.id ?? "");
    setSourcetypes(securitySourceDefaultScope(source));
    setLostKinds([]);
    if (!source) return;
    const previous = mappingSource.current;
    const next = securitySourceType(source.config);
    mappingSource.current = next;
    setMapping((current) => investigationMappingForSource(current, previous, next));
  }, []);

  const loadTrends = React.useCallback(async () => {
    try {
      const response = await huntingApi.trends();
      if (!mounted.current) return;
      setTrendReports(response.reports ?? []);
      setTrendCollection(response.collection);
      setTrendInventory(response.inventory);
      setTrendError("");
    } catch (caught) {
      if (mounted.current) setTrendError((caught as Error).message);
    }
  }, []);

  const load = React.useCallback(async () => {
    const seq = ++metadataSeq.current;
    setLoading(true);
    const results = await Promise.allSettled([securityApi.sources(), huntingApi.list()]);
    if (!mounted.current || metadataSeq.current !== seq) return;
    if (results[0].status === "fulfilled") {
      setSources(results[0].value.sources ?? []);
      setSourceError("");
    } else setSourceError((results[0].reason as Error).message);
    if (results[1].status === "fulfilled") {
      const response = results[1].value;
      setRuns((current) => mergeHistory(current, response.hunts ?? []));
      setHistoryTruncated(response.history_truncated ?? false);
      setHistoryError("");
      if (!initialSelection.current) {
        initialSelection.current = true;
        const history = mergeHistory([], response.hunts ?? []);
        const requestedId = new URLSearchParams(window.location.search).get("run");
        const selected = history.find((item) => item.id === requestedId) ?? history[0];
        if (selected) {
          selectedRef.current = selected.id;
          setSelectedId(selected.id);
          setActivePhase("research");
          setFormOpen(false);
        }
      }
    } else setHistoryError((results[1].reason as Error).message);
    setLoading(false);
  }, []);

  React.useEffect(() => {
    mounted.current = true;
    siemPrefill.current = readSiemPrefill();
    const draft = siemPrefill.current ? null : readHuntingDraft();
    const opensRun = new URLSearchParams(window.location.search).has("run");
    if (draft) {
      setResearchTerm(draft.researchTerm);
      setTerm(draft.term);
      setResearchURLs(draft.researchURLs);
      setSourceId(draft.sourceId);
      setSourcetypes(draft.sourcetypes);
      setTarget(draft.target);
      setPathPrefix(draft.pathPrefix);
      setStart(draft.start);
      setEnd(draft.end);
      setMapping(draft.mapping);
      mappingSource.current = draft.backend;
      setFromSiem(draft.fromSiem);
    }
    setRestored(true);
    if (siemPrefill.current || (draft?.open && !opensRun)) {
      // Open the filled form, not the latest run.
      initialSelection.current = true;
      setView("hunt");
    } else if (opensRun) setView("hunt");
    void load();
    void loadTrends();
    return () => {
      mounted.current = false;
      metadataSeq.current++;
    };
  }, [load, loadTrends]);

  // What is typed outlives a reload, until the hunt starts.
  const formKey = JSON.stringify({
    researchTerm,
    term,
    researchURLs,
    sourceId,
    sourcetypes,
    target,
    pathPrefix,
    start,
    end,
    mapping,
  });
  const formOnScreen = view === "hunt" && !selectedId;
  React.useEffect(() => {
    if (!restored) return;
    keepHuntingDraft(
      formKey === startedForm
        ? null
        : { ...JSON.parse(formKey), backend: mappingSource.current, open: formOnScreen, fromSiem },
    );
  }, [restored, formKey, startedForm, formOnScreen, fromSiem]);

  // A kept form can name log types the connection no longer has. Without them the hunt
  // reads something else, all streams even if none is left, so the form says so.
  React.useEffect(() => {
    if (!selectedSource) return;
    const kinds = securitySourceSourcetypes(selectedSource);
    const lost = sourcetypes.filter((kind) => !kinds.includes(kind));
    if (!lost.length) return;
    setLostKinds(lost);
    setSourcetypes(sourcetypes.filter((kind) => kinds.includes(kind)));
  }, [selectedSource, sourcetypes]);

  // Applied once the connections are known, so the connection's default log
  // types come with it; a connection that is gone is left for the user to pick.
  React.useEffect(() => {
    const prefill = siemPrefill.current;
    if (!prefill || loading) return;
    siemPrefill.current = null;
    clearSiemPrefill();
    const source = sources.find((item) => item.id === prefill.source);
    chooseSource(source);
    setTerm(prefill.term);
    setResearchTerm(prefill.researchTerm);
    setTarget(prefill.target);
    setPathPrefix(prefill.path);
    setStart(localTime(prefill.start));
    setEnd(localTime(prefill.end));
    setResearchURLs(huntTopicURL(prefill.researchTerm));
    setConfirmedScope(null);
    setFormOpen(true);
    setFromSiem(true);
    requestAnimationFrame(() => document.getElementById(`${fieldId}-research-term`)?.focus());
  }, [loading, sources, fieldId, chooseSource]);

  React.useEffect(() => {
    if (!trendCollection?.busy) return;
    const timer = setTimeout(() => void loadTrends(), 3000);
    return () => clearTimeout(timer);
  }, [trendCollection, loadTrends]);

  React.useEffect(() => {
    const timer = pollWhileVisible(() => void loadTrends(), 30000);
    return () => timer();
  }, [loadTrends]);

  const collectTrends = async () => {
    if (trendStarting || trendCollection?.busy) return;
    setTrendStarting(true);
    setTrendError("");
    try {
      await huntingApi.collectTrends();
      await loadTrends();
    } catch (caught) {
      setTrendError((caught as Error).message);
      await loadTrends();
    } finally {
      if (mounted.current) setTrendStarting(false);
    }
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey intentionally restarts polling on manual refresh or reselection.
  React.useEffect(() => {
    if (!selectedId) return;
    const epoch = ++detailEpoch.current;
    let disposed = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const controller = new AbortController();
    setDetailLoading(true);
    setDetailError("");
    const poll = async () => {
      let retry = true;
      try {
        const current = await huntingApi.get(selectedId, controller.signal);
        if (disposed || epoch !== detailEpoch.current || selectedRef.current !== selectedId) return;
        setRun(current);
        setRuns((items) => upsertRun(items, current));
        setDetailError("");
        retry = huntingRunActive(current.status);
      } catch (caught) {
        if (disposed || epoch !== detailEpoch.current || controller.signal.aborted) return;
        setDetailError((caught as Error).message);
        retry = !(caught instanceof HttpError && [403, 404].includes(caught.status));
      } finally {
        if (!disposed && epoch === detailEpoch.current) {
          setDetailLoading(false);
          if (retry) timer = setTimeout(() => void poll(), 3000);
        }
      }
    };
    void poll();
    return () => {
      disposed = true;
      controller.abort();
      if (timer) clearTimeout(timer);
    };
  }, [selectedId, refreshKey]);

  const selectRun = (item: HuntingRunSummary) => {
    setView("hunt");
    detailEpoch.current++;
    setActionError("");
    if (selectedRef.current !== item.id) {
      setRun(null);
      setActivePhase("research");
    }
    selectedRef.current = item.id;
    setSelectedId(item.id);
    updateRunQuery(item.id);
    setFormOpen(false);
    setRefreshKey((key) => key + 1);
  };

  const openNewHunt = () => {
    setFromSiem(false);
    initialSelection.current = true;
    detailEpoch.current++;
    selectedRef.current = "";
    setSelectedId("");
    updateRunQuery("");
    setActivePhase("research");
    setRun(null);
    setDetailError("");
    setActionError("");
    setError("");
    setFormOpen(true);
  };

  const startFromReport = (report: HuntingTrendReport, assetTarget = "") => {
    openNewHunt();
    setView("hunt");
    setTerm("");
    setResearchTerm(report.term);
    setTarget(assetTarget);
    setPathPrefix("");
    setStart(localTime(Date.now() - 86400000));
    setEnd(localTime(Date.now()));
    setResearchURLs(
      report.references
        .filter((reference) => reference.source !== "CISA KEV")
        .map((reference) => reference.url)
        .slice(0, 8)
        .join("\n"),
    );
    setConfirmedScope(null);
    requestAnimationFrame(() => document.getElementById(`${fieldId}-research-term`)?.focus());
  };

  const selectPhase = (phase: HuntingPhaseId) => {
    if (!run || run.id !== selectedRef.current) return;
    const runId = run.id;
    setActivePhase(phase);
    requestAnimationFrame(() => {
      if (!mounted.current || selectedRef.current !== runId) return;
      const tabs = resultTabsRef.current;
      tabs?.querySelector<HTMLButtonElement>(`[data-hunting-phase="${phase}"]`)?.focus({ preventScroll: true });
      tabs?.scrollIntoView({
        behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
        block: "start",
      });
    });
  };

  // A connection can hold streams saved without a log type (an OpenSearch stream
  // that reads detector findings). Only an empty selection reaches those: the
  // server reads it as "every saved stream".
  const sourceKinds = securitySourceSourcetypes(selectedSource);
  const untypedIndexes = [
    ...new Set(
      (selectedSource?.config.streams ?? []).filter((stream) => !stream.sourcetype).map((stream) => stream.index),
    ),
  ].filter(Boolean);
  const allStreamsAllowed = !!selectedSource && (untypedIndexes.length > 0 || sourceKinds.length === 0);
  const kindsMissing = !sourcetypes.length && !allStreamsAllowed;

  const create = async () => {
    if (busy) return;
    setError("");
    const from = new Date(start);
    const until = new Date(end);
    const name = researchTerm.trim();
    if (!name || !target.trim()) {
      setError(t("error.required"));
      return;
    }
    if (Array.from(term.trim()).length > 200 || Array.from(name).length > 200) {
      setError(t("error.termTooLong"));
      return;
    }
    const period = periodError(from, until);
    if (period) {
      setError(t(`error.${period}`));
      return;
    }
    if (!selectedSource?.enabled || !selectedSource.credential_set || kindsMissing || !scopeConfirmed) {
      setError(t("error.source"));
      return;
    }
    if (sourcetypes.length > 8) {
      setError(t("error.tooManyKinds"));
      return;
    }
    const urls = [
      ...new Set(
        researchURLs
          .split(/\r?\n/)
          .map((value) => value.trim())
          .filter(Boolean),
      ),
    ];
    if (
      urls.length > 8 ||
      urls.some((value) => {
        try {
          const url = new URL(value);
          return (
            value.length > 2048 || !["http:", "https:"].includes(url.protocol) || Boolean(url.username || url.password)
          );
        } catch {
          return true;
        }
      })
    ) {
      setError(t("error.urls"));
      return;
    }
    const input: HuntingRequest & { scope_confirmed: true } = {
      term: term.trim().replace(/\s*[\r\n]+\s*/g, " ") || name, // a run's name is one line
      research_term: name,
      research_urls: urls,
      source_id: selectedSource.id,
      expected_source_revision: selectedSource.revision,
      scope: {
        target: target.trim(),
        path_prefix: pathPrefix.trim(),
        start: from.toISOString(),
        end: until.toISOString(),
      },
      mapping,
      sourcetypes,
      scope_confirmed: true,
    };
    setBusy("start");
    try {
      const saved = await huntingApi.create(input);
      if (!mounted.current) {
        keepHuntingDraft(null); // the form is gone, and with it what would forget the input
        return;
      }
      detailEpoch.current++;
      setActionError("");
      selectedRef.current = saved.id;
      setActivePhase("research");
      setRun(saved);
      setSelectedId(saved.id);
      updateRunQuery(saved.id);
      setRefreshKey((key) => key + 1);
      setRuns((items) => upsertRun(items, saved));
      setFormOpen(false);
      setStartedForm(formKey);
    } catch (caught) {
      if (!mounted.current) return;
      setError((caught as Error).message);
      if (caught instanceof HttpError && caught.status === 409) {
        setConfirmedScope(null);
        void load();
      }
    } finally {
      if (mounted.current) setBusy(null);
    }
  };

  const cancel = async () => {
    if (!run || busy) return;
    const id = run.id;
    detailEpoch.current++;
    setBusy("cancel");
    setActionError("");
    try {
      const stopped = await huntingApi.cancel(id);
      if (!mounted.current || selectedRef.current !== id) return;
      setRun(stopped);
      setRuns((items) => upsertRun(items, stopped));
    } catch (caught) {
      if (mounted.current && selectedRef.current === id) setActionError((caught as Error).message);
    } finally {
      if (mounted.current) {
        if (selectedRef.current === id) setRefreshKey((key) => key + 1);
        setBusy(null);
      }
    }
  };

  const exportRun = async () => {
    if (!run || busy) return;
    const id = run.id;
    setBusy("export");
    setActionError("");
    try {
      const blob = await huntingApi.export(id);
      if (mounted.current) downloadSecurityJSON(blob, `aegisloop-hunt-${id}.json`);
    } catch (caught) {
      if (mounted.current && selectedRef.current === id) setActionError((caught as Error).message);
    } finally {
      if (mounted.current) setBusy(null);
    }
  };

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 space-y-2">
          <Badge variant="outline">{t("badge")}</Badge>
          <h1 className="font-semibold text-2xl tracking-tight">{t("title")}</h1>
          <p className="max-w-3xl text-muted-foreground text-sm leading-relaxed">{t("description")}</p>
        </div>
        <HelpLink doc="autonomous-hunting" />
      </div>
      <Tabs value={view} onValueChange={(next) => setView(next as "trends" | "hunt")} className="space-y-4">
        <TabsList aria-label={t("tabsLabel")}>
          <TabsTrigger value="trends">{t("tabTrends", { count: trendReports.length })}</TabsTrigger>
          <TabsTrigger value="hunt">{t("tabHunt")}</TabsTrigger>
        </TabsList>
        <TabsContent value="trends" className="mt-0">
          <HuntingTrendExplorer
            reports={trendReports}
            collection={trendCollection}
            inventory={trendInventory}
            error={trendError}
            starting={trendStarting}
            huntBusy={!!busy}
            onCollect={() => void collectTrends()}
            onHunt={startFromReport}
          />
        </TabsContent>
        <TabsContent value="hunt" className="mt-0 space-y-4">
          <HuntingProgress
            run={run}
            loading={!!selectedId && !run && detailLoading}
            activePhase={activePhase}
            onPhaseSelect={selectPhase}
            resultTabsId={resultTabsId}
          />
          <div className="space-y-3 rounded-lg border p-3">
            <div className="flex flex-wrap items-end gap-2">
              <div className="w-full min-w-0 space-y-1.5 lg:w-auto lg:flex-1">
                <Label htmlFor={`${fieldId}-run`}>{t("history")}</Label>
                <select
                  id={`${fieldId}-run`}
                  className={SELECT_CLASS}
                  value={selectedId}
                  disabled={!!busy || loading}
                  onChange={(event) => {
                    const item = runs.find((entry) => entry.id === event.target.value);
                    if (item) selectRun(item);
                    else openNewHunt();
                  }}
                >
                  <option value="">{t("newHunt")}</option>
                  {runs.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.term || item.request?.term || t("runFallback", { id: item.id })} ·{" "}
                      {huntingStatusLabel(item.status)} · {new Date(item.created_at).toLocaleString()}
                    </option>
                  ))}
                </select>
              </div>
              <Button variant="outline" size="sm" onClick={openNewHunt} disabled={!!busy}>
                <PlusIcon />
                {t("newHunt")}
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  void load();
                  if (selectedId) {
                    detailEpoch.current++;
                    setRefreshKey((key) => key + 1);
                  }
                }}
                disabled={loading || detailLoading || !!busy}
              >
                <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
                {t("refresh")}
              </Button>
              {selectedId ? (
                <>
                  {run && huntingRunActive(run.status) ? (
                    <Button variant="outline" size="sm" disabled={!!busy} onClick={() => void cancel()}>
                      {busy === "cancel" ? <Spinner /> : <SquareIcon />}
                      {t("stop")}
                    </Button>
                  ) : null}
                  <Button variant="outline" size="sm" disabled={!run || !!busy} onClick={() => void exportRun()}>
                    {busy === "export" ? <Spinner /> : <DownloadIcon />}
                    {t("exportJson")}
                  </Button>
                </>
              ) : null}
            </div>
            {historyError ? (
              <Alert variant="destructive">
                <AlertDescription>{historyError}</AlertDescription>
              </Alert>
            ) : null}
            {historyTruncated ? <p className="text-muted-foreground text-xs">{t("historyTruncated")}</p> : null}
            {!loading && !historyError && !runs.length ? (
              <p className="text-muted-foreground text-xs">{t("historyEmpty")}</p>
            ) : null}
          </div>
          {formOpen ? (
            <Collapsible open={formOpen} onOpenChange={setFormOpen}>
              <Card className="gap-0 py-0">
                <CardHeader className="flex flex-row items-center justify-between gap-3 py-3">
                  <div className="space-y-1">
                    <CardTitle className="text-sm">{t("form.title")}</CardTitle>
                    {formOpen ? <CardDescription>{t("form.description")}</CardDescription> : null}
                  </div>
                  <CollapsibleTrigger asChild>
                    <Button
                      variant="ghost"
                      size="sm"
                      aria-label={formOpen ? t("form.collapseLabel") : t("form.expandLabel")}
                    >
                      {formOpen ? t("form.collapse") : t("form.expand")}
                      <ChevronDownIcon className={formOpen ? "rotate-180" : undefined} />
                    </Button>
                  </CollapsibleTrigger>
                </CardHeader>
                <CollapsibleContent>
                  <CardContent className="pb-5">
                    {fromSiem ? (
                      <Alert className="mb-4">
                        <AlertDescription className="text-xs">{t("form.fromSiem")}</AlertDescription>
                      </Alert>
                    ) : null}
                    <form
                      onSubmit={(event) => {
                        event.preventDefault();
                        void create();
                      }}
                      onChange={() => setError("")}
                    >
                      <fieldset disabled={!!busy || loading} className="space-y-5 disabled:opacity-70">
                        <div className="space-y-2">
                          <Label htmlFor={`${fieldId}-research-term`}>{t("form.researchTerm")}</Label>
                          <Input
                            id={`${fieldId}-research-term`}
                            value={researchTerm}
                            onChange={(event) => setResearchTerm(event.target.value)}
                            required
                            minLength={2}
                            placeholder={t("form.researchTermPlaceholder")}
                            aria-describedby={`${fieldId}-research-term-hint`}
                          />
                          <p id={`${fieldId}-research-term-hint`} className="text-muted-foreground text-xs">
                            {t("form.researchTermHint")}
                          </p>
                        </div>
                        <div className="space-y-2">
                          <Label htmlFor={`${fieldId}-term`}>{t("form.term")}</Label>
                          <Textarea
                            id={`${fieldId}-term`}
                            value={term}
                            onChange={(event) => setTerm(event.target.value)}
                            rows={2}
                            placeholder={t("form.termPlaceholder")}
                          />
                        </div>
                        <details className="rounded-lg border p-4">
                          <summary className="cursor-pointer font-medium text-sm">{t("form.urlsSummary")}</summary>
                          <div className="mt-3 space-y-2">
                            <Label htmlFor={`${fieldId}-urls`}>{t("form.urls")}</Label>
                            <Textarea
                              id={`${fieldId}-urls`}
                              value={researchURLs}
                              onChange={(event) => setResearchURLs(event.target.value)}
                              rows={3}
                              maxLength={16000}
                              placeholder={t("form.urlsPlaceholder")}
                            />
                            <p className="text-muted-foreground text-xs">{t("form.urlsHint")}</p>
                          </div>
                        </details>
                        <div className="space-y-3 rounded-lg border p-4">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <Label htmlFor={`${fieldId}-source`}>{t("form.source")}</Label>
                            <Link href="/function/purple/sources" className="text-xs underline underline-offset-2">
                              {t("form.manageSources")}
                            </Link>
                          </div>
                          {sourceError ? (
                            <Alert variant="destructive">
                              <AlertDescription>{sourceError}</AlertDescription>
                            </Alert>
                          ) : null}
                          <select
                            id={`${fieldId}-source`}
                            className={SELECT_CLASS}
                            value={sourceId}
                            onChange={(event) =>
                              chooseSource(sources.find((source) => source.id === event.target.value))
                            }
                            required
                          >
                            <option value="">{t("form.chooseSource")}</option>
                            {sources.map((source) => (
                              <option
                                key={source.id}
                                value={source.id}
                                disabled={!source.enabled || !source.credential_set}
                              >
                                {source.name} ·{" "}
                                {securitySourceType(source.config) === "opensearch" ? "OpenSearch" : "Splunk"} · v
                                {source.revision}
                                {!source.enabled || !source.credential_set ? t("form.sourceUnavailable") : ""}
                              </option>
                            ))}
                          </select>
                          {!loading && !sources.some((source) => source.enabled && source.credential_set) ? (
                            <p className="text-muted-foreground text-sm">{t("form.sourceRequired")}</p>
                          ) : null}
                          {selectedSource ? (
                            <div className="space-y-2">
                              <p className="font-medium text-sm">{t("form.kinds")}</p>
                              {lostKinds.length ? (
                                <Alert>
                                  <AlertDescription>
                                    {t("form.kindsLost", { kinds: lostKinds.join(", ") })}
                                    {!sourcetypes.length && allStreamsAllowed ? ` ${t("form.kindsLostAll")}` : null}
                                  </AlertDescription>
                                </Alert>
                              ) : null}
                              {sourceKinds.map((kind) => (
                                <label key={kind} className="flex items-start gap-2 text-sm">
                                  <input
                                    type="checkbox"
                                    className="mt-1"
                                    checked={sourcetypes.includes(kind)}
                                    onChange={(event) => {
                                      const checked = event.target.checked;
                                      setLostKinds([]);
                                      setSourcetypes((current) =>
                                        checked ? [...current, kind] : current.filter((value) => value !== kind),
                                      );
                                    }}
                                  />
                                  <span className="break-all">
                                    {kind}
                                    <span className="ml-2 text-muted-foreground text-xs">
                                      {[
                                        ...new Set(
                                          selectedSource.config.streams
                                            ?.filter((stream) => stream.sourcetype === kind)
                                            .map((stream) => stream.index) ??
                                            [selectedSource.config.index].filter(Boolean),
                                        ),
                                      ].join(", ")}
                                    </span>
                                  </span>
                                </label>
                              ))}
                              {allStreamsAllowed ? (
                                <p className="rounded-md border border-dashed p-2 text-muted-foreground text-xs">
                                  {untypedIndexes.length
                                    ? t("form.kindsAllStreams", { indexes: untypedIndexes.join(", ") })
                                    : t("form.kindsNone")}
                                </p>
                              ) : (
                                <p className="text-muted-foreground text-xs">{t("form.kindsHint")}</p>
                              )}
                              {sourcetypes.length > 8 ? (
                                <Alert variant="destructive">
                                  <AlertDescription>
                                    {t("form.tooManyKinds", { count: sourcetypes.length })}
                                  </AlertDescription>
                                </Alert>
                              ) : null}
                            </div>
                          ) : null}
                        </div>
                        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                          <div className="space-y-2">
                            <Label htmlFor={`${fieldId}-target`}>{t("form.target")}</Label>
                            <Input
                              id={`${fieldId}-target`}
                              value={target}
                              onChange={(event) => setTarget(event.target.value)}
                              required
                              maxLength={1024}
                              placeholder={t("form.targetPlaceholder")}
                            />
                            <p className="text-muted-foreground text-xs">{t("form.targetHint")}</p>
                          </div>
                          <div className="space-y-2">
                            <Label htmlFor={`${fieldId}-path`}>{t("form.path")}</Label>
                            <Input
                              id={`${fieldId}-path`}
                              value={pathPrefix}
                              onChange={(event) => setPathPrefix(event.target.value)}
                              maxLength={2048}
                              placeholder="/exports"
                            />
                            <p className="text-muted-foreground text-xs">{t("form.pathHint")}</p>
                          </div>
                          <div className="space-y-2">
                            <Label htmlFor={`${fieldId}-start`}>{t("form.start")}</Label>
                            <Input
                              id={`${fieldId}-start`}
                              type="datetime-local"
                              step="1"
                              value={start}
                              onChange={(event) => setStart(event.target.value)}
                              required
                            />
                          </div>
                          <div className="space-y-2">
                            <Label htmlFor={`${fieldId}-end`}>{t("form.end")}</Label>
                            <Input
                              id={`${fieldId}-end`}
                              type="datetime-local"
                              step="1"
                              value={end}
                              onChange={(event) => setEnd(event.target.value)}
                              required
                            />
                          </div>
                        </div>
                        <p className="text-muted-foreground text-xs">{t("form.rangeHint")}</p>
                        <details className="rounded-lg border p-4">
                          <summary className="cursor-pointer font-medium text-sm">{t("form.mapping")}</summary>
                          <p className="mt-3 text-muted-foreground text-xs leading-relaxed">{t("form.mappingHint")}</p>
                          <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                            {(Object.keys(mapping) as (keyof InvestigationMapping)[]).map((key) => (
                              <div key={key} className="space-y-1.5">
                                <Label htmlFor={`${fieldId}-map-${key}`}>{t(`field.${key}`)}</Label>
                                <Input
                                  id={`${fieldId}-map-${key}`}
                                  value={mapping[key]}
                                  readOnly={key === "timestamp"}
                                  onChange={(event) =>
                                    setMapping((current) => ({ ...current, [key]: event.target.value }))
                                  }
                                  maxLength={128}
                                  required={
                                    key === "timestamp" ||
                                    key === "target" ||
                                    (key === "path" && Boolean(pathPrefix.trim()))
                                  }
                                />
                              </div>
                            ))}
                          </div>
                        </details>
                        <label className="flex items-start gap-2 text-sm leading-relaxed">
                          <input
                            type="checkbox"
                            className="mt-1"
                            checked={scopeConfirmed}
                            onChange={(event) => setConfirmedScope(event.target.checked ? scopeKey : null)}
                            required
                          />
                          <span>{t("form.confirm")}</span>
                        </label>
                        <p className="text-muted-foreground text-xs leading-relaxed">{t("form.costNote")}</p>
                        {error ? (
                          <Alert variant="destructive">
                            <AlertDescription>{error}</AlertDescription>
                          </Alert>
                        ) : null}
                        <div className="flex flex-wrap gap-2">
                          <Button
                            type="submit"
                            disabled={
                              !researchTerm.trim() ||
                              !target.trim() ||
                              !selectedSource?.enabled ||
                              !selectedSource.credential_set ||
                              kindsMissing ||
                              sourcetypes.length > 8 ||
                              !scopeConfirmed
                            }
                          >
                            {busy === "start" ? <Spinner /> : <PlayIcon />}
                            {t("form.submit")}
                          </Button>
                          <Button
                            type="button"
                            variant="outline"
                            onClick={() => void load()}
                            disabled={loading || !!busy}
                          >
                            <RefreshCwIcon className={loading ? "animate-spin" : undefined} />
                            {t("form.reload")}
                          </Button>
                        </div>
                      </fieldset>
                    </form>
                  </CardContent>
                </CollapsibleContent>
              </Card>
            </Collapsible>
          ) : null}
          {selectedId ? (
            <div className="space-y-4">
              {detailError ? (
                <Alert variant="destructive">
                  <AlertDescription>{t("detailErrorKept", { error: detailError })}</AlertDescription>
                </Alert>
              ) : null}
              {actionError ? (
                <Alert variant="destructive">
                  <AlertDescription>{actionError}</AlertDescription>
                </Alert>
              ) : null}
              {!run && detailLoading ? <Skeleton className="h-40 w-full" /> : null}
              {run ? (
                <HuntingResultView
                  key={run.id}
                  run={run}
                  activePhase={activePhase}
                  onPhaseChange={setActivePhase}
                  tabsRef={resultTabsRef}
                  tabsId={resultTabsId}
                />
              ) : null}
            </div>
          ) : null}
        </TabsContent>
      </Tabs>
    </div>
  );
}
