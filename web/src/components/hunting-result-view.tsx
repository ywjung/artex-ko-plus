"use client";

import * as React from "react";

import { ChevronRightIcon, ExternalLinkIcon, TriangleAlertIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useHuntingStatusLabel } from "@/hooks/use-hunting-status-label";
import {
  type HuntingEvent,
  type HuntingResearchSource,
  type HuntingResult,
  type HuntingRun,
  huntingRunActive,
} from "@/lib/hunting-api";
import { HUNTING_PHASES, type HuntingPhaseId } from "@/lib/hunting-progress";
import type { InvestigationCollection, InvestigationEvent } from "@/lib/investigation-api";
import { type InvestigationStepText, investigationStep, withoutMarks } from "@/lib/investigation-step";

type Translator = ReturnType<typeof useTranslations>;

const STAGE_LABEL_KEYS: Record<string, string> = {
  research: "stage.research",
  design: "stage.design",
  investigation: "stage.investigation",
  hunting: "stage.investigation",
  investigate: "stage.investigation",
  verification: "stage.verification",
  verify: "stage.verification",
};
const ASSESSMENT_LABEL_KEYS: Record<string, string> = {
  evidence_observed: "assessment.evidenceObserved",
  observed: "assessment.observed",
  inferred: "assessment.inferred",
  not_observed: "assessment.notObserved",
  insufficient_data: "assessment.insufficientData",
};

function mappedLabel(t: Translator, keys: Record<string, string>, value: string) {
  return Object.hasOwn(keys, value) ? t(keys[value]) : "";
}

function safeURL(value: string) {
  try {
    const url = new URL(value);
    return ["https:", "http:"].includes(url.protocol) && !url.username && !url.password ? url.href : null;
  } catch {
    return null;
  }
}

// Says that a question opens, where the heading leaves no room for the browser's own sign.
function StageMarker() {
  return (
    <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground transition-transform group-open/stage:rotate-90" />
  );
}

function StringList({ values, label }: { values?: string[] | null; label: string }) {
  if (!values?.length) return null;
  return (
    <div className="space-y-1.5">
      <p className="font-medium text-sm">{label}</p>
      <ul className="list-disc space-y-1 pl-5 text-muted-foreground text-sm leading-relaxed">
        {values.map((value, index) => (
          <li key={`${index}-${value}`} className="whitespace-pre-wrap break-words">
            {value}
          </li>
        ))}
      </ul>
    </div>
  );
}

function SourceLinks({ ids, sources }: { ids?: string[] | null; sources: Map<string, HuntingResearchSource> }) {
  const t = useTranslations("hunting.result");
  if (!ids?.length) return null;
  return (
    <div className="flex flex-wrap gap-2 text-xs">
      {ids.map((id) => {
        const source = sources.get(id);
        const url = source ? safeURL(source.url) : null;
        return url ? (
          <a
            key={id}
            href={url}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 break-all underline underline-offset-2"
          >
            {source?.title || id}
            <ExternalLinkIcon className="size-3 shrink-0" />
          </a>
        ) : (
          <span key={id} className="text-muted-foreground">
            {source ? t("sourceRef", { id }) : t("sourceRefUnlinked", { id })}
          </span>
        );
      })}
    </div>
  );
}

type IndexedEvidence = { event: InvestigationEvent; collection: InvestigationCollection };

function object(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function evidenceSummary(t: Translator, selected: unknown) {
  return typeof selected === "number" ? t("evidencePreservedCount", { count: selected }) : t("evidencePreserved");
}

function normalizedEvents(run: HuntingRun, t: Translator): HuntingEvent[] {
  if (!run.events?.length) return run.result?.events ?? [];
  return run.events.map((entry) => {
    const payload = object(entry.payload);
    const collection = object(payload?.collection);
    const stats = object(collection?.stats);
    return {
      sequence: entry.sequence,
      stage: typeof payload?.stage === "string" ? payload.stage : "investigation",
      kind: entry.kind,
      summary:
        typeof payload?.summary === "string"
          ? payload.summary
          : entry.kind === "evidence_collection"
            ? evidenceSummary(t, stats?.selected)
            : entry.kind,
      detail: typeof payload?.detail === "string" ? payload.detail : undefined,
      payload: entry.kind === "evidence_collection" ? entry.payload : payload?.payload,
      at: typeof payload?.at === "string" ? payload.at : entry.created_at,
    };
  });
}

// The model's own calls and answers are in the log as it wrote them. Told is
// what they did; the raw text goes with the details.
function toldStep(event: HuntingEvent): { step: InvestigationStepText; raw: string } | null {
  const payload = object(event.payload);
  if (!event.kind.startsWith("investigator_") || !payload) return null;
  const usage = event.kind === "investigator_usage" ? object(payload.usage) : null;
  const raw = typeof payload.detail === "string" && payload.detail ? payload.detail : event.summary;
  const step = investigationStep({
    kind: event.kind.slice("investigator_".length),
    tool: typeof payload.tool === "string" ? payload.tool : undefined,
    summary: event.summary,
    detail: raw,
    is_error: payload.is_error === true,
    usage: usage ? { model_calls: Number(usage.model_calls) || 0, queries: Number(usage.queries) || 0 } : undefined,
  });
  return step && { step, raw: usage ? "" : raw };
}

function latestSnapshot<T>(events: HuntingEvent[], kind: string): T | undefined {
  for (let index = events.length - 1; index >= 0; index--) {
    if (events[index].kind === kind && object(events[index].payload)) return events[index].payload as T;
  }
  return undefined;
}

function EvidenceRefs({
  refs,
  index,
  conflicts,
  label,
}: {
  refs?: string[] | null;
  index: Map<string, IndexedEvidence>;
  conflicts: Set<string>;
  label: string;
}) {
  const t = useTranslations("hunting.result");
  if (!refs?.length) return null;
  return (
    <div className="space-y-2">
      <p className="font-medium text-sm">{label}</p>
      {refs.slice(0, 20).map((ref) => {
        const item = index.get(ref);
        if (!item || conflicts.has(ref))
          return (
            <p
              key={ref}
              className="break-all rounded-md border border-amber-500/30 p-3 text-amber-700 text-xs dark:text-amber-300"
            >
              {ref} · {conflicts.has(ref) ? t("refConflict") : t("refUnlinked")}
            </p>
          );
        const event = item.event;
        return (
          <details key={ref} className="min-w-0 rounded-md border p-3">
            <summary className="cursor-pointer break-all text-xs">
              <span className="font-medium">{event.id}</span> · {new Date(event.timestamp).toLocaleString()} ·{" "}
              {event.event_kind || t("eventFallback")}
              {event.known_artex ? ` · ${t("knownArtexMark")}` : ""}
            </summary>
            <div className="mt-3 space-y-2 text-xs">
              <p className="break-all font-mono">ref: {ref}</p>
              <p className="break-all">
                {event.target}
                {event.path} · {event.action || t("actionMissing")} · {event.status || t("statusMissing")}
              </p>
              <p className="break-all text-muted-foreground">
                {event.file_name}:{event.line} ·{" "}
                {t("collectedAt", { time: new Date(item.collection.collected_at).toLocaleString() })}
              </p>
              {event.known_artex ? <p className="text-muted-foreground">{t("knownArtexNote")}</p> : null}
              <p className="text-muted-foreground">{t("rawExcerptNote")}</p>
              <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-3 font-mono text-xs">
                {event.raw || t("rawMissing")}
              </pre>
            </div>
          </details>
        );
      })}
      {refs.length > 20 ? <p className="text-muted-foreground text-xs">{t("refsTruncated")}</p> : null}
    </div>
  );
}

function EmptyResult({ title, active }: { title: string; active: boolean }) {
  const t = useTranslations("hunting.result");
  return (
    <Card>
      <CardContent className="space-y-2 py-5">
        <p className="flex items-center gap-2 font-medium text-sm">
          {active ? <Spinner /> : null}
          {title}
        </p>
        <p className="text-muted-foreground text-sm">{active ? t("emptyActive") : t("emptyInactive")}</p>
      </CardContent>
    </Card>
  );
}

export function HuntingResultView({
  run,
  activePhase,
  onPhaseChange,
  tabsRef,
  tabsId,
}: {
  run: HuntingRun;
  activePhase: HuntingPhaseId;
  onPhaseChange: (phase: HuntingPhaseId) => void;
  tabsRef: React.Ref<HTMLDivElement>;
  tabsId: string;
}) {
  const t = useTranslations("hunting.result");
  const tp = useTranslations("hunting.progress");
  const ts = useTranslations("investigationStep");
  const statusLabel = useHuntingStatusLabel();
  const result = run.result;
  const events = React.useMemo(() => normalizedEvents(run, t), [run, t]);
  const research = result?.research ?? latestSnapshot<HuntingResult["research"]>(events, "research_completed");
  const design = result?.design ?? latestSnapshot<HuntingResult["design"]>(events, "design_completed");
  const investigation = result?.investigation;
  const verification =
    result?.verification ?? latestSnapshot<HuntingResult["verification"]>(events, "partial_verification");
  const collections = React.useMemo(() => {
    if (investigation?.collections?.length) return investigation.collections;
    return events.flatMap((event) => {
      if (event.kind !== "evidence_collection") return [];
      const collection = object(object(event.payload)?.collection);
      return collection &&
        object(collection.scope) &&
        object(collection.mapping) &&
        object(collection.stats) &&
        (Array.isArray(collection.events) || collection.events === null)
        ? [collection as unknown as InvestigationCollection]
        : [];
    });
  }, [investigation?.collections, events]);
  const sources = React.useMemo(
    () => new Map((research?.sources ?? []).map((source) => [source.id, source])),
    [research?.sources],
  );
  const { index, conflicts } = React.useMemo(() => {
    const index = new Map<string, IndexedEvidence>();
    const conflicts = new Set<string>();
    for (const collection of collections ?? []) {
      for (const event of collection.events ?? []) {
        const previous = index.get(event.ref);
        if (previous && previous.event.raw !== event.raw) conflicts.add(event.ref);
        else if (!previous) index.set(event.ref, { event, collection });
      }
    }
    return { index, conflicts };
  }, [collections]);
  const partial = [
    "partial",
    "insufficient_data",
    "budget_exhausted",
    "cancelled",
    "interrupted",
    "model_error",
    "failed",
  ].includes(run.status);
  // Research that found nothing says what to change; older runs kept only a
  // general message. With sources its summary tells what was read, not what failed.
  const failure =
    run.status === "failed" && result?.stage === "research" && research?.summary && !research.sources?.length
      ? research.summary
      : run.error || result?.error;
  // How each question ended, so one without logs does not stand for the rest.
  const answers = Object.keys(ASSESSMENT_LABEL_KEYS)
    .map((status) => ({ status, count: verification?.stages?.filter((stage) => stage.status === status).length ?? 0 }))
    .filter(({ count }) => count > 0);
  const otherTargets = investigation?.other_targets;
  const beforeLogs = result?.stage === "research" || result?.stage === "design";
  const investigationSummary =
    investigation?.status === "budget_exhausted" || run.status === "budget_exhausted"
      ? t("budgetExhaustedSummary")
      : investigation?.summary;

  return (
    <div className="space-y-4">
      <div className="space-y-2 rounded-lg border bg-card p-3">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="min-w-0 max-w-full break-words font-semibold text-sm">{run.request.term}</h2>
          <Badge aria-live="polite" variant={huntingRunActive(run.status) ? "secondary" : "outline"}>
            {statusLabel(run.status)}
          </Badge>
          <span className="text-muted-foreground text-xs">#{run.id}</span>
        </div>
        <p className="break-all text-muted-foreground text-xs">
          {run.request.scope.target}
          {run.request.scope.path_prefix} · {new Date(run.request.scope.start).toLocaleString()} →{" "}
          {new Date(run.request.scope.end).toLocaleString()}
        </p>
        <details className="text-muted-foreground text-xs">
          <summary className="cursor-pointer">{t("scopeDetails")}</summary>
          <p className="mt-2 break-all">
            {t("connectionInfo", {
              sourceId: String(run.request.source_id),
              revision: String(run.request.expected_source_revision),
              sourcetypes: run.request.sourcetypes?.join(", ") || t("noRecord"),
              created: new Date(run.created_at).toLocaleString(),
            })}
          </p>
          {run.request.research_term && run.request.research_term !== run.request.term ? (
            <p className="mt-2 break-words">{t("researchTerm", { name: run.request.research_term })}</p>
          ) : null}
          <p className="mt-2">{t("notVerdictNote")}</p>
        </details>
        {failure ? (
          <Alert variant="destructive">
            <AlertDescription className="whitespace-pre-wrap break-words">{failure}</AlertDescription>
          </Alert>
        ) : null}
        {answers.length ? (
          <p className="text-sm">
            {t("answers", {
              count: verification?.stages?.length ?? 0,
              list: answers.map(({ status, count }) => `${t(ASSESSMENT_LABEL_KEYS[status])} ${count}`).join(" · "),
            })}
          </p>
        ) : null}
        {otherTargets && (otherTargets.events > 0 || otherTargets.unnamed > 0) ? (
          <Alert>
            <TriangleAlertIcon />
            <AlertDescription className="break-words">
              {otherTargets.events > 0 ? (
                <p>
                  {otherTargets.names?.length
                    ? t("otherTargets", {
                        count: otherTargets.events,
                        names: otherTargets.names
                          .map((target) => t("otherTargetName", { name: target.name, count: target.events }))
                          .join(", "),
                        more: otherTargets.more ? "yes" : "no",
                      })
                    : t("otherTargetsUncounted", { count: otherTargets.events })}
                </p>
              ) : null}
              {otherTargets.unnamed > 0 ? <p>{t("unnamedTargets", { count: otherTargets.unnamed })}</p> : null}
            </AlertDescription>
          </Alert>
        ) : null}
        {partial ? (
          <p className="text-amber-700 text-xs dark:text-amber-300">
            {t(beforeLogs ? "beforeLogsNote" : "partialNote")}
          </p>
        ) : null}
      </div>
      <div ref={tabsRef} id={tabsId} className="scroll-mt-52 md:scroll-mt-60">
        <Tabs
          value={activePhase}
          onValueChange={(value) => {
            const phase = HUNTING_PHASES.find((item) => item.id === value);
            if (phase) onPhaseChange(phase.id);
          }}
          className="gap-4"
        >
          <TabsList aria-label={t("tabsLabel")} className="grid h-10 w-full grid-cols-4">
            {HUNTING_PHASES.map((phase) => (
              <TabsTrigger
                key={phase.id}
                value={phase.id}
                data-hunting-phase={phase.id}
                className="min-w-0 px-1 text-[11px] sm:text-sm"
              >
                {tp(`phase.${phase.id}.label`)}
              </TabsTrigger>
            ))}
          </TabsList>
          <TabsContent value="research" className="space-y-4">
            {research && (research.summary || research.sources?.length || research.warnings?.length) ? (
              <Card>
                <CardHeader>
                  <CardTitle>{t("research.title")}</CardTitle>
                  <CardDescription>{t("research.description")}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  {research.summary ? (
                    <p className="whitespace-pre-wrap text-sm leading-relaxed">{research.summary}</p>
                  ) : null}
                  {research.cves?.length ? (
                    <div className="flex flex-wrap gap-2">
                      {research.cves.map((cve) => (
                        <Badge key={cve} variant="outline">
                          {cve}
                        </Badge>
                      ))}
                    </div>
                  ) : null}
                  {research.claims?.length ? (
                    <div className="space-y-3">
                      {research.claims.map((claim, index) => (
                        <div key={`${index}-${claim.text}`} className="space-y-2 rounded-lg border p-3">
                          <p className="whitespace-pre-wrap text-sm">{claim.text}</p>
                          <SourceLinks ids={claim.source_ids} sources={sources} />
                        </div>
                      ))}
                    </div>
                  ) : null}
                  <StringList values={research.warnings} label={t("research.limits")} />
                  {research.sources?.map((source) => (
                    <details key={source.id} className="min-w-0 rounded-lg border p-4">
                      <summary className="cursor-pointer break-words font-medium text-sm">
                        {source.title || source.url}
                      </summary>
                      <div className="mt-3 space-y-3">
                        <SourceLinks ids={[source.id]} sources={sources} />
                        <p className="text-muted-foreground text-xs">
                          {t("research.fetchedAt", {
                            time: new Date(source.fetched_at).toLocaleString(),
                            id: source.id,
                          })}
                        </p>
                        <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-3 text-xs">
                          {source.excerpt}
                        </pre>
                        <p className="break-all font-mono text-muted-foreground text-xs">
                          {t("research.excerptHash", { hash: source.sha256 })}
                        </p>
                        <p className="text-muted-foreground text-xs">{t("research.hashNote")}</p>
                      </div>
                    </details>
                  ))}
                </CardContent>
              </Card>
            ) : (
              <EmptyResult title={t("research.pending")} active={huntingRunActive(run.status)} />
            )}
          </TabsContent>
          <TabsContent value="design" className="space-y-4">
            {design?.stages?.length ? (
              <Card>
                <CardHeader>
                  <CardTitle>{t("design.title")}</CardTitle>
                  <CardDescription>{design.title}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  {design.summary ? (
                    <p className="whitespace-pre-wrap text-sm leading-relaxed">{design.summary}</p>
                  ) : null}
                  <p className="text-muted-foreground text-xs">{t("design.note")}</p>
                  {design.stages.map((stage, stageIndex) => {
                    return (
                      <details key={stage.id} open={stageIndex === 0} className="group/stage rounded-lg border p-4">
                        <summary className="flex cursor-pointer flex-wrap items-center gap-2">
                          <StageMarker />
                          <h3 className="font-medium text-sm">
                            {t("design.stageHeading", { number: stageIndex + 1, question: stage.detection_question })}
                          </h3>
                          <Badge variant="outline">{t("design.hypothesisBadge")}</Badge>
                        </summary>
                        <div className="mt-4 space-y-4">
                          <div className="space-y-1.5">
                            <p className="font-medium text-xs">{t("design.attackHypothesis")}</p>
                            <p className="whitespace-pre-wrap text-sm leading-relaxed">{stage.attack_description}</p>
                          </div>
                          <SourceLinks ids={stage.source_ids} sources={sources} />
                          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                            <StringList values={stage.required_fields} label={t("design.requiredFields")} />
                            <StringList values={stage.benign_alternatives} label={t("design.benignAlternatives")} />
                          </div>
                          {stage.success_criteria ? (
                            <div className="space-y-1">
                              <p className="font-medium text-sm">{t("design.successCriteria")}</p>
                              <p className="whitespace-pre-wrap text-muted-foreground text-sm">
                                {stage.success_criteria}
                              </p>
                            </div>
                          ) : null}
                          <StringList
                            label={t("design.conditions")}
                            values={[
                              ...(stage.event_kinds?.length
                                ? [t("design.eventKinds", { values: stage.event_kinds.join(", ") })]
                                : []),
                              ...(stage.path_contains?.length
                                ? [t("design.pathContains", { values: stage.path_contains.join(", ") })]
                                : []),
                            ]}
                          />
                          {stage.depends_on?.length ? (
                            <p className="text-muted-foreground text-xs">
                              {t("design.dependsOn", { stages: stage.depends_on.join(", ") })}
                            </p>
                          ) : null}
                        </div>
                      </details>
                    );
                  })}
                </CardContent>
              </Card>
            ) : (
              <EmptyResult title={t("design.pending")} active={huntingRunActive(run.status)} />
            )}
          </TabsContent>
          <TabsContent value="investigation" className="space-y-4">
            {investigationSummary || collections.length || investigation?.observations?.length ? (
              <Card>
                <CardHeader>
                  <CardTitle>{t("investigation.title")}</CardTitle>
                  <CardDescription>{t("investigation.description")}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-4">
                  {investigationSummary ? (
                    <p className="whitespace-pre-wrap text-sm leading-relaxed">{investigationSummary}</p>
                  ) : null}
                  {investigation?.usage ? (
                    <p className="text-muted-foreground text-xs">
                      {t("investigation.usage", {
                        modelCalls: investigation.usage.model_calls,
                        queries: investigation.usage.queries,
                        remoteQueries: investigation.usage.remote_queries,
                        inputTokens: investigation.usage.input_tokens,
                        outputTokens: investigation.usage.output_tokens,
                      })}
                    </p>
                  ) : null}
                  <StringList values={investigation?.gaps} label={t("investigation.gaps")} />
                  <StringList values={investigation?.next_steps} label={t("investigation.nextSteps")} />
                  {collections?.map((collection, collectionIndex) => (
                    <details
                      key={`${collectionIndex}-${collection.collected_at}`}
                      className="min-w-0 rounded-lg border p-4"
                    >
                      <summary className="cursor-pointer text-sm">
                        {t(
                          collection.complete
                            ? "investigation.collectionComplete"
                            : "investigation.collectionIncomplete",
                          { number: collectionIndex + 1, count: collection.stats.selected },
                        )}
                      </summary>
                      <div className="mt-3 space-y-3">
                        <p className="break-all text-xs">
                          {collection.scope.target}
                          {collection.scope.path_prefix} · {new Date(collection.scope.start).toLocaleString()} →{" "}
                          {new Date(collection.scope.end).toLocaleString()}
                        </p>
                        <p className="text-muted-foreground text-xs">
                          {t("investigation.collectionStats", {
                            knownArtex: collection.stats.known_artex,
                            invalid: collection.stats.invalid_events,
                            truncated: collection.stats.truncated,
                            missingTarget: collection.stats.missing_target,
                          })}
                        </p>
                        <StringList values={collection.warnings} label={t("investigation.warnings")} />
                        {collection.query ? (
                          <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-3 text-xs">
                            {collection.query}
                          </pre>
                        ) : null}
                        <p className="text-muted-foreground text-xs">
                          {t("investigation.mapping", {
                            target: collection.mapping.target,
                            timestamp: collection.mapping.timestamp,
                            path: collection.mapping.path || t("investigation.mappingPathUnset"),
                          })}
                        </p>
                        <p className="text-muted-foreground text-xs">{t("investigation.exportNote")}</p>
                      </div>
                    </details>
                  ))}
                  {investigation?.observations?.length ? (
                    <details className="rounded-lg border p-4">
                      <summary className="cursor-pointer font-medium text-sm">
                        {t("investigation.observationsHeading")}
                      </summary>
                      <div className="mt-3 space-y-4">
                        {investigation.observations.map((observation, indexNumber) => (
                          <div
                            key={`${indexNumber}-${observation.stage_id}`}
                            className="space-y-3 rounded-md bg-muted/40 p-3"
                          >
                            <div className="flex flex-wrap gap-2">
                              <Badge variant="outline">
                                {mappedLabel(t, ASSESSMENT_LABEL_KEYS, observation.kind) || observation.kind}
                              </Badge>
                              <span className="text-muted-foreground text-xs">
                                {t("investigation.observationStage", { id: observation.stage_id })}
                              </span>
                            </div>
                            <p className="whitespace-pre-wrap text-sm">{observation.summary}</p>
                            {observation.kind !== "insufficient_data" && observation.matching_refs ? (
                              <p className="text-muted-foreground text-xs">
                                {t("investigation.matching", { count: observation.matching_refs.length })}
                              </p>
                            ) : null}
                            <StringList values={observation.alternatives} label={t("investigation.alternatives")} />
                            <EvidenceRefs
                              refs={observation.evidence_refs}
                              index={index}
                              conflicts={conflicts}
                              label={t("investigation.citedEvidence")}
                            />
                          </div>
                        ))}
                      </div>
                    </details>
                  ) : null}
                </CardContent>
              </Card>
            ) : (
              <EmptyResult title={t("investigation.pending")} active={huntingRunActive(run.status)} />
            )}
          </TabsContent>
          <TabsContent value="verification" className="space-y-4">
            {verification && (verification.summary || verification.warnings?.length) ? (
              <Card>
                <CardHeader>
                  <CardTitle>{t("verification.title")}</CardTitle>
                </CardHeader>
                <CardContent className="space-y-4">
                  <p className="whitespace-pre-wrap text-sm leading-relaxed">{verification.summary}</p>
                  <StringList values={verification.warnings} label={t("verification.limits")} />
                  <p className="text-muted-foreground text-xs leading-relaxed">{t("verification.note")}</p>
                </CardContent>
              </Card>
            ) : (
              <EmptyResult title={t("verification.pending")} active={huntingRunActive(run.status)} />
            )}
            {verification?.stages?.map((assessment, assessmentIndex) => {
              const stage = design?.stages?.find((item) => item.id === assessment.stage_id);
              return (
                <details
                  key={assessment.stage_id}
                  open={assessmentIndex === 0}
                  className="group/stage rounded-lg border bg-card p-4"
                >
                  <summary className="flex cursor-pointer flex-wrap items-center gap-2 font-medium text-sm">
                    <StageMarker />
                    <span>{stage?.detection_question || assessment.stage_id}</span>
                    <Badge variant={assessment.status === "insufficient_data" ? "secondary" : "outline"}>
                      {mappedLabel(t, ASSESSMENT_LABEL_KEYS, assessment.status) || assessment.status}
                    </Badge>
                  </summary>
                  <div className="mt-4 space-y-4">
                    <p className="whitespace-pre-wrap text-sm leading-relaxed">{assessment.summary}</p>
                    <StringList values={assessment.reasons} label={t("verification.reasons")} />
                    <StringList values={assessment.missing_fields} label={t("verification.missingFields")} />
                    <StringList values={assessment.alternatives} label={t("verification.alternatives")} />
                    <EvidenceRefs
                      refs={assessment.evidence_refs}
                      index={index}
                      conflicts={conflicts}
                      label={t("verification.linkedEvidence")}
                    />
                    <EvidenceRefs
                      refs={assessment.known_verification_refs}
                      index={index}
                      conflicts={conflicts}
                      label={t("verification.knownVerificationEvidence")}
                    />
                    <StringList values={assessment.next_steps} label={t("verification.nextSteps")} />
                    {assessment.rejected_observations > 0 ? (
                      <p className="text-muted-foreground text-xs">
                        {t("verification.rejectedObservations", { count: assessment.rejected_observations })}
                      </p>
                    ) : null}
                  </div>
                </details>
              );
            })}
          </TabsContent>
        </Tabs>
      </div>
      <details className="rounded-lg border p-4">
        <summary className="cursor-pointer font-medium text-sm">{t("log.heading", { count: events.length })}</summary>
        <div className="mt-4 max-h-80 overflow-auto">
          {events.length ? (
            <ol className="space-y-3">
              {events.map((event, index) => {
                const told = toldStep(event);
                const detail = [event.detail, told?.raw].filter(Boolean).join("\n\n");
                return (
                  <li key={`${event.sequence}-${index}`} className="space-y-1 border-sky-500/30 border-l-2 pl-3">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <Badge variant="outline">
                        {mappedLabel(t, STAGE_LABEL_KEYS, event.stage) || event.stage || event.kind}
                      </Badge>
                      <span className="text-muted-foreground">{new Date(event.at).toLocaleString()}</span>
                    </div>
                    <p className="whitespace-pre-wrap break-words text-sm">
                      {told ? ts(told.step.key, told.step.values) : withoutMarks(event.summary)}
                    </p>
                    {detail ? (
                      <details className="text-xs">
                        <summary className="cursor-pointer text-muted-foreground">{t("log.detail")}</summary>
                        <pre className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-md bg-muted p-3">
                          {detail}
                        </pre>
                      </details>
                    ) : null}
                  </li>
                );
              })}
            </ol>
          ) : (
            <p className="text-muted-foreground text-sm">
              {huntingRunActive(run.status) ? t("log.waiting") : t("log.empty")}
            </p>
          )}
        </div>
      </details>
    </div>
  );
}
