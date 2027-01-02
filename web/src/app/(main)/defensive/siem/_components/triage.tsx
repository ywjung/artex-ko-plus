"use client";

import * as React from "react";

import { format } from "date-fns";
import { ListChecksIcon, ScanSearchIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import {
  SIEM_TRIAGE_STATUSES,
  SIEM_VERDICTS,
  type SiemDetectionGroup,
  type SiemTriageStatus,
  type SiemVerdict,
} from "@/lib/siem-api";
import { TRIAGE_FILTERS, type TriageFilter, triageCounts, triageKey, triageShown } from "@/lib/siem-triage";
import { cn } from "@/lib/utils";

import { OutcomeLine, SuccessBadge } from "./outcome";
import { HEADER_STACKED, LevelBadge } from "./parts";
import { RetroBadge } from "./retro";

// The triage queue (server/siem_triage.go): the range's detections grouped by
// rule and source address. An analyst marks a group in progress or closes it
// with a verdict; the rule matching that source after the close reopens it.

const NOTE_MAX = 500;
const PAGE = 20;

export type TriageSave = (
  groups: SiemDetectionGroup[],
  status: SiemTriageStatus,
  verdict: SiemVerdict | "",
  note: string,
) => Promise<void>;

function stamp(time: string) {
  return format(new Date(time), "MM/dd HH:mm");
}

export function TriageStateBadge({ group }: { group: SiemDetectionGroup }) {
  const t = useTranslations("siem.triage");
  const { state, triage } = group;
  let label = t(`state.${state}`);
  if (state === "closed" && triage?.verdict) label = `${label} · ${t(`verdict.${triage.verdict}`)}`;
  const title = [
    state === "artex" ? t("stateTitle.artex") : undefined,
    state === "reopened" && triage?.verdict
      ? t("stateTitle.reopened", { verdict: t(`verdict.${triage.verdict}`) })
      : undefined,
    triage ? t("stateTitle.updated", { time: stamp(triage.updated_at) }) : undefined,
    triage?.note,
  ]
    .filter(Boolean)
    .join("\n");
  return (
    <Badge
      variant={state === "closed" || state === "artex" ? "secondary" : "outline"}
      title={title || undefined}
      className={cn(
        "font-normal",
        state === "reopened" && "border-red-500/50 text-red-700 dark:text-red-300",
        state === "new" && "border-amber-500/50 text-amber-700 dark:text-amber-300",
      )}
    >
      {label}
    </Badge>
  );
}

// How many detections a group has, and how many came after its review. Outside
// the column that says so, the number names what it counts.
function GroupCount({ group, unit }: { group: SiemDetectionGroup; unit?: boolean }) {
  const t = useTranslations("siem.triage");
  return (
    <>
      {unit ? t("countOf", { n: group.count.toLocaleString() }) : group.count.toLocaleString()}
      {group.new ? (
        <span className="ml-1 text-red-700 dark:text-red-300">{t("newCount", { n: group.new.toLocaleString() })}</span>
      ) : null}
    </>
  );
}

export function TriageCard({
  groups,
  truncated,
  ruleName,
  onTrace,
  onSave,
}: {
  groups: SiemDetectionGroup[];
  truncated?: boolean;
  ruleName: (name: string) => string;
  onTrace: (group: SiemDetectionGroup) => void;
  onSave: TriageSave;
}) {
  const t = useTranslations("siem.triage");
  const [filter, setFilter] = React.useState<TriageFilter>("todo");
  const [limit, setLimit] = React.useState(PAGE);
  const [selected, setSelected] = React.useState<Set<string>>(() => new Set());
  const [editing, setEditing] = React.useState<SiemDetectionGroup[] | null>(null);
  const counts = triageCounts(groups);
  const shown = groups.filter((g) => triageShown(g, filter));
  const page = shown.slice(0, limit);
  // Only what the filter shows stays selected.
  const picked = shown.filter((g) => selected.has(triageKey(g)));
  const toggle = (group: SiemDetectionGroup, on: boolean) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (on) next.add(triageKey(group));
      else next.delete(triageKey(group));
      return next;
    });
  const one = editing?.length === 1 ? editing[0] : undefined;
  const dialogText = one
    ? t("dialog.one", {
        rule: ruleName(one.rule),
        source: one.source_ip || t("noSource"),
        count: one.count.toLocaleString(),
        first: stamp(one.first),
        last: stamp(one.last),
      })
    : t("dialog.many", { n: editing === null ? 0 : editing.length });
  const allOnPage = page.length > 0 && page.every((g) => selected.has(triageKey(g)));

  return (
    <Card className="gap-3" data-testid="siem-triage">
      <CardHeader className={HEADER_STACKED}>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <ListChecksIcon className="size-4" />
          {t("title")}
          <Badge variant={counts.todo > 0 ? "default" : "secondary"} className="tabular-nums">
            {counts.todo.toLocaleString()}
          </Badge>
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
              {t(`filter.${f}`)} <span className="tabular-nums">{counts[f].toLocaleString()}</span>
            </Button>
          ))}
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-2">
        {picked.length > 0 ? (
          <div className="flex flex-wrap items-center gap-2 rounded-md bg-muted px-3 py-1.5 text-xs">
            <span>{t("selected", { n: picked.length })}</span>
            <Button size="sm" className="h-7 text-xs" onClick={() => setEditing(picked)}>
              {t("reviewSelected")}
            </Button>
            <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setSelected(new Set())}>
              {t("clearSelection")}
            </Button>
          </div>
        ) : null}
        {shown.length === 0 ? (
          <p className="text-muted-foreground text-xs">{t(`empty.${filter}`)}</p>
        ) : (
          // The rule takes what the other columns leave.
          <Table className="table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead className="w-8">
                  <Checkbox
                    aria-label={t("selectPage")}
                    checked={allOnPage}
                    onCheckedChange={(on) => {
                      for (const g of page) toggle(g, on === true);
                    }}
                  />
                </TableHead>
                <TableHead>{t("col.rule")}</TableHead>
                <TableHead className="w-36 max-xl:hidden">{t("col.source")}</TableHead>
                <TableHead className="w-28 text-right max-xl:hidden">{t("col.count")}</TableHead>
                <TableHead className="w-36 max-xl:hidden">{t("col.state")}</TableHead>
                <TableHead className="w-24" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {page.map((group) => {
                const key = triageKey(group);
                return (
                  <TableRow key={key} data-state={selected.has(key) ? "selected" : undefined}>
                    <TableCell>
                      <Checkbox
                        aria-label={t("select", {
                          rule: ruleName(group.rule),
                          source: group.source_ip || t("noSource"),
                        })}
                        checked={selected.has(key)}
                        onCheckedChange={(on) => toggle(group, on === true)}
                      />
                    </TableCell>
                    <TableCell className="whitespace-normal text-xs" title={group.rule}>
                      <div>
                        <span className="flex min-w-0 items-center gap-1.5">
                          <LevelBadge level={group.level} />
                          <span className="break-words">{ruleName(group.rule)}</span>
                        </span>
                        {group.paths?.length ? (
                          <span className="mt-0.5 block truncate font-mono text-[11px] text-muted-foreground">
                            {group.paths.map((p) => p.key).join(", ")}
                          </span>
                        ) : null}
                        <span className="mt-0.5 flex flex-wrap items-center gap-1">
                          <RetroBadge count={group.retro} total={group.count} />
                          <SuccessBadge outcomes={group.outcomes} />
                          <OutcomeLine outcomes={group.outcomes} />
                        </span>
                        {/* The columns a narrow window has no room for. */}
                        <span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 xl:hidden">
                          <TriageStateBadge group={group} />
                          <span className="font-mono">{group.source_ip || t("noSource")}</span>
                          <span className="tabular-nums">
                            <GroupCount group={group} unit />
                          </span>
                          <span className="text-[11px] text-muted-foreground tabular-nums" title={t("col.last")}>
                            {stamp(group.last)}
                          </span>
                        </span>
                      </div>
                    </TableCell>
                    <TableCell className="whitespace-normal break-all font-mono text-xs max-xl:hidden">
                      {group.source_ip || t("noSource")}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right text-xs tabular-nums max-xl:hidden">
                      <GroupCount group={group} />
                      <span className="block text-[11px] text-muted-foreground" title={t("col.last")}>
                        {stamp(group.last)}
                      </span>
                    </TableCell>
                    <TableCell className="max-xl:hidden">
                      <TriageStateBadge group={group} />
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-right">
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-7"
                        title={t("traceTitle")}
                        aria-label={t("trace")}
                        onClick={() => onTrace(group)}
                      >
                        <ScanSearchIcon />
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7 text-xs"
                        title={t("reviewTitle")}
                        onClick={() => setEditing([group])}
                      >
                        {t("review")}
                      </Button>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
        {shown.length > page.length ? (
          <Button variant="ghost" size="sm" className="self-start text-xs" onClick={() => setLimit(limit + PAGE)}>
            {t("more", { n: (shown.length - page.length).toLocaleString() })}
          </Button>
        ) : null}
        {truncated ? <p className="text-muted-foreground text-xs">{t("truncated", { n: groups.length })}</p> : null}
      </CardContent>
      <ReviewDialog
        subject={editing}
        title={t("dialog.title")}
        description={dialogText}
        // A single group starts from its review; several start blank.
        initial={{
          status: "closed",
          verdict: editing?.every((g) => g.state === "artex") ? "test" : "",
          ...(editing?.length === 1 ? editing[0].triage : undefined),
        }}
        onClose={() => setEditing(null)}
        onSave={(status, verdict, note) =>
          onSave(editing ?? [], status, verdict, note).then(() => {
            setEditing(null);
            setSelected(new Set());
          })
        }
      />
    </Card>
  );
}

// A review of one piece of work, a triage group (or several) or an incident:
// its status, a verdict to close it with, and a note. subject is what is
// reviewed, null while the dialog is closed.
export function ReviewDialog({
  subject,
  title,
  description,
  initial,
  onClose,
  onSave,
}: {
  subject: unknown;
  title: string;
  description: string;
  initial: { status: SiemTriageStatus; verdict?: SiemVerdict | ""; note?: string };
  onClose: () => void;
  onSave: (status: SiemTriageStatus, verdict: SiemVerdict | "", note: string) => Promise<void>;
}) {
  const t = useTranslations("siem.triage");
  const [status, setStatus] = React.useState<SiemTriageStatus>("closed");
  const [verdict, setVerdict] = React.useState<SiemVerdict | "">("");
  const [note, setNote] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const id = React.useId();
  // The fields start over with each subject, not with each render's initial.
  const latest = React.useRef(initial);
  latest.current = initial;
  React.useEffect(() => {
    if (subject === null) return;
    setStatus(latest.current.status);
    setVerdict(latest.current.verdict ?? "");
    setNote(latest.current.note ?? "");
  }, [subject]);
  const save = (event: React.FormEvent) => {
    event.preventDefault();
    setSaving(true);
    onSave(status, verdict, note)
      .catch(() => undefined) // the caller reports it
      .finally(() => setSaving(false));
  };
  return (
    <Dialog open={subject !== null} onOpenChange={(open) => (open ? undefined : onClose())}>
      <DialogContent className="sm:max-w-md">
        <form className="flex flex-col gap-3" onSubmit={save}>
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription className="break-words">{description}</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor={`${id}-status`}>{t("dialog.status")}</label>
            <NativeSelect
              id={`${id}-status`}
              size="sm"
              value={status}
              onChange={(e) => setStatus(e.target.value as SiemTriageStatus)}
            >
              {SIEM_TRIAGE_STATUSES.map((s) => (
                <NativeSelectOption key={s} value={s}>
                  {t(`dialog.statusOption.${s}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor={`${id}-verdict`}>{t("dialog.verdict")}</label>
            <NativeSelect
              id={`${id}-verdict`}
              size="sm"
              value={verdict}
              disabled={status !== "closed"}
              onChange={(e) => setVerdict(e.target.value as SiemVerdict | "")}
            >
              <NativeSelectOption value="">{t("dialog.verdictPlaceholder")}</NativeSelectOption>
              {SIEM_VERDICTS.map((v) => (
                <NativeSelectOption key={v} value={v}>
                  {t(`verdict.${v}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
            <span className="text-muted-foreground">{t("dialog.verdictHint")}</span>
          </div>
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor={`${id}-note`}>{t("dialog.note")}</label>
            <Textarea
              id={`${id}-note`}
              className="min-h-20 text-xs"
              value={note}
              maxLength={NOTE_MAX}
              placeholder={t("dialog.notePlaceholder")}
              onChange={(e) => setNote(e.target.value)}
            />
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" size="sm" onClick={onClose}>
              {t("dialog.cancel")}
            </Button>
            <Button type="submit" size="sm" disabled={saving || (status === "closed" && !verdict)}>
              {t("dialog.save")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
