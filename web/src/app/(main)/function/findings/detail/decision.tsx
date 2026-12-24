"use client";

// What was decided about a finding: when it is to be handled, why its risk was accepted,
// its CVSS score, and the history of all that.

import * as React from "react";

import { PencilIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { DueBadge } from "@/components/finding-badges";
import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { api } from "@/lib/api";
import { cvssRating, dayOf, endOfDay } from "@/lib/finding-triage";
import type { Finding, FindingChange } from "@/lib/types";

// EditValue is a value with a pencil that opens a field to change it. save returns the
// finding as it is then; a refusal leaves the field open.
function EditValue({
  label,
  type = "text",
  initial,
  placeholder,
  hint,
  valid,
  reset,
  save,
  onSaved,
}: {
  label: string;
  type?: "text" | "date";
  initial: string;
  placeholder?: string;
  hint: React.ReactNode;
  valid: (value: string) => boolean;
  reset?: string; // label of the button that takes the value back
  save: (value: string) => Promise<Finding>;
  onSaved: (finding: Finding) => void;
}) {
  const t = useTranslations("findings");
  const id = React.useId();
  const [open, setOpen] = React.useState(false);
  const [value, setValue] = React.useState(initial);
  const [busy, setBusy] = React.useState(false);

  async function submit(next: string) {
    if (busy) return;
    setBusy(true);
    try {
      onSaved(await save(next));
      setOpen(false);
    } catch (e) {
      toast.error(t("toast.updateFailed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        if (next) setValue(initial);
        setOpen(next);
      }}
    >
      <PopoverTrigger asChild>
        <Button variant="ghost" size="icon" className="size-6 text-muted-foreground" aria-label={label} title={label}>
          <PencilIcon className="size-3.5" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80">
        <form
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid(value)) void submit(value.trim());
          }}
        >
          <label htmlFor={id} className="font-medium text-sm">
            {label}
          </label>
          <Input
            id={id}
            type={type}
            value={value}
            placeholder={placeholder}
            onChange={(e) => setValue(e.target.value)}
            disabled={busy}
            className={type === "text" ? "font-mono text-xs" : undefined}
          />
          <p className="text-muted-foreground text-xs">{hint}</p>
          <div className="flex justify-end gap-2">
            {reset ? (
              <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => void submit("")}>
                {reset}
              </Button>
            ) : null}
            <Button type="submit" size="sm" disabled={busy || !valid(value)}>
              {busy ? t("common.saving") : t("common.save")}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  );
}

export function DueValue({ finding, onChanged }: { finding: Finding; onChanged: (finding: Finding) => void }) {
  const t = useTranslations("findings");
  const id = finding.finding_id ?? finding.id;
  return (
    <div className="flex flex-wrap items-center justify-end gap-1.5">
      {finding.due_at ? (
        <span className="tabular-nums">{dayOf(finding.due_at)}</span>
      ) : (
        <span className="text-muted-foreground">{t("due.none")}</span>
      )}
      <DueBadge due={finding.due_at} />
      {finding.inherited ? null : (
        <EditValue
          label={t("due.edit")}
          type="date"
          initial={finding.due_at ? dayOf(finding.due_at) : ""}
          hint={finding.due_chosen ? t("due.chosen") : t("due.byPolicy")}
          valid={(value) => endOfDay(value) !== undefined}
          reset={finding.due_chosen ? t("due.reset") : undefined}
          save={(value) => api.setFindingDue(id, endOfDay(value) ?? "")}
          onSaved={onChanged}
        />
      )}
    </div>
  );
}

export function CvssValue({ finding, onChanged }: { finding: Finding; onChanged: (finding: Finding) => void }) {
  const t = useTranslations("findings");
  const tStatus = useTranslations("status");
  const id = finding.finding_id ?? finding.id;
  const rating = finding.cvss_score === undefined ? undefined : cvssRating(finding.cvss_score);
  return (
    <>
      <div className="flex items-center justify-end gap-1.5">
        {finding.cvss_score === undefined ? (
          <span className="text-muted-foreground">—</span>
        ) : (
          <span className="tabular-nums">
            {finding.cvss_score.toFixed(1)}
            {rating ? ` · ${tStatus(`severity.${rating}`)}` : ""}
          </span>
        )}
        {finding.inherited ? null : (
          <EditValue
            label={t("cvss.edit")}
            initial={finding.cvss ?? ""}
            placeholder="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
            hint={
              <>
                {t("cvss.hint")}{" "}
                <a
                  href="https://www.first.org/cvss/calculator/3.1"
                  target="_blank"
                  rel="noreferrer"
                  className="underline underline-offset-2"
                >
                  {t("cvss.calculator")}
                </a>
              </>
            }
            valid={(value) => value.trim() !== ""}
            reset={finding.cvss ? t("cvss.clear") : undefined}
            save={(value) => api.setFindingCVSS(id, value)}
            onSaved={onChanged}
          />
        )}
      </div>
      {finding.cvss ? (
        <code className="font-mono text-[11px] text-muted-foreground [overflow-wrap:anywhere]">{finding.cvss}</code>
      ) : null}
      {rating && rating !== finding.severity ? (
        <span className="text-amber-700 text-xs dark:text-amber-300">
          {t("cvss.differs", { severity: tStatus(`severity.${finding.severity}`) })}
        </span>
      ) : null}
    </>
  );
}

function ChangeLine({ change }: { change: FindingChange }) {
  const t = useTranslations("findings.history");
  const show = (value: string) => {
    if (change.field === "status" && value) return <StatusBadge domain="finding" value={value} />;
    if (change.field === "severity" && value) return <StatusBadge domain="severity" value={value} />;
    if (!value) return <span className="text-muted-foreground">{t("nothing")}</span>;
    if (change.field === "due") return <span className="tabular-nums">{dayOf(value)}</span>;
    return <code className="font-mono text-[11px] [overflow-wrap:anywhere]">{value}</code>;
  };
  return (
    <li className="flex flex-col gap-1 py-2.5 text-sm">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="text-muted-foreground text-xs">{t(`field.${change.field}`)}</span>
        {show(change.before)}
        <span aria-hidden>→</span>
        <span className="sr-only">{t("to")}</span>
        {show(change.after)}
      </div>
      {change.reason ? <p className="whitespace-pre-line text-sm [overflow-wrap:anywhere]">{change.reason}</p> : null}
      <p className="text-muted-foreground text-xs tabular-nums">
        {new Date(change.at).toLocaleString("ko-KR")} · {t(`actor.${change.actor}`)}
      </p>
    </li>
  );
}

// version changes with the finding, so a change made on this screen shows at once.
export function FindingHistory({ findingId, version }: { findingId: string; version: string }) {
  const t = useTranslations("findings.history");
  const [changes, setChanges] = React.useState<FindingChange[] | null>(null);
  const [error, setError] = React.useState("");

  // biome-ignore lint/correctness/useExhaustiveDependencies: version says that there may be a new line.
  React.useEffect(() => {
    let alive = true;
    api.findingChanges(findingId).then(
      (next) => {
        if (!alive) return;
        setChanges(next);
        setError("");
      },
      (e: Error) => {
        if (alive) setError(e.message);
      },
    );
    return () => {
      alive = false;
    };
  }, [findingId, version]);

  let body = <p className="text-muted-foreground text-sm">{t("loading")}</p>;
  if (error) body = <p className="text-destructive text-sm">{t("failed", { error })}</p>;
  else if (changes?.length === 0) body = <p className="text-muted-foreground text-sm">{t("empty")}</p>;
  else if (changes)
    body = (
      <ol className="max-h-96 divide-y overflow-y-auto">
        {changes.map((change) => (
          <ChangeLine key={change.id} change={change} />
        ))}
      </ol>
    );
  return (
    <Card data-testid="finding-history">
      <CardHeader>
        <CardTitle className="text-sm">{t("title")}</CardTitle>
      </CardHeader>
      <CardContent>{body}</CardContent>
    </Card>
  );
}
