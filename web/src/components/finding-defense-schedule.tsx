"use client";

import * as React from "react";

import { CalendarSyncIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Spinner } from "@/components/ui/spinner";
import { type DefenseSchedule, purpleApi } from "@/lib/purple-api";
import { readyForVerification, type SecuritySource, securityApi } from "@/lib/security-api";

const INTERVALS = [7, 30, 90] as const;

// Verifies the finding again every so often, to notice a defense that got worse.
export function FindingDefenseSchedule({ findingId, saved }: { findingId: string; saved: DefenseSchedule | null }) {
  const t = useTranslations("purple.schedule");
  const id = React.useId();
  const [schedule, setSchedule] = React.useState(saved);
  const [sources, setSources] = React.useState<SecuritySource[] | null>(null);
  const [days, setDays] = React.useState(String(saved?.every_days ?? 0));
  const [sourceId, setSourceId] = React.useState(saved?.source_id ?? "");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  // What the server has now, when the panel reloaded it: a run may have moved the time on.
  React.useEffect(() => {
    setSchedule(saved);
    setDays(String(saved?.every_days ?? 0));
    if (saved) setSourceId(saved.source_id);
  }, [saved]);

  React.useEffect(() => {
    let alive = true;
    securityApi.sources().then(
      (result) => {
        if (!alive) return;
        const ready = (result.sources ?? []).filter(readyForVerification);
        setSources(ready);
        setSourceId((current) => current || ready[0]?.id || "");
      },
      (e: Error) => {
        if (alive) setError(e.message);
      },
    );
    return () => {
      alive = false;
    };
  }, []);

  const on = days !== "0";
  const usable = sources?.some((source) => source.id === sourceId) ?? false;
  const changed = days !== String(schedule?.every_days ?? 0) || (on && sourceId !== schedule?.source_id);

  async function save(event: React.FormEvent) {
    event.preventDefault();
    if (busy || !changed || (on && !usable)) return;
    setBusy(true);
    setError("");
    try {
      const next = (await purpleApi.setSchedule(findingId, Number(days), sourceId || "0")).schedule;
      setSchedule(next);
      toast.success(t(next ? "saved" : "stopped"));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card data-testid="defense-schedule">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <CalendarSyncIcon className="size-5 text-violet-500" />
          {t("title")}
        </CardTitle>
        <CardDescription>{t("description")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        <form onSubmit={save} className="flex flex-wrap items-end gap-3">
          <div className="flex flex-col gap-2">
            <Label htmlFor={`${id}-days`}>{t("every")}</Label>
            <NativeSelect id={`${id}-days`} value={days} disabled={busy} onChange={(e) => setDays(e.target.value)}>
              <NativeSelectOption value="0">{t("off")}</NativeSelectOption>
              {INTERVALS.map((n) => (
                <NativeSelectOption key={n} value={String(n)}>
                  {t("days", { n })}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          {on ? (
            <div className="flex flex-col gap-2">
              <Label htmlFor={`${id}-source`}>{t("source")}</Label>
              <NativeSelect
                id={`${id}-source`}
                value={usable ? sourceId : ""}
                disabled={busy || !sources?.length}
                onChange={(e) => setSourceId(e.target.value)}
              >
                {usable ? null : <NativeSelectOption value="">{t("noSource")}</NativeSelectOption>}
                {sources?.map((source) => (
                  <NativeSelectOption key={source.id} value={source.id}>
                    {source.name}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </div>
          ) : null}
          <Button type="submit" disabled={busy || !changed || (on && !usable)}>
            {busy ? <Spinner /> : null}
            {t("save")}
          </Button>
        </form>
        {schedule ? (
          <p className="text-sm tabular-nums">{t("next", { at: new Date(schedule.next_at).toLocaleString() })}</p>
        ) : null}
        {schedule?.note ? (
          <p className="text-amber-700 text-sm dark:text-amber-300">{t("failed", { reason: schedule.note })}</p>
        ) : null}
        <p className="text-muted-foreground text-xs">{t("cost")}</p>
      </CardContent>
    </Card>
  );
}
