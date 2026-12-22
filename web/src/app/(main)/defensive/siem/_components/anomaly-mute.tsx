"use client";

import * as React from "react";

import { format } from "date-fns";
import { BellOffIcon, ChevronRightIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import {
  SIEM_MUTE_DAYS,
  SIEM_MUTE_KINDS,
  type SiemAnomaly,
  type SiemAnomalyMute,
  type SiemAnomalyMuteRequest,
  type SiemMuteKind,
} from "@/lib/siem-api";

// Muting an anomaly: it is not notified until the rule ends, and the panel
// lists it under the rules instead. A detection rule is muted the same way,
// by its name: still counted, only not notified (see
// server/siem_anomaly_mutes.go).

const REASON_MAX = 200;

export function untilLabel(until: string) {
  return format(new Date(until), "yyyy-MM-dd HH:mm");
}

export function canMute(a: SiemAnomaly) {
  return Boolean(a.subject) && (SIEM_MUTE_KINDS as readonly string[]).includes(a.kind);
}

export function MuteButton({
  kind,
  subject,
  title,
  description,
  onMute,
}: {
  kind: SiemMuteKind;
  subject: string;
  title: string; // the form's heading
  description: string; // what is muted, and what muting it does
  onMute: (request: SiemAnomalyMuteRequest) => Promise<void>;
}) {
  const t = useTranslations("siem.anomaly");
  const [open, setOpen] = React.useState(false);
  const [days, setDays] = React.useState<SiemAnomalyMuteRequest["days"]>(7);
  const [reason, setReason] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const id = React.useId();
  const save = (event: React.FormEvent) => {
    event.preventDefault();
    setSaving(true);
    onMute({ kind, subject, days, reason })
      .then(() => {
        setOpen(false);
        setReason("");
      })
      .catch(() => undefined) // the caller reports it
      .finally(() => setSaving(false));
  };
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="sm" className="-my-1 h-7 shrink-0 text-xs" title={t("mute.buttonTitle")}>
          <BellOffIcon />
          {t("mute.button")}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80">
        <form className="flex flex-col gap-2.5" onSubmit={save}>
          <PopoverHeader>
            <PopoverTitle className="text-sm">{title}</PopoverTitle>
            <PopoverDescription className="break-words text-xs">{description}</PopoverDescription>
          </PopoverHeader>
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor={`${id}-days`}>{t("mute.days")}</label>
            <NativeSelect
              id={`${id}-days`}
              size="sm"
              value={String(days)}
              onChange={(e) => setDays(Number(e.target.value) as SiemAnomalyMuteRequest["days"])}
            >
              {SIEM_MUTE_DAYS.map((d) => (
                <NativeSelectOption key={d} value={String(d)}>
                  {t("mute.dayOption", { days: d })}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor={`${id}-reason`}>{t("mute.reason")}</label>
            <Input
              id={`${id}-reason`}
              className="h-7 text-xs"
              value={reason}
              maxLength={REASON_MAX}
              placeholder={t("mute.reasonPlaceholder")}
              onChange={(e) => setReason(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={() => setOpen(false)}>
              {t("mute.cancel")}
            </Button>
            <Button type="submit" size="sm" disabled={saving}>
              {t("mute.save")}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  );
}

// The rules in force, each with what it silences in this view.
export function MuteRules({
  mutes,
  label,
  hit,
  matched,
  hint,
  noMatch,
  onUnmute,
}: {
  mutes: SiemAnomalyMute[];
  label: (m: SiemAnomalyMute) => string; // what a rule silences
  hit: (m: SiemAnomalyMute) => string | undefined; // what it silences in this view, if anything
  matched: string; // how much of this view the rules silence
  hint: string;
  noMatch: string;
  onUnmute: (mute: SiemAnomalyMute) => Promise<void>;
}) {
  const t = useTranslations("siem.anomaly");
  const [busy, setBusy] = React.useState<number | null>(null);
  if (mutes.length === 0) return null;
  return (
    <Collapsible className="rounded-md border border-dashed px-2.5 py-1.5 text-xs">
      <CollapsibleTrigger className="group flex w-full items-center gap-1 text-left text-muted-foreground hover:text-foreground">
        <ChevronRightIcon className="size-3.5 transition-transform group-data-[state=open]:rotate-90" />
        <BellOffIcon className="size-3.5" />
        {t("mute.rules", { n: mutes.length })}
        <span className="ml-1">· {matched}</span>
      </CollapsibleTrigger>
      <CollapsibleContent>
        <p className="mt-1.5 text-muted-foreground">{hint}</p>
        <ul className="mt-1.5 divide-y">
          {mutes.map((m) => {
            const silenced = hit(m);
            return (
              <li key={m.id} className="flex items-start gap-2 py-1.5">
                <div className="min-w-0 flex-1">
                  <div className="break-words font-medium">{label(m)}</div>
                  <div className="text-muted-foreground">
                    {t("mute.until", { until: untilLabel(m.until) })}
                    {m.reason ? ` · ${m.reason}` : null}
                  </div>
                  <div className="break-words text-muted-foreground opacity-80">{silenced ?? noMatch}</div>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  className="-my-1 h-7 shrink-0 text-xs"
                  disabled={busy === m.id}
                  onClick={() => {
                    setBusy(m.id);
                    onUnmute(m)
                      .catch(() => undefined) // the caller reports it
                      .finally(() => setBusy(null));
                  }}
                >
                  {t("mute.unmute")}
                </Button>
              </li>
            );
          })}
        </ul>
      </CollapsibleContent>
    </Collapsible>
  );
}
