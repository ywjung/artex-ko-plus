"use client";

import * as React from "react";

import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { dayAfter, endOfDay } from "@/lib/finding-triage";

const ENDS = ["30", "90", "180", "date", "none"] as const;

export interface RiskDecision {
  reason: string;
  accepted_until?: string;
}

// Asks why a finding's risk is accepted and until when. Mounted only while it is open;
// it stays open, with what was written, when the decision could not be kept.
export function AcceptRiskDialog({
  name,
  onAccept,
  onClose,
}: {
  name: string;
  onAccept: (decision: RiskDecision) => Promise<unknown>;
  onClose: () => void;
}) {
  const t = useTranslations("findings.accept");
  const id = React.useId();
  const [reason, setReason] = React.useState("");
  const [end, setEnd] = React.useState<(typeof ENDS)[number]>("90");
  const [day, setDay] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  let until = day;
  if (end === "none") until = "";
  else if (end !== "date") until = dayAfter(Number(end));
  const ready = reason.trim() !== "" && (end === "none" || endOfDay(until) !== undefined);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    try {
      await onAccept({ reason: reason.trim(), accepted_until: endOfDay(until) });
      onClose();
    } catch (e) {
      toast.error(t("failed", { error: (e as Error).message }));
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent>
        <form onSubmit={submit} className="contents">
          <DialogHeader>
            <DialogTitle>{t("title")}</DialogTitle>
            <DialogDescription className="break-words">{t("description", { name })}</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor={`${id}-reason`}>{t("reason")}</FieldLabel>
              <Textarea
                id={`${id}-reason`}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder={t("reasonPlaceholder")}
                maxLength={2000}
                rows={4}
                required
                disabled={busy}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor={`${id}-end`}>{t("until")}</FieldLabel>
              <div className="flex flex-wrap gap-2">
                <NativeSelect
                  id={`${id}-end`}
                  value={end}
                  onChange={(e) => setEnd(e.target.value as typeof end)}
                  disabled={busy}
                >
                  {ENDS.map((value) => (
                    <NativeSelectOption key={value} value={value}>
                      {value === "date" || value === "none" ? t(value) : t("days", { n: value })}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                {end === "date" ? (
                  <Input
                    type="date"
                    className="w-auto"
                    aria-label={t("date")}
                    min={dayAfter(0)}
                    value={day}
                    onChange={(e) => setDay(e.target.value)}
                    disabled={busy}
                    required
                  />
                ) : null}
              </div>
              <FieldDescription>{until ? t("reopens", { day: until }) : t("neverReopens")}</FieldDescription>
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={busy}>
              {t("cancel")}
            </Button>
            <Button type="submit" disabled={!ready || busy}>
              {busy ? <Spinner data-icon="inline-start" /> : null}
              {t("submit")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
