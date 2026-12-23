"use client";

import * as React from "react";

import { RotateCcwIcon } from "lucide-react";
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
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { FindingRetest } from "@/lib/types";

// 仅在打开时挂载，关闭后清空说明；单条与批量共用提交锁及错误处理，启动后留在当前页。
function RetestDialog({
  title,
  lead,
  start,
  onClose,
}: {
  title: string;
  lead?: string;
  start: (notes: string) => Promise<void>;
  onClose: () => void;
}) {
  const t = useTranslations("retest.dialog");
  const notesId = React.useId();
  const [notes, setNotes] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const submitLock = React.useRef(false);

  async function submit() {
    if (submitLock.current) return;
    submitLock.current = true;
    setSubmitting(true);
    try {
      await start(notes.trim());
      onClose();
    } catch (e) {
      toast.error(t("startFailed", { message: (e as Error).message }));
    } finally {
      submitLock.current = false;
      setSubmitting(false);
    }
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !submitLock.current && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription className="break-words">
            {lead ? <span className="mb-2 block">{lead}</span> : null}
            {t("desc")}
          </DialogDescription>
        </DialogHeader>
        <FieldGroup>
          <Field data-disabled={submitting}>
            <FieldLabel htmlFor={notesId}>{t("notesLabel")}</FieldLabel>
            <Textarea
              id={notesId}
              value={notes}
              maxLength={4000}
              rows={4}
              disabled={submitting}
              onChange={(e) => setNotes(e.target.value)}
              placeholder={t("notesPlaceholder")}
            />
            <FieldDescription>{t("notesDesc")}</FieldDescription>
          </Field>
        </FieldGroup>
        <DialogFooter>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button disabled={submitting} onClick={() => void submit()}>
            {submitting ? <Spinner data-icon="inline-start" /> : <RotateCcwIcon data-icon="inline-start" />}
            {submitting ? t("submitting") : t("submit")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function FindingRetestDialog({
  findingId,
  findingName,
  onClose,
  onStarted,
}: {
  findingId: string;
  findingName?: string;
  onClose: () => void;
  onStarted?: (retest: FindingRetest) => void;
}) {
  const t = useTranslations("retest.dialog");
  return (
    <RetestDialog
      title={t("title", { id: findingId })}
      lead={findingName}
      onClose={onClose}
      start={async (notes) => {
        const result = await api.startFindingRetest(findingId, notes);
        onStarted?.(result.retest);
        toast.success(result.created ? t("startedNew") : t("alreadyRunning"));
      }}
    />
  );
}

/** Retests several findings, one after another. */
export function FindingRetestBatchDialog({
  findingIds,
  onClose,
  onStarted,
}: {
  findingIds: string[];
  onClose: () => void;
  onStarted: () => void;
}) {
  const t = useTranslations("retest.dialog");
  return (
    <RetestDialog
      title={t("batchTitle", { count: findingIds.length })}
      lead={t("batchLead")}
      onClose={onClose}
      start={async (notes) => {
        const result = await api.startFindingRetests(findingIds, notes);
        onStarted();
        const skipped = result.already_running + result.missing;
        toast.success(
          skipped > 0
            ? t("batchStartedSome", { count: result.started, skipped })
            : t("batchStarted", { count: result.started }),
        );
      }}
    />
  );
}
