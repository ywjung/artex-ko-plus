"use client";

import * as React from "react";

import Link from "next/link";

import { PlayIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { purpleApi } from "@/lib/purple-api";
import { readyForVerification, type SecuritySource, securityApi } from "@/lib/security-api";

/** Verifies several findings against one log connection, one after another. */
export function FindingDefenseBatchDialog({
  findingIds,
  onClose,
  onStarted,
}: {
  findingIds: string[];
  onClose: () => void;
  onStarted: () => void;
}) {
  const t = useTranslations("purple.batch");
  const te = useTranslations("purple.execution");
  const sourceField = React.useId();
  const [sources, setSources] = React.useState<SecuritySource[] | null>(null);
  const [sourceId, setSourceId] = React.useState("");
  const [error, setError] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    securityApi
      .sources()
      .then((result) => {
        if (!alive) return;
        const ready = (result.sources ?? []).filter(readyForVerification);
        setSources(ready);
        setSourceId(ready[0]?.id ?? "");
      })
      .catch((e: Error) => {
        if (alive) setError(e.message);
      });
    return () => {
      alive = false;
    };
  }, []);

  const start = async () => {
    setSubmitting(true);
    setError("");
    try {
      const result = await purpleApi.startExecutions(findingIds, sourceId);
      const skipped = result.skipped + result.missing;
      toast.success(
        skipped > 0 ? t("startedSome", { count: result.started, skipped }) : t("started", { count: result.started }),
      );
      onStarted();
      onClose();
    } catch (e) {
      setError((e as Error).message);
      setSubmitting(false);
    }
  };

  return (
    <Dialog open onOpenChange={(open) => !open && !submitting && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("title", { count: findingIds.length })}</DialogTitle>
          <DialogDescription>{t("description")}</DialogDescription>
        </DialogHeader>
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        ) : null}
        {!sources && !error ? <Skeleton className="h-9" /> : null}
        {sources && !sources.length ? (
          <p className="text-sm">
            {te("noSources")}{" "}
            <Link className="underline" href="/function/purple/sources">
              {te("manageSources")}
            </Link>
          </p>
        ) : null}
        {sources?.length ? (
          <div className="flex flex-col gap-2">
            <Label htmlFor={sourceField}>{te("source")}</Label>
            <NativeSelect
              id={sourceField}
              className="w-full"
              value={sourceId}
              disabled={submitting}
              onChange={(event) => setSourceId(event.target.value)}
            >
              {sources.map((source) => (
                <NativeSelectOption key={source.id} value={source.id}>
                  {source.name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
        ) : null}
        <ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
          <li>{t("noteOrder")}</li>
          <li>{t("notePlan")}</li>
          <li>{t("noteLogs")}</li>
        </ul>
        <DialogFooter>
          <Button variant="outline" disabled={submitting} onClick={onClose}>
            {t("cancel")}
          </Button>
          <Button disabled={submitting || !sourceId} onClick={() => void start()}>
            {submitting ? <Spinner /> : <PlayIcon />}
            {t("start")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
