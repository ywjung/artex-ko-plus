"use client";

import * as React from "react";

import { SquareIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { ActiveFindingRetest } from "@/lib/types";

// The retests under way in this app, whichever view or filter the list has.
export function RetestProgress({
  active,
  onStopped,
}: {
  active: ActiveFindingRetest[];
  onStopped: () => Promise<unknown>;
}) {
  const t = useTranslations("retest.progress");
  const [stopping, setStopping] = React.useState(false);
  if (active.length === 0) return null;
  const waiting = active.filter((retest) => retest.status === "pending");
  const running = active.filter((retest) => retest.status === "running");

  async function stopAll() {
    setStopping(true);
    try {
      // The waiting ones first, so that none takes the place of a stopped one.
      for (const retest of [...waiting, ...running]) await api.stopConversation(retest.conversation_id);
      toast.success(t("stopped", { count: active.length }));
    } catch (error) {
      toast.error(t("stopFailed", { error: (error as Error).message }));
    } finally {
      await onStopped();
      setStopping(false);
    }
  }

  return (
    <Card className="flex-row flex-wrap items-center gap-3 px-4 py-3 text-sm" role="status">
      <Spinner aria-hidden="true" />
      <span className="font-medium">{t("title", { running: running.length, waiting: waiting.length })}</span>
      <span className="text-xs text-muted-foreground">{t("hint")}</span>
      <Button size="sm" variant="outline" className="ml-auto" disabled={stopping} onClick={() => void stopAll()}>
        <SquareIcon data-icon="inline-start" />
        {t("stopAll")}
      </Button>
    </Card>
  );
}
