"use client";

import * as React from "react";

import Link from "next/link";

import { ChevronRightIcon, CopyIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { api } from "@/lib/api";
import type { DuplicateGroup } from "@/lib/types";
import { cn } from "@/lib/utils";

// Findings of one task that look like the same vulnerability. The server only suggests;
// the person picks the one to keep, or says that they are different.
export function DuplicateCandidates({
  taskId,
  refreshKey,
  onChanged,
}: {
  taskId?: string;
  /** Changes when the findings changed elsewhere on the page. */
  refreshKey?: unknown;
  onChanged: () => void;
}) {
  const t = useTranslations("duplicates");
  const [groups, setGroups] = React.useState<DuplicateGroup[]>([]);
  const [open, setOpen] = React.useState(false);
  const [keep, setKeep] = React.useState<Record<string, string>>({});
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      setGroups(await api.findingDuplicates(taskId));
    } catch {
      // A suggestion that cannot be read is no reason to disturb the list below it.
    }
  }, [taskId]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refreshKey only says when to read again
  React.useEffect(() => {
    void load();
  }, [load, refreshKey]);

  if (groups.length === 0) return null;

  const act = async (change: () => Promise<unknown>, done: string) => {
    setBusy(true);
    try {
      await change();
      toast.success(done);
    } catch (error) {
      toast.error(t("failed", { error: (error as Error).message }));
    } finally {
      await load();
      onChanged();
      setBusy(false);
    }
  };

  return (
    <Card className="gap-0 py-0">
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((current) => !current)}
        className="flex w-full items-center gap-2 px-4 py-3 text-left text-sm hover:bg-accent/40"
      >
        <ChevronRightIcon
          className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
        />
        <CopyIcon className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        <span className="font-medium">
          {t("title", {
            groups: groups.length,
            findings: groups.reduce((sum, group) => sum + group.findings.length, 0),
          })}
        </span>
        <span className="hidden truncate text-xs text-muted-foreground md:inline">{t("hint")}</span>
      </button>
      {open && (
        <CardContent className="divide-y border-t px-0">
          {groups.map((group) => {
            const ids = group.findings.map((finding) => String(finding.id));
            const key = ids.join("-");
            const kept = keep[key] ?? String(group.keep_id);
            const others = ids.filter((id) => id !== kept);
            return (
              <section key={key} className="flex flex-col gap-3 px-4 py-3" aria-label={t("groupAria", { id: kept })}>
                <div className="text-xs text-muted-foreground">
                  {t("task", { id: group.task_id })} ·{" "}
                  {group.path ? <code className="font-mono">{group.path}</code> : t("wholeSite")}
                </div>
                <RadioGroup
                  value={kept}
                  onValueChange={(id) => setKeep((current) => ({ ...current, [key]: id }))}
                  className="gap-2"
                >
                  {group.findings.map((finding) => (
                    <div key={finding.id} className="flex min-w-0 items-center gap-2 text-sm">
                      <RadioGroupItem id={`keep-${finding.id}`} value={String(finding.id)} />
                      <Label
                        htmlFor={`keep-${finding.id}`}
                        className="flex min-w-0 flex-1 items-center gap-2 font-normal"
                      >
                        <StatusBadge domain="severity" value={finding.severity} dot />
                        <span className="shrink-0 text-muted-foreground tabular-nums">#{finding.id}</span>
                        <span className={cn("truncate", String(finding.id) === kept && "font-medium")}>
                          {finding.name}
                        </span>
                      </Label>
                      <Link
                        href={`/function/findings/detail?id=${finding.id}`}
                        className="shrink-0 text-xs text-muted-foreground hover:text-primary"
                      >
                        {t("detail")}
                      </Link>
                    </div>
                  ))}
                </RadioGroup>
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() =>
                      act(
                        async () => {
                          for (const id of others) await api.setFindingStatus(id, "duplicate");
                        },
                        t("marked", { count: others.length, id: kept }),
                      )
                    }
                  >
                    {t("keepOne", { id: kept, count: others.length })}
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => act(() => api.markFindingsDistinct(ids), t("markedDistinct"))}
                  >
                    {t("distinct")}
                  </Button>
                </div>
              </section>
            );
          })}
        </CardContent>
      )}
    </Card>
  );
}
