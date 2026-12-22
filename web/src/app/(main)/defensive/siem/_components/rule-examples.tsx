"use client";

import * as React from "react";

import { CopyIcon, FileCheck2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { HelpLink } from "@/components/help-link";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Spinner } from "@/components/ui/spinner";
import { type SiemRange, type SiemRuleExamples, siemApi } from "@/lib/siem-api";
import { negativeSnippet, ruleEventLabel } from "@/lib/siem-rule-example";
import { copyText } from "@/lib/utils";

import { errorText } from "./parts";

// The requests of a rule's false positives, as the "must not match" examples
// its check reads (server/siem_triage.go, siemRuleExamples). The analyst picks
// and copies them; nothing is written.
export function RuleExamplesButton({
  sourceId,
  range,
  index,
  rule,
}: {
  sourceId: string;
  range: SiemRange;
  index: string;
  rule: string;
}) {
  const t = useTranslations("siem.detection.examples");
  const [open, setOpen] = React.useState(false);
  const [found, setFound] = React.useState<SiemRuleExamples | null>(null);
  const [error, setError] = React.useState("");
  const [left, setLeft] = React.useState<ReadonlySet<number>>(new Set()); // the examples left out
  const id = React.useId();

  React.useEffect(() => {
    if (!open) return;
    let current = true;
    setFound(null);
    setError("");
    setLeft(new Set());
    siemApi.ruleExamples(sourceId, range, index, rule).then(
      (result) => current && setFound(result),
      (e) => current && setError(errorText(e)),
    );
    return () => {
      current = false;
    };
  }, [open, sourceId, range, index, rule]);

  const snippet = negativeSnippet((found?.examples ?? []).filter((_, i) => !left.has(i)).map((e) => e.event));
  const toggle = (i: number) => {
    const next = new Set(left);
    if (!next.delete(i)) next.add(i);
    setLeft(next);
  };
  const copy = async () => {
    if (await copyText(snippet)) toast.success(t("copied"));
    else toast.error(t("copyFailed"));
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button
          variant="ghost"
          size="icon"
          className="size-7 shrink-0"
          title={t("buttonTitle")}
          aria-label={t("button")}
        >
          <FileCheck2Icon />
        </Button>
      </DialogTrigger>
      <DialogContent className="max-h-[85vh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            {t("title")}
            <HelpLink doc="opensearch-siem" section="오탐을-규칙-검사에-넣기" />
          </DialogTitle>
          <DialogDescription className="break-words">{t("description", { rule })}</DialogDescription>
        </DialogHeader>
        {error ? (
          <p role="alert" className="text-destructive text-xs">
            {error}
          </p>
        ) : null}
        {!found && !error ? <Spinner /> : null}
        {found?.warnings.map((w) => (
          <p key={w} className="text-amber-700 text-xs dark:text-amber-300">
            {w}
          </p>
        ))}
        {found && found.examples.length === 0 ? <p className="text-muted-foreground text-xs">{t("none")}</p> : null}
        {found?.examples.length ? (
          <>
            <p className="text-muted-foreground text-xs">
              {t(found.distinct > found.examples.length ? "countCut" : "count", {
                sources: found.sources.toLocaleString(),
                requests: found.requests.toLocaleString(),
                distinct: found.distinct.toLocaleString(),
                shown: found.examples.length.toLocaleString(),
              })}
            </p>
            <ul className="max-h-56 space-y-1 overflow-y-auto text-xs">
              {found.examples.map((e, i) => (
                <li key={JSON.stringify(e.event)} className="flex items-start gap-2">
                  <Checkbox
                    id={`${id}-${i}`}
                    className="mt-0.5"
                    checked={!left.has(i)}
                    onCheckedChange={() => toggle(i)}
                  />
                  <label htmlFor={`${id}-${i}`} className="min-w-0 flex-1">
                    <span className="block break-all font-mono">{ruleEventLabel(e.event)}</span>
                    <span className="block break-all text-[11px] text-muted-foreground">
                      {[e.event.status, t("times", { n: e.count.toLocaleString() }), e.event.user_agent]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                  </label>
                </li>
              ))}
            </ul>
            <pre className="max-h-48 overflow-auto rounded-md bg-muted p-2 text-[11px]">
              {snippet || t("nonePicked")}
            </pre>
            <ol className="list-decimal space-y-1 pl-4 text-muted-foreground text-xs">
              <li>{t("steps.privacy")}</li>
              <li>{t("steps.paste")}</li>
              <li>{t("steps.check")}</li>
            </ol>
            <DialogFooter>
              <Button size="sm" disabled={!snippet} onClick={copy}>
                <CopyIcon />
                {t("copy")}
              </Button>
            </DialogFooter>
          </>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}
