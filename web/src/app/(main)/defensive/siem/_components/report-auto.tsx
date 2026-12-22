"use client";

import * as React from "react";

import { format } from "date-fns";
import { DownloadIcon, PrinterIcon, Trash2Icon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { type SiemKeptReport, type SiemReportFormat, type SiemReports, siemApi } from "@/lib/siem-api";
import { keptPeriod, nextReport } from "@/lib/siem-report";
import { cn } from "@/lib/utils";

import { errorText } from "./parts";

// The reports made on their own (server/siem_report_auto.go): whether each
// kind is made, and those kept so far.
export function AutoReports({
  sourceId,
  reports,
  error,
  shown,
  onChange,
  onDocument,
}: {
  sourceId: string;
  reports: SiemReports | null;
  error: string;
  shown?: number;
  onChange: () => void;
  onDocument: (blob: Blob, format: SiemReportFormat, name: string) => Promise<void>;
}) {
  const t = useTranslations("siem.report");
  const [saving, setSaving] = React.useState(false);
  // The report whose document is being read, or which is about to be deleted.
  const [busy, setBusy] = React.useState<number | null>(null);
  const [deleting, setDeleting] = React.useState<number | null>(null);

  const run = async (work: () => Promise<unknown>) => {
    try {
      await work();
      onChange();
    } catch (e) {
      toast.error(errorText(e));
    }
  };
  const schedule = async (weekly: boolean, monthly: boolean) => {
    setSaving(true);
    await run(() => siemApi.scheduleReports(sourceId, weekly, monthly));
    setSaving(false);
  };
  const read = async (report: SiemKeptReport, as: SiemReportFormat) => {
    setBusy(report.id);
    await run(async () =>
      onDocument(
        await siemApi.openReport(sourceId, report.id, as),
        as,
        `${keptPeriod(report).last}-${report.kind === "weekly" ? "7d" : "month"}`,
      ),
    );
    setBusy(null);
  };
  const remove = async (report: SiemKeptReport) => {
    setBusy(report.id);
    await run(() => siemApi.deleteReport(sourceId, report.id));
    setBusy(null);
    setDeleting(null);
  };

  const next = reports ? nextReport(reports.schedule, Date.now()) : undefined;
  return (
    <section className="flex flex-col gap-2 border-t pt-3 text-xs" aria-label={t("auto.title")}>
      <h3 className="font-medium">{t("auto.title")}</h3>
      {error ? (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      ) : null}
      {reports ? (
        <>
          <p className="text-muted-foreground">{t("auto.description")}</p>
          <div className="flex flex-col gap-1.5">
            {(["weekly", "monthly"] as const).map((kind) => (
              // biome-ignore lint/a11y/noLabelWithoutControl: the switch inside is the control
              <label key={kind} className="flex items-center gap-2">
                <Switch
                  size="sm"
                  checked={reports.schedule[kind]}
                  disabled={saving}
                  onCheckedChange={(on) =>
                    schedule(
                      kind === "weekly" ? on : reports.schedule.weekly,
                      kind === "monthly" ? on : reports.schedule.monthly,
                    )
                  }
                />
                {t(`auto.make.${kind}`)}
              </label>
            ))}
          </div>
          {reports.schedule.error ? (
            <p role="alert" className="text-destructive">
              {t("auto.failed", { error: reports.schedule.error })}
            </p>
          ) : next ? (
            <p className="flex items-center gap-1.5 text-muted-foreground" aria-live="polite">
              {next === "now" ? <Spinner className="size-3" /> : null}
              {next === "now" ? t("auto.making") : t("auto.next", { time: format(next, "yyyy-MM-dd HH:mm") })}
            </p>
          ) : null}
          {reports.reports.length > 0 ? (
            <ul className="max-h-56 divide-y overflow-y-auto rounded-md border" aria-label={t("auto.kept")}>
              {reports.reports.map((r) => {
                const period = keptPeriod(r);
                const name = t(`auto.name.${r.kind}`, period);
                return (
                  <li key={r.id} className={cn("flex items-center gap-1 py-1 pr-1 pl-2", r.id === shown && "bg-muted")}>
                    {deleting === r.id ? (
                      <>
                        <span className="min-w-0 flex-1">{t("auto.confirm")}</span>
                        <Button
                          size="xs"
                          variant="destructive"
                          disabled={busy === r.id}
                          onClick={() => remove(r)}
                          aria-label={t("auto.deleteOf", { name })}
                        >
                          {t("auto.delete")}
                        </Button>
                        <Button size="xs" variant="ghost" onClick={() => setDeleting(null)}>
                          {t("auto.cancel")}
                        </Button>
                      </>
                    ) : (
                      <>
                        <span className="flex min-w-0 flex-1 flex-wrap items-center gap-x-1.5 tabular-nums">
                          {name}
                          {r.opened_at ? null : <Badge className="px-1.5 text-[10px]">{t("auto.new")}</Badge>}
                        </span>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          disabled={busy !== null}
                          onClick={() => read(r, "html")}
                          title={t("print")}
                          aria-label={t("auto.printOf", { name })}
                        >
                          {busy === r.id ? <Spinner /> : <PrinterIcon />}
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          disabled={busy !== null}
                          onClick={() => read(r, "md")}
                          title={t("markdown")}
                          aria-label={t("auto.markdownOf", { name })}
                        >
                          <DownloadIcon />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          disabled={busy !== null}
                          onClick={() => setDeleting(r.id)}
                          title={t("auto.delete")}
                          aria-label={t("auto.deleteOf", { name })}
                        >
                          <Trash2Icon />
                        </Button>
                      </>
                    )}
                  </li>
                );
              })}
            </ul>
          ) : null}
        </>
      ) : null}
    </section>
  );
}
