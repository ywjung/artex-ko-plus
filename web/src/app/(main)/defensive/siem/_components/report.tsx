"use client";

import * as React from "react";

import { DownloadIcon, FileTextIcon, PrinterIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { HelpLink } from "@/components/help-link";
import { Button } from "@/components/ui/button";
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
import { Spinner } from "@/components/ui/spinner";
import { downloadSecurityJSON } from "@/lib/security-api";
import { type SiemRange, type SiemReportFormat, siemApi } from "@/lib/siem-api";
import { dayOf, reportPeriod, reportRange, SIEM_REPORT_RANGES, type SiemReportRange } from "@/lib/siem-report";

import { errorText } from "./parts";

// The period report (server/siem_report.go): one document of what this screen
// shows for a period, as Markdown or through the browser's print dialog, which
// also saves it as PDF.

const FRAME_ID = "siem-report-print";

// printPage prints a page of its own from a hidden frame. The page holds
// logged values, so the frame runs no script; it stays until the next report,
// as the print dialog may still be reading it.
function printPage(html: string, title: string) {
  document.getElementById(FRAME_ID)?.remove();
  const frame = document.createElement("iframe");
  frame.id = FRAME_ID;
  frame.title = title;
  frame.setAttribute("sandbox", "allow-same-origin allow-modals");
  frame.setAttribute("aria-hidden", "true");
  frame.tabIndex = -1;
  Object.assign(frame.style, { position: "fixed", right: "0", bottom: "0", width: "0", height: "0", border: "0" });
  frame.addEventListener("load", () => {
    frame.contentWindow?.focus();
    frame.contentWindow?.print();
  });
  frame.srcdoc = html;
  document.body.append(frame);
}

export function ReportButton({ sourceId, range, index }: { sourceId: string; range: SiemRange; index: string }) {
  const t = useTranslations("siem.report");
  const [open, setOpen] = React.useState(false);
  const [span, setSpan] = React.useState<SiemReportRange>("7d");
  const [day, setDay] = React.useState("");
  const [making, setMaking] = React.useState<SiemReportFormat | null>(null);
  const id = React.useId();
  const today = dayOf(new Date());
  const period = reportPeriod(span, day, new Date());

  React.useEffect(() => () => document.getElementById(FRAME_ID)?.remove(), []);

  const make = async (format: SiemReportFormat) => {
    setMaking(format);
    try {
      const blob = await siemApi.report(sourceId, span, index, format, period.until);
      if (format === "html") printPage(await blob.text(), t("title"));
      else {
        downloadSecurityJSON(blob, `siem-report-${period.last ?? today}-${span}.md`);
        toast.success(t("done"));
      }
      setOpen(false);
    } catch (e) {
      toast.error(errorText(e));
    } finally {
      setMaking(null);
    }
  };

  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        if (next) {
          setSpan(reportRange(range));
          setDay(today);
        }
        setOpen(next);
      }}
    >
      <PopoverTrigger asChild>
        <Button variant="outline" size="sm" className="mb-px" disabled={!sourceId} title={t("buttonTitle")}>
          <FileTextIcon className="size-4" />
          {t("button")}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="flex w-80 flex-col gap-3">
        <PopoverHeader>
          <PopoverTitle className="flex items-center gap-2 text-sm">
            {t("title")}
            <HelpLink doc="opensearch-siem" section="기간-보고서" />
          </PopoverTitle>
          <PopoverDescription className="text-xs">{t("description")}</PopoverDescription>
        </PopoverHeader>
        <div className="grid grid-cols-2 gap-2 text-xs">
          <label htmlFor={`${id}-range`} className="flex flex-col gap-1">
            {t("range")}
            <NativeSelect
              id={`${id}-range`}
              size="sm"
              value={span}
              onChange={(e) => setSpan(e.target.value as SiemReportRange)}
            >
              {SIEM_REPORT_RANGES.map((r) => (
                <NativeSelectOption key={r} value={r}>
                  {t(`ranges.${r}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </label>
          <label htmlFor={`${id}-day`} className="flex flex-col gap-1">
            {t("day")}
            <Input
              id={`${id}-day`}
              type="date"
              className="h-7 text-xs md:text-xs"
              value={day}
              max={today}
              onChange={(e) => setDay(e.target.value)}
            />
          </label>
        </div>
        <p className="text-muted-foreground text-xs" aria-live="polite">
          {period.first && period.last
            ? t("whole", { first: period.first, last: period.last })
            : t("untilNow", { range: t(`ranges.${span}`) })}
          {index ? ` · ${index}` : null}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" className="text-xs" disabled={making !== null} onClick={() => make("html")}>
            {making === "html" ? <Spinner /> : <PrinterIcon />}
            {t("print")}
          </Button>
          <Button size="sm" variant="outline" className="text-xs" disabled={making !== null} onClick={() => make("md")}>
            {making === "md" ? <Spinner /> : <DownloadIcon />}
            {t("markdown")}
          </Button>
        </div>
      </PopoverContent>
    </Popover>
  );
}
