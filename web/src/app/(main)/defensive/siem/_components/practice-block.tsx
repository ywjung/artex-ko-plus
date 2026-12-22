"use client";

import * as React from "react";

import { format } from "date-fns";
import { BanIcon, ScanSearchIcon, ShieldBanIcon, TriangleAlertIcon } from "lucide-react";
import { useTranslations } from "next-intl";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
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
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  SIEM_BLOCK_HOURS,
  type SiemPracticeBlock,
  type SiemPracticeBlockRequest,
  type SiemPracticeProxy,
} from "@/lib/siem-api";
import { type PracticeBlockStatus, practiceBlockStatus } from "@/lib/siem-block";
import { cn } from "@/lib/utils";

// Blocking a source address at the practice audit proxy. Nothing is blocked
// until an operator approves it here; the proxy then answers the address 403
// without forwarding, and the logs show whether it held
// (server/practice_block.go).

const REASON_MAX = 200;

function at(value: string) {
  return format(new Date(value), "yyyy-MM-dd HH:mm");
}

export function BlockButton({
  ip,
  gateway,
  onBlock,
}: {
  ip: string;
  gateway?: string; // the proxy's gateway: blocking it shuts this machine out too
  onBlock: (request: Omit<SiemPracticeBlockRequest, "source_id">) => Promise<void>;
}) {
  const t = useTranslations("siem.block");
  const [open, setOpen] = React.useState(false);
  const [hours, setHours] = React.useState<SiemPracticeBlockRequest["hours"]>(24);
  const [reason, setReason] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  const id = React.useId();
  const save = (event: React.FormEvent) => {
    event.preventDefault();
    setSaving(true);
    onBlock({ ip, hours, reason })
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
        <Button variant="ghost" size="sm" className="-my-1 h-7 shrink-0 text-xs" title={t("buttonTitle")}>
          <BanIcon />
          {t("button")}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80">
        <form className="flex flex-col gap-2.5" onSubmit={save}>
          <PopoverHeader>
            <PopoverTitle className="text-sm">{t("title")}</PopoverTitle>
            <PopoverDescription className="break-words text-xs">{t("description", { ip })}</PopoverDescription>
          </PopoverHeader>
          {gateway === ip ? (
            <p
              role="alert"
              className="flex gap-1.5 rounded-md border border-amber-500/50 bg-amber-500/10 p-2 text-amber-800 text-xs dark:text-amber-200"
            >
              <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
              {t("gateway")}
            </p>
          ) : null}
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor={`${id}-hours`}>{t("hours")}</label>
            <NativeSelect
              id={`${id}-hours`}
              size="sm"
              value={String(hours)}
              onChange={(e) => setHours(Number(e.target.value) as SiemPracticeBlockRequest["hours"])}
            >
              {SIEM_BLOCK_HOURS.map((h) => (
                <NativeSelectOption key={h} value={String(h)}>
                  {t(`hour.${h}`)}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </div>
          <div className="flex flex-col gap-1 text-xs">
            <label htmlFor={`${id}-reason`}>{t("reason")}</label>
            <Input
              id={`${id}-reason`}
              className="h-7 text-xs"
              value={reason}
              maxLength={REASON_MAX}
              placeholder={t("reasonPlaceholder")}
              onChange={(e) => setReason(e.target.value)}
            />
          </div>
          <p className="text-[11px] text-muted-foreground">{t("approveHint")}</p>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="ghost" size="sm" onClick={() => setOpen(false)}>
              {t("cancel")}
            </Button>
            <Button type="submit" size="sm" variant="destructive" disabled={saving}>
              {t("approve")}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  );
}

const STATUS_CLASS: Record<PracticeBlockStatus, string> = {
  pending: "border-amber-500/60 text-amber-700 dark:text-amber-300",
  unknown: "text-muted-foreground",
  dropped: "border-red-500/60 text-red-700 dark:text-red-300",
  applied: "border-emerald-600/50 text-emerald-700 dark:text-emerald-300",
  quiet: "border-emerald-600/50 text-emerald-700 dark:text-emerald-300",
  held: "border-emerald-600/50 text-emerald-700 dark:text-emerald-300",
  passed: "border-red-500/60 text-red-700 dark:text-red-300",
};

export function BlockStatusBadge({ block, proxy }: { block: SiemPracticeBlock; proxy?: SiemPracticeProxy }) {
  const t = useTranslations("siem.block");
  const status = practiceBlockStatus(block, proxy?.reachable ?? false);
  let n = 0;
  if (block.effect) n = status === "passed" ? block.effect.passed : block.effect.blocked;
  return (
    <Badge
      variant="outline"
      className={cn("font-normal", STATUS_CLASS[status])}
      data-status={status}
      title={t(`statusTitle.${status}`)}
    >
      {t(`status.${status}`, { n: n.toLocaleString() })}
    </Badge>
  );
}

// Where an approval came from, as the access log says it.
function approvedFrom(from: string, t: ReturnType<typeof useTranslations<"siem.block">>) {
  const [via, addr] = from.split(" ");
  if (via === "local") return t("from.local");
  if (via === "cli") return t("from.cli");
  if (via === "remote" && addr) return t("from.remote", { addr });
  return from;
}

export function PracticeBlockCard({
  blocks,
  proxy,
  onTrace,
  onUnblock,
}: {
  blocks: SiemPracticeBlock[];
  proxy?: SiemPracticeProxy;
  onTrace: (block: SiemPracticeBlock) => void;
  onUnblock: (block: SiemPracticeBlock) => Promise<void>;
}) {
  const t = useTranslations("siem.block");
  const [busy, setBusy] = React.useState<number | null>(null);
  const problem = proxy?.error || proxy?.list_error;
  return (
    <Card className="gap-3" data-testid="siem-blocks">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          <ShieldBanIcon className="size-4" />
          {t("card.title")}
          <Badge variant="secondary" className="font-normal">
            {t("card.count", { n: blocks.length })}
          </Badge>
        </CardTitle>
        <CardDescription className="text-xs">{t("card.description")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2">
        {problem ? (
          <p
            role="note"
            className="flex gap-1.5 rounded-md border border-amber-500/50 bg-amber-500/10 p-2 text-amber-800 text-xs dark:text-amber-200"
          >
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
            {problem}
          </p>
        ) : null}
        <div className="overflow-x-auto">
          <Table className="text-xs">
            <TableHeader>
              <TableRow>
                <TableHead>{t("card.col.source")}</TableHead>
                <TableHead>{t("card.col.status")}</TableHead>
                <TableHead>{t("card.col.until")}</TableHead>
                <TableHead>{t("card.col.approved")}</TableHead>
                <TableHead />
              </TableRow>
            </TableHeader>
            <TableBody>
              {blocks.map((b) => (
                <TableRow key={b.id} data-block={b.id}>
                  <TableCell className="align-top">
                    <span className="flex items-center gap-0.5">
                      <span className="font-mono">{b.ip}</span>
                      <Button
                        variant="ghost"
                        size="icon"
                        className="size-6"
                        title={t("card.traceTitle")}
                        aria-label={t("card.trace")}
                        onClick={() => onTrace(b)}
                      >
                        <ScanSearchIcon />
                      </Button>
                    </span>
                    {b.ip === proxy?.gateway ? (
                      <span className="block text-[11px] text-amber-700 dark:text-amber-300">{t("card.gateway")}</span>
                    ) : null}
                  </TableCell>
                  <TableCell className="whitespace-normal align-top">
                    <div className="w-[16rem] max-w-full space-y-1">
                      <BlockStatusBadge block={b} proxy={proxy} />
                      {b.applied_at ? (
                        <span className="block text-[11px] text-muted-foreground tabular-nums">
                          {t("card.appliedAt", { at: at(b.applied_at) })}
                        </span>
                      ) : null}
                      {b.effect_error ? (
                        <span className="block break-words text-[11px] text-muted-foreground">{b.effect_error}</span>
                      ) : null}
                    </div>
                  </TableCell>
                  <TableCell className="align-top tabular-nums">{at(b.until)}</TableCell>
                  <TableCell className="whitespace-normal align-top">
                    <div className="w-[14rem] max-w-full">
                      <span className="block tabular-nums">{at(b.created_at)}</span>
                      <span className="block text-[11px] text-muted-foreground">
                        {approvedFrom(b.approved_from, t)}
                      </span>
                      {b.reason ? <span className="block break-words text-[11px]">{b.reason}</span> : null}
                    </div>
                  </TableCell>
                  <TableCell className="text-right align-top">
                    <Button
                      variant="ghost"
                      size="sm"
                      className="-my-1 h-7 text-xs"
                      disabled={busy === b.id}
                      onClick={() => {
                        setBusy(b.id);
                        onUnblock(b)
                          .catch(() => undefined) // the caller reports it
                          .finally(() => setBusy(null));
                      }}
                    >
                      {t("card.lift")}
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </CardContent>
    </Card>
  );
}
