"use client";

// What the task tested, by the areas of the OWASP testing guide (report/scope.go), and
// what a person adds to an area no record tells of.

import * as React from "react";

import { PencilIcon } from "lucide-react";
import { useTranslations } from "next-intl";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { ReportScope, ScopeArea } from "@/lib/task-report";

const TONE: Record<ScopeArea["state"], string> = {
  found: "border-rose-600/50 text-rose-700 dark:text-rose-300",
  tested: "border-emerald-600/50 text-emerald-700 dark:text-emerald-300",
  excluded: "text-muted-foreground",
  none: "border-dashed text-amber-700 dark:text-amber-300",
};

function EditArea({ taskId, area, onSaved }: { taskId: string; area: ScopeArea; onSaved: () => void }) {
  const t = useTranslations("taskDetail.report.testScope");
  const id = React.useId();
  const [open, setOpen] = React.useState(false);
  const [state, setState] = React.useState<"tested" | "excluded">("tested");
  const [note, setNote] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  async function save(next: "tested" | "excluded" | "") {
    setBusy(true);
    try {
      await api.putTestArea(taskId, area.code, next, next ? note.trim() : "");
      setOpen(false);
      onSaved();
    } catch (e) {
      toast.error(t("failed", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  const label = t("edit", { area: area.name });
  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        if (next) {
          setState(area.note_state === "excluded" ? "excluded" : "tested");
          setNote(area.note);
        }
        setOpen(next);
      }}
    >
      <PopoverTrigger asChild>
        <Button variant="ghost" size="icon" className="size-7 text-muted-foreground" aria-label={label} title={label}>
          <PencilIcon className="size-3.5" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80">
        <form
          className="flex flex-col gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (note.trim() && !busy) void save(state);
          }}
        >
          <p className="font-medium text-sm">{area.name}</p>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-state`}>{t("result")}</Label>
            <NativeSelect
              id={`${id}-state`}
              value={state}
              disabled={busy}
              onChange={(e) => setState(e.target.value as typeof state)}
            >
              <NativeSelectOption value="tested">{t("state.tested")}</NativeSelectOption>
              <NativeSelectOption value="excluded">{t("state.excluded")}</NativeSelectOption>
            </NativeSelect>
          </div>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor={`${id}-note`}>{t("note")}</Label>
            <Textarea
              id={`${id}-note`}
              rows={3}
              maxLength={500}
              value={note}
              placeholder={t("notePlaceholder")}
              disabled={busy}
              onChange={(e) => setNote(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            {area.note_state ? (
              <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => void save("")}>
                {t("clear")}
              </Button>
            ) : null}
            <Button type="submit" size="sm" disabled={busy || !note.trim()}>
              {t("save")}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  );
}

export function ReportScopeCard({
  taskId,
  scope,
  onSaved,
}: {
  taskId: string;
  scope: ReportScope;
  onSaved: () => void;
}) {
  const t = useTranslations("taskDetail.report.testScope");
  const none = scope.areas.filter((area) => area.state === "none").length;
  return (
    <Card data-testid="report-scope">
      <CardHeader>
        <CardTitle className="text-base">{t("title")}</CardTitle>
        <CardDescription>{t("description")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {none > 0 ? <p className="text-amber-700 text-sm dark:text-amber-300">{t("noneHint", { n: none })}</p> : null}
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("area")}</TableHead>
              <TableHead>{t("result")}</TableHead>
              <TableHead className="text-right">{t("findings")}</TableHead>
              <TableHead className="text-right">{t("tests")}</TableHead>
              <TableHead className="text-right">{t("facts")}</TableHead>
              <TableHead>{t("note")}</TableHead>
              <TableHead className="w-10" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {scope.areas.map((area) => (
              <TableRow key={area.code}>
                <TableCell>
                  {area.name} <span className="text-muted-foreground text-xs">{area.code}</span>
                </TableCell>
                <TableCell>
                  <Badge variant="outline" className={TONE[area.state]}>
                    {t(`state.${area.state}`)}
                  </Badge>
                </TableCell>
                <TableCell className="text-right tabular-nums">{area.findings}</TableCell>
                <TableCell className="text-right tabular-nums">
                  {scope.by_test ? `${area.tested}/${area.tests}` : "-"}
                </TableCell>
                <TableCell className="text-right tabular-nums">{area.facts}</TableCell>
                <TableCell className="min-w-40 whitespace-normal text-sm [overflow-wrap:anywhere]">
                  {area.note}
                </TableCell>
                <TableCell>
                  <EditArea taskId={taskId} area={area} onSaved={onSaved} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {scope.unmarked > 0 ? (
          <p className="text-muted-foreground text-xs">{t("unmarked", { n: scope.unmarked })}</p>
        ) : null}
        {scope.unplaced > 0 ? (
          <p className="text-muted-foreground text-xs">{t("unplaced", { n: scope.unplaced })}</p>
        ) : null}
      </CardContent>
    </Card>
  );
}
